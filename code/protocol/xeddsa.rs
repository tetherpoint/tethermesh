// SPDX-FileCopyrightText: 2026 Matthew Klapman
// SPDX-License-Identifier: Apache-2.0

//! XEdDSA: Ed25519 signatures made and checked with an X25519 key pair.
//!
//! Firmware 2.8 signs packets this way, so a node needs no second key pair:
//! the X25519 identity it already advertises for direct messages also signs.
//! The scheme is Signal's published XEdDSA specification. Verification there
//! is ordinary Ed25519 verification after one key conversion, and that is how
//! this module is built: [`verify_ed25519`] is the Ed25519 check, and
//! [`verify`] converts the X25519 key and calls it.
//!
//! What bytes a Meshtastic packet signature covers is a separate, wire-level
//! question, answered in [`crate::packet_signature`]. This module signs and
//! verifies whatever it is given.
//!
//! # What is proven, what is checked against someone else's answer, and what is neither
//!
//! * **Field arithmetic** is fiat-crypto's, generated from Coq proofs and
//!   reached only through the tight/loose wrappers in [`crate::x25519`], so its
//!   preconditions are enforced by the type system exactly as they are there.
//! * **Scalar reduction modulo the group order** has a Kani harness for the
//!   step it is built from: from any reduced input, one step stays reduced
//!   and congruent. The loop around that step is not proven.
//! * **The group law, point decoding and encoding, and both scalar
//!   multiplications are not proven.** They are checked against someone
//!   else's answer: the RFC 8032 Ed25519 vectors, signatures a stock 2.8.3
//!   node produced, and `ed25519-dalek` in both directions, its signatures
//!   verifying here and signatures made here passing its strict verifier.
//!   `tests/host_unit/xeddsa.rs` holds all three.
//!
//! # Deliberate choices
//!
//! * `s` must be below the group order `q`. The XEdDSA specification rejects
//!   only `s >= 2^253`; RFC 8032 and the verifier this was checked against
//!   reject `s >= q`, which removes signature malleability. A correct signer
//!   never produces `s >= q`, so the stricter rule rejects only altered
//!   signatures.
//! * The check is the cofactorless equation `R == encode(sB - hA)`, as in both
//!   specifications, comparing encodings so that `R` never needs decoding.
//!
//! # Constant time
//!
//! Verification handles only public data and is not constant time. Signing
//! handles the private scalar and the nonce: its base-point multiplication
//! adds on every bit and selects with fiat's `selectznz`, and the scalar
//! arithmetic reduces with masks rather than branches. The caveat in
//! [`crate::x25519`] applies unchanged: Rust cannot forbid the compiler from
//! turning a mask back into a branch, so this is a strong expectation on the
//! targets measured, not a guarantee.

use crate::sha512::Sha512;
use crate::x25519::{
    add, clamp, cswap, from_bytes, invert, mul, mul_t, relax, sq_t, sub, tight_one, tight_zero,
    to_bytes, Loose, Tight,
};
use fiat_crypto::curve25519_64 as f;

/// Length of a signature: the encoded point `R`, then the scalar `s`.
pub const SIGNATURE_LEN: usize = crate::backend::SIGNATURE_LEN;
/// Length of a public key, a private key and an encoded point.
pub const KEY_LEN: usize = crate::backend::KEY_LEN;
/// Length of the caller-supplied randomness [`sign`] consumes.
pub const RANDOM_LEN: usize = crate::backend::RANDOM_LEN;

// ── constants, each computed from its definition rather than transcribed ────

/// `d = -121665 / 121666 mod p`, the Edwards curve constant.
const D: [u8; 32] = [
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
    0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
];
/// `2d mod p`, used by the addition formula.
const D2: [u8; 32] = [
    0x59, 0xf1, 0xb2, 0x26, 0x94, 0x9b, 0xd6, 0xeb, 0x56, 0xb1, 0x83, 0x82, 0x9a, 0x14, 0xe0, 0x00,
    0x30, 0xd1, 0xf3, 0xee, 0xf2, 0x80, 0x8e, 0x19, 0xe7, 0xfc, 0xdf, 0x56, 0xdc, 0xd9, 0x06, 0x24,
];
/// `2^((p-1)/4) mod p`, a square root of -1.
const SQRT_M1: [u8; 32] = [
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
    0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b,
];
/// The encoded base point: `y = 4/5`, `x` even.
const BASE: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];
/// The group order `q = 2^252 + 27742317777372353535851937790883648493`, as
/// little-endian 64-bit limbs.
pub(crate) const Q: [u64; 4] = [0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6, 0, 0x1000_0000_0000_0000];

// ── field helpers beyond the ones x25519 already wraps ──────────────────────

fn carry(a: &Loose) -> Tight {
    let mut o = tight_zero();
    f::fiat_25519_carry(&mut o, a);
    o
}

fn neg(a: &Tight) -> Tight {
    let mut o = relax(&tight_zero());
    f::fiat_25519_opp(&mut o, a);
    carry(&o)
}

fn fe_eq(a: &Tight, b: &Tight) -> bool {
    to_bytes(a) == to_bytes(b)
}

fn parity(a: &Tight) -> u8 {
    to_bytes(a).first().copied().unwrap_or(0) & 1
}

fn sq_n(a: &Tight, n: u32) -> Tight {
    let mut t = *a;
    for _ in 0..n {
        t = sq_t(&t);
    }
    t
}

/// `z^((p-5)/8) = z^(2^252 - 3)`, the exponent the square root needs. The
/// same fixed chain as [`invert`], ending differently.
fn pow22523(z: &Tight) -> Tight {
    let z2 = sq_t(z);
    let z8 = sq_n(&z2, 2);
    let z9 = mul_t(&z8, z);
    let z11 = mul_t(&z9, &z2);
    let z22 = sq_t(&z11);
    let z5_0 = mul_t(&z22, &z9);
    let z10_0 = mul_t(&sq_n(&z5_0, 5), &z5_0);
    let z20_0 = mul_t(&sq_n(&z10_0, 10), &z10_0);
    let z40_0 = mul_t(&sq_n(&z20_0, 20), &z20_0);
    let z50_0 = mul_t(&sq_n(&z40_0, 10), &z10_0);
    let z100_0 = mul_t(&sq_n(&z50_0, 50), &z50_0);
    let z200_0 = mul_t(&sq_n(&z100_0, 100), &z100_0);
    let z250_0 = mul_t(&sq_n(&z200_0, 50), &z50_0);
    mul_t(&sq_n(&z250_0, 2), z)
}

// ── points, in extended twisted-Edwards coordinates ─────────────────────────

#[derive(Clone, Copy)]
struct Point {
    x: Tight,
    y: Tight,
    z: Tight,
    t: Tight,
}

const IDENTITY: Point = Point { x: tight_zero(), y: tight_one(), z: tight_one(), t: tight_zero() };

/// Unified addition for `a = -1` (Hisil, Wong, Carter and Dawson 2008). It is
/// complete on this curve, so it also doubles, and it has no exceptional case
/// for an attacker to aim at.
fn point_add(p: &Point, q: &Point, d2: &Tight) -> Point {
    let a = mul(&sub(&p.y, &p.x), &sub(&q.y, &q.x));
    let b = mul(&add(&p.y, &p.x), &add(&q.y, &q.x));
    let c = mul(&relax(&mul_t(&p.t, d2)), &relax(&q.t));
    let d = mul(&add(&p.z, &p.z), &relax(&q.z));
    let e = sub(&b, &a);
    let f = sub(&d, &c);
    let g = add(&d, &c);
    let h = add(&b, &a);
    Point { x: mul(&e, &f), y: mul(&g, &h), t: mul(&e, &h), z: mul(&f, &g) }
}

fn point_neg(p: &Point) -> Point {
    Point { x: neg(&p.x), y: p.y, z: p.z, t: neg(&p.t) }
}

fn encode(p: &Point) -> [u8; KEY_LEN] {
    let zi = invert(&p.z);
    let x = mul_t(&p.x, &zi);
    let y = mul_t(&p.y, &zi);
    let mut out = to_bytes(&y);
    if let Some(top) = out.get_mut(31) {
        *top |= parity(&x) << 7;
    }
    out
}

/// Decode a point, rejecting a non-canonical `y`, a `y` with no point, and
/// the encoding of `x = 0` with the sign bit set, as RFC 8032 §5.1.3 requires.
fn decode(enc: &[u8; KEY_LEN]) -> Option<Point> {
    let sign = enc.get(31).copied().unwrap_or(0) >> 7;
    let mut ybytes = *enc;
    if let Some(top) = ybytes.get_mut(31) {
        *top &= 0x7f;
    }
    let y = from_bytes(&ybytes);
    if to_bytes(&y) != ybytes {
        return None;
    }
    let one = tight_one();
    let y2 = sq_t(&y);
    let u = carry(&sub(&y2, &one));
    let v = carry(&add(&mul_t(&from_bytes(&D), &y2), &one));
    let v3 = mul_t(&sq_t(&v), &v);
    let v7 = mul_t(&sq_t(&v3), &v);
    let mut x = mul_t(&mul_t(&u, &v3), &pow22523(&mul_t(&u, &v7)));
    let vxx = mul_t(&v, &sq_t(&x));
    if !fe_eq(&vxx, &u) {
        if fe_eq(&vxx, &neg(&u)) {
            x = mul_t(&x, &from_bytes(&SQRT_M1));
        } else {
            return None;
        }
    }
    if fe_eq(&x, &tight_zero()) && sign == 1 {
        return None;
    }
    if parity(&x) != sign {
        x = neg(&x);
    }
    Some(Point { x, y, z: one, t: mul_t(&x, &y) })
}

fn base_point() -> Point {
    // The constant is a valid encoding; the fallback is unreachable and exists
    // only because nothing in this crate may panic.
    decode(&BASE).unwrap_or(IDENTITY)
}

fn scalar_bit(s: &[u8; 32], i: usize) -> u64 {
    u64::from((s.get(i >> 3).copied().unwrap_or(0) >> (i & 7)) & 1)
}

fn select(bit: u64, keep: &mut Point, take: &mut Point) {
    cswap(bit, &mut keep.x, &mut take.x);
    cswap(bit, &mut keep.y, &mut take.y);
    cswap(bit, &mut keep.z, &mut take.z);
    cswap(bit, &mut keep.t, &mut take.t);
}

/// `k * B`, constant time in `k`: it adds on every bit and keeps the sum or
/// not with a masked swap, so the work is the same for every scalar.
fn base_mul(k: &[u8; 32]) -> Point {
    let b = base_point();
    let d2 = from_bytes(&D2);
    let mut acc = IDENTITY;
    for i in (0..256usize).rev() {
        acc = point_add(&acc, &acc, &d2);
        let mut sum = point_add(&acc, &b, &d2);
        select(scalar_bit(k, i), &mut acc, &mut sum);
    }
    acc
}

// ── scalars modulo q ────────────────────────────────────────────────────────

type Scalar = [u64; 4];

fn limb(s: &Scalar, i: usize) -> u64 {
    s.get(i).copied().unwrap_or(0)
}

/// `r - q` if `r >= q`, else `r`, chosen with a mask rather than a branch.
pub(crate) fn cond_sub_q(r: &Scalar) -> Scalar {
    let mut diff = [0u64; 4];
    let mut borrow = 0u64;
    for (i, out) in diff.iter_mut().enumerate() {
        let (a, b1) = limb(r, i).overflowing_sub(limb(&Q, i));
        let (a, b2) = a.overflowing_sub(borrow);
        *out = a;
        borrow = u64::from(b1 | b2);
    }
    // borrow == 1 means r < q: keep r.
    let keep = 0u64.wrapping_sub(borrow);
    let mut out = [0u64; 4];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (limb(r, i) & keep) | (limb(&diff, i) & !keep);
    }
    out
}

/// One step of reduction: `(2r + bit) mod q`, for `r < q`.
///
/// `2r + 1 < 2q < 2^254`, so the doubling cannot overflow four limbs and a
/// single conditional subtraction restores `r < q`. The Kani harness
/// `scalar_reduction_step_stays_reduced` proves exactly that.
pub(crate) fn double_add_bit(r: &Scalar, bit: u64) -> Scalar {
    let shifted = [
        (limb(r, 0) << 1) | (bit & 1),
        (limb(r, 1) << 1) | (limb(r, 0) >> 63),
        (limb(r, 2) << 1) | (limb(r, 1) >> 63),
        (limb(r, 3) << 1) | (limb(r, 2) >> 63),
    ];
    cond_sub_q(&shifted)
}

/// Reduce a little-endian integer of any length modulo `q`, one bit at a time
/// from the top. Slow, short, and the same work for every value.
fn reduce(bytes: &[u8]) -> Scalar {
    let mut r = [0u64; 4];
    for byte in bytes.iter().rev() {
        for j in (0..8u32).rev() {
            r = double_add_bit(&r, u64::from((byte >> j) & 1));
        }
    }
    r
}

fn add_mod(a: &Scalar, b: &Scalar) -> Scalar {
    // a, b < q < 2^253, so the sum fits in four limbs without a final carry.
    let mut out = [0u64; 4];
    let mut c = 0u64;
    for (i, o) in out.iter_mut().enumerate() {
        let (s, c1) = limb(a, i).overflowing_add(limb(b, i));
        let (s, c2) = s.overflowing_add(c);
        *o = s;
        c = u64::from(c1 | c2);
    }
    cond_sub_q(&out)
}

/// `a * b mod q` by double-and-add over the bits of `b`, adding `a` under a
/// mask so that neither operand steers a branch.
fn mul_mod(a: &Scalar, b: &Scalar) -> Scalar {
    let mut acc = [0u64; 4];
    for i in (0..256usize).rev() {
        acc = double_add_bit(&acc, 0);
        let bit = (limb(b, i >> 6) >> (i & 63)) & 1;
        let mask = 0u64.wrapping_sub(bit);
        let masked = [limb(a, 0) & mask, limb(a, 1) & mask, limb(a, 2) & mask, limb(a, 3) & mask];
        acc = add_mod(&acc, &masked);
    }
    acc
}

/// `(q - a) mod q`, for `a < q`.
fn neg_mod(a: &Scalar) -> Scalar {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for (i, o) in out.iter_mut().enumerate() {
        let (s, b1) = limb(&Q, i).overflowing_sub(limb(a, i));
        let (s, b2) = s.overflowing_sub(borrow);
        *o = s;
        borrow = u64::from(b1 | b2);
    }
    cond_sub_q(&out)
}

// Byte offsets are computed rather than taken from `chunks_exact`: zipping a
// `ChunksExact` emitted a division by the chunk size that the optimiser did not
// fold, and with it a `panic_const_div_by_zero` reference that
// `gates/check_rust_rules.sh` found in the object.
fn scalar_to_bytes(s: &Scalar) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4usize {
        for (j, byte) in limb(s, i).to_le_bytes().into_iter().enumerate() {
            if let Some(dst) = out.get_mut(i.wrapping_mul(8).wrapping_add(j)) {
                *dst = byte;
            }
        }
    }
    out
}

fn scalar_from_bytes(b: &[u8; 32]) -> Scalar {
    let mut out = [0u64; 4];
    for (i, o) in out.iter_mut().enumerate() {
        let mut w = [0u8; 8];
        for (j, dst) in w.iter_mut().enumerate() {
            *dst = b.get(i.wrapping_mul(8).wrapping_add(j)).copied().unwrap_or(0);
        }
        *o = u64::from_le_bytes(w);
    }
    out
}

fn is_reduced(s: &[u8; 32]) -> bool {
    let v = scalar_from_bytes(s);
    cond_sub_q(&v) == v
}

// ── the signature scheme ────────────────────────────────────────────────────

fn split(sig: &[u8; SIGNATURE_LEN]) -> ([u8; 32], [u8; 32]) {
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    for (dst, src) in r.iter_mut().zip(sig.iter()) {
        *dst = *src;
    }
    for (dst, src) in s.iter_mut().zip(sig.iter().skip(32)) {
        *dst = *src;
    }
    (r, s)
}

/// The challenge `h = SHA-512(R || A || M) mod q`, with `M` supplied by a
/// closure so that a message assembled from fields needs no buffer.
fn challenge(r: &[u8; 32], a: &[u8; 32], message: &impl Fn(&mut Sha512)) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(r);
    h.update(a);
    message(&mut h);
    scalar_to_bytes(&reduce(&h.finalize()))
}

pub(crate) fn verify_ed25519_with(
    public: &[u8; KEY_LEN],
    signature: &[u8; SIGNATURE_LEN],
    message: &impl Fn(&mut Sha512),
) -> bool {
    let (r, s) = split(signature);
    if !is_reduced(&s) {
        return false;
    }
    let Some(a) = decode(public) else {
        return false;
    };
    let h = challenge(&r, public, message);
    let neg_a = point_neg(&a);
    let b = base_point();
    let d2 = from_bytes(&D2);
    // Public data only, so a plain double-and-add over both scalars at once.
    let mut acc = IDENTITY;
    for i in (0..256usize).rev() {
        acc = point_add(&acc, &acc, &d2);
        if scalar_bit(&s, i) == 1 {
            acc = point_add(&acc, &b, &d2);
        }
        if scalar_bit(&h, i) == 1 {
            acc = point_add(&acc, &neg_a, &d2);
        }
    }
    encode(&acc) == r
}

/// Verify an Ed25519 signature under an Edwards public key, as RFC 8032
/// §5.1.7 specifies it, using the cofactorless equation.
///
/// This is the half of [`verify`] that does not depend on XEdDSA, exposed so
/// that it can be checked against the RFC 8032 vectors directly.
#[must_use]
pub fn verify_ed25519(public: &[u8; KEY_LEN], message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
    verify_ed25519_with(public, signature, &|h: &mut Sha512| h.update(message))
}

/// The XEdDSA `convert_mont`: the Edwards key with sign bit 0 that matches an
/// X25519 public key `u`, or `None` when `u` is not a canonical field element.
///
/// `y = (u - 1) / (u + 1)`. The specification rejects `u >= p` outright, and
/// so does this: a 32-byte string whose top bit is set, or whose value is
/// `p` or above, is not an X25519 public key any honest node would send.
#[must_use]
pub fn edwards_from_montgomery(u: &[u8; KEY_LEN]) -> Option<[u8; KEY_LEN]> {
    let fu = from_bytes(u);
    if to_bytes(&fu) != *u {
        return None;
    }
    let one = tight_one();
    let y = mul_t(&carry(&sub(&fu, &one)), &invert(&carry(&add(&fu, &one))));
    Some(to_bytes(&y))
}

pub(crate) fn verify_with(
    public: &[u8; KEY_LEN],
    signature: &[u8; SIGNATURE_LEN],
    message: &impl Fn(&mut Sha512),
) -> bool {
    match edwards_from_montgomery(public) {
        Some(a) => verify_ed25519_with(&a, signature, message),
        None => false,
    }
}

/// Verify an XEdDSA signature under an X25519 public key.
#[must_use]
pub fn verify(public: &[u8; KEY_LEN], message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
    verify_with(public, signature, &|h: &mut Sha512| h.update(message))
}

pub(crate) fn sign_with(
    private: &[u8; KEY_LEN],
    random: &[u8; RANDOM_LEN],
    message: &impl Fn(&mut Sha512),
) -> [u8; SIGNATURE_LEN] {
    // calculate_key_pair: the Edwards key must have sign bit 0, so when kB
    // has sign bit 1 the scalar is negated, which negates the point.
    let mut a = reduce(&clamp(private));
    let big_a = base_mul(&scalar_to_bytes(&a));
    let mut a_enc = encode(&big_a);
    let sign = a_enc.get(31).copied().unwrap_or(0) >> 7;
    let flip = 0u64.wrapping_sub(u64::from(sign));
    let negated = neg_mod(&a);
    for (i, limb_out) in a.iter_mut().enumerate() {
        *limb_out = (*limb_out & !flip) | (limb(&negated, i) & flip);
    }
    if let Some(top) = a_enc.get_mut(31) {
        *top &= 0x7f;
    }
    let a_bytes = scalar_to_bytes(&a);

    // r = hash1(a || M || Z) mod q, where hash1 prefixes 2^256 - 2 as 32
    // little-endian bytes: 0xFE then 31 bytes of 0xFF.
    let mut h1 = Sha512::new();
    let mut prefix = [0xffu8; 32];
    if let Some(first) = prefix.first_mut() {
        *first = 0xfe;
    }
    h1.update(&prefix);
    h1.update(&a_bytes);
    message(&mut h1);
    h1.update(random);
    let r = reduce(&h1.finalize());
    let r_enc = encode(&base_mul(&scalar_to_bytes(&r)));

    let h = scalar_from_bytes(&challenge(&r_enc, &a_enc, message));
    let s = add_mod(&r, &mul_mod(&h, &a));

    let mut out = [0u8; SIGNATURE_LEN];
    for (dst, src) in out.iter_mut().zip(r_enc.iter().chain(scalar_to_bytes(&s).iter())) {
        *dst = *src;
    }
    out
}

/// Sign with an X25519 private key, as XEdDSA specifies.
///
/// `random` must be 64 fresh bytes from a cryptographic generator. This crate
/// has no generator of its own and holds no global state, so the caller
/// supplies them. Reusing them across messages does not leak the key the way
/// a repeated Ed25519 nonce would, because the nonce is hashed from the key and
/// message too, but it does make the signature deterministic, which is not
/// what the specification intends.
#[must_use]
pub fn sign(private: &[u8; KEY_LEN], message: &[u8], random: &[u8; RANDOM_LEN]) -> [u8; SIGNATURE_LEN] {
    sign_with(private, random, &|h: &mut Sha512| h.update(message))
}
