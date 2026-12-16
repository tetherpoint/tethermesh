// SPDX-FileCopyrightText: 2026 Matthew Klapman
// SPDX-License-Identifier: Apache-2.0

//! SHA-512, needed for XEdDSA packet signatures.
//!
//! Ed25519, and therefore XEdDSA, hashes with SHA-512: once to derive the
//! challenge scalar when verifying, and once more to derive the nonce when
//! signing. See [`crate::xeddsa`].
//!
//! Hand-written for the same reasons as [`crate::sha256`], and with the same
//! shape: streaming, no dependency, `no_std`, no allocation and no panicking
//! path. FIPS 180-4 specifies it completely. The constants below were generated
//! from their definition in FIPS 180-4 §4.2.3 and §5.3.5 (the fractional parts
//! of cube and square roots of the first primes), not transcribed, and the
//! tests check the function against the FIPS 180-4 examples and against an
//! independent implementation.

/// Digest length.
pub const DIGEST_LEN: usize = crate::backend::SHA512_LEN;

const BLOCK: usize = 128;

const K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

const H0: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,];

#[inline]
fn w64(a: &[u64], i: usize) -> u64 {
    match a.get(i) {
        Some(v) => *v,
        None => 0,
    }
}

#[inline]
fn set64(a: &mut [u64], i: usize, v: u64) {
    if let Some(p) = a.get_mut(i) {
        *p = v;
    }
}

#[inline]
fn b8(a: &[u8], i: usize) -> u8 {
    match a.get(i) {
        Some(v) => *v,
        None => 0,
    }
}

/// A streaming SHA-512 state.
#[derive(Clone)]
pub struct Sha512 {
    h: [u64; 8],
    buf: [u8; BLOCK],
    buflen: usize,
    /// Bytes absorbed. FIPS 180-4 allows a 128-bit length; a 64-bit byte count
    /// is 2^67 bits, far beyond any frame, and the padding writes it as the low
    /// half of the 128-bit field with the high half zero.
    total: u64,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    /// A fresh hash state.
    #[must_use]
    pub const fn new() -> Self {
        Self { h: H0, buf: [0u8; BLOCK], buflen: 0, total: 0 }
    }

    fn compress(&mut self, block: &[u8]) {
        let mut w = [0u64; 80];
        for i in 0..16usize {
            let mut v = 0u64;
            for j in 0..8usize {
                v = (v << 8) | u64::from(b8(block, i.wrapping_mul(8).wrapping_add(j)));
            }
            set64(&mut w, i, v);
        }
        for i in 16..80usize {
            let w15 = w64(&w, i.wrapping_sub(15));
            let w2 = w64(&w, i.wrapping_sub(2));
            let s0 = w15.rotate_right(1) ^ w15.rotate_right(8) ^ (w15 >> 7);
            let s1 = w2.rotate_right(19) ^ w2.rotate_right(61) ^ (w2 >> 6);
            let v = w64(&w, i.wrapping_sub(16))
                .wrapping_add(s0)
                .wrapping_add(w64(&w, i.wrapping_sub(7)))
                .wrapping_add(s1);
            set64(&mut w, i, v);
        }

        let mut a = w64(&self.h, 0);
        let mut b = w64(&self.h, 1);
        let mut c = w64(&self.h, 2);
        let mut d = w64(&self.h, 3);
        let mut e = w64(&self.h, 4);
        let mut f = w64(&self.h, 5);
        let mut g = w64(&self.h, 6);
        let mut hh = w64(&self.h, 7);

        for i in 0..80usize {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(w64(&K, i))
                .wrapping_add(w64(&w, i));
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        for (i, v) in [a, b, c, d, e, f, g, hh].into_iter().enumerate() {
            let cur = w64(&self.h, i);
            set64(&mut self.h, i, cur.wrapping_add(v));
        }
    }

    /// Absorb more input.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            if self.buflen == 0 && data.len() >= BLOCK {
                if let Some(block) = data.get(..BLOCK) {
                    self.compress(block);
                }
                data = data.get(BLOCK..).unwrap_or(&[]);
                continue;
            }
            let space = BLOCK.saturating_sub(self.buflen);
            let take = if data.len() < space { data.len() } else { space };
            for (i, byte) in data.iter().take(take).enumerate() {
                let at = self.buflen.wrapping_add(i);
                if let Some(p) = self.buf.get_mut(at) {
                    *p = *byte;
                }
            }
            self.buflen = self.buflen.wrapping_add(take);
            data = data.get(take..).unwrap_or(&[]);
            if self.buflen == BLOCK {
                let block = self.buf;
                self.compress(&block);
                self.buflen = 0;
            }
        }
    }

    /// Finish and produce the digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; DIGEST_LEN] {
        let bits = self.total.wrapping_mul(8);
        let bits_high = self.total >> 61;
        // Padding: 0x80, zeros to 112 mod 128, then the length as 128 bits
        // big-endian. `update` counts every byte it absorbs, and the length
        // field must count only the message, so each padding byte is uncounted.
        self.update(&[0x80]);
        self.total = self.total.wrapping_sub(1);
        while self.buflen != 112 {
            self.update(&[0x00]);
            self.total = self.total.wrapping_sub(1);
        }
        self.update(&bits_high.to_be_bytes());
        self.update(&bits.to_be_bytes());

        let mut out = [0u8; DIGEST_LEN];
        for i in 0..8usize {
            let v = w64(&self.h, i).to_be_bytes();
            for j in 0..8usize {
                let at = i.wrapping_mul(8).wrapping_add(j);
                if let Some(p) = out.get_mut(at) {
                    *p = b8(&v, j);
                }
            }
        }
        out
    }
}

/// One-shot convenience.
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}
