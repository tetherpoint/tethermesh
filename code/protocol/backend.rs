// SPDX-FileCopyrightText: 2026 Matthew Klapman
// SPDX-License-Identifier: Apache-2.0

//! Where a hardware crypto accelerator plugs in.
//!
//! `README.md` says of radios: *"A radio driver is deliberately not included —
//! implementers have their own, and tying the stack to one part would narrow
//! it for no benefit."* Crypto accelerators are the same argument, and this is
//! the seam that keeps it true.
//!
//! `docs/HARDWARE-BACKENDS.md` records what specific parts actually accelerate,
//! how confident each entry is, and which document would settle it. Read that
//! before assuming a part covers a primitive.
//!
//! # Why this matters more than speed
//!
//! Throughput is the least interesting reason to use an accelerator here. A
//! frame is 233 bytes at most and the radio takes the better part of a second
//! to send it, so software crypto is never the bottleneck.
//!
//! The reason is **side-channel resistance**. [`crate::x25519`] states plainly
//! that its constant-time property is a strong expectation rather than a
//! guarantee, because Rust cannot express "do not turn this mask into a
//! branch" and nothing here verifies the emitted code. Hardware designed
//! against timing and power analysis can make a promise software on a
//! general-purpose core cannot. On a device an attacker can hold, that is the
//! difference that matters.
//!
//! The secondary reason is **key custody**: a part with key custody can use a
//! private key without it ever appearing in addressable memory. That is what
//! [`SecretKey`] exists for — see below, because a seam that takes the scalar
//! as bytes cannot express it at all.
//!
//! **Custody is not storage, and the two are easy to conflate.** Somewhere to
//! *put* a key is common — write-once memory, lockable pages, read protection.
//! Custody is somewhere a key can be *used from without being read*, which
//! needs an engine that performs the operation with the key in place. A part
//! with excellent storage and no such engine has none of it, because the
//! scalar still has to reach a register to be used. `docs/HARDWARE-BACKENDS.md`
//! records a part where exactly that distinction was got wrong.
//!
//! # Coverage is patchy, so this is per-primitive
//!
//! Every method has a software default, and a backend overrides only what its
//! silicon actually covers. That is not a stylistic choice — parts differ
//! sharply in what they accelerate, and an all-or-nothing trait would force
//! implementers to either reimplement everything or use none of it.
//!
//! Of the nine parts surveyed in `docs/HARDWARE-BACKENDS.md`, **exactly one
//! accelerates this stack's curve** — and several that advertise an "ECC
//! accelerator" cannot touch Curve25519, because their unit is NIST-prime only.
//! Check the reference manual for the specific part rather than trusting a
//! summary; this is exactly the kind of claim that is stale as often as not,
//! and the 2026-08-16 survey found one entry in that document confidently
//! wrong for precisely this reason.
//!
//! # Two things this seam learned from real parts
//!
//! The first version of this trait was written against an on-chip accelerator
//! and was wrong for two of the parts surveyed. Both corrections are worth
//! stating, because both are invisible until an implementer hits them.
//!
//! **Hardware fails, and failure is not an answer.** An off-chip companion such
//! as the ATECC608B is reached over I²C: it can NAK, time out, arrive with a
//! bad CRC, or report a self-test failure. An on-chip engine can be busy or
//! wedged. A method returning `[u8; 32]` leaves such a backend two options,
//! both unacceptable — panic, which `docs/DISTRIBUTION.md` forbids, or return
//! plausible garbage, which is worse than either. So every method returns
//! [`Result`].
//!
//! That also separates two things the old signature conflated. `x25519`
//! previously returned `Option`, where `None` meant a small-order peer key. A
//! hardware backend with no other channel would have reported an I²C timeout
//! the same way, making a loose connector indistinguishable from an active
//! attack. [`Error::Hardware`] and [`Error::SmallOrderPeer`] are now distinct,
//! and the distinction is load-bearing: one is retryable and the other must
//! never be.
//!
//! **A key that never leaves the part cannot be passed as bytes.** The custody
//! argument above is void if the signature demands the scalar, so the caller
//! names the key instead — [`SecretKey::Bytes`] for software, or
//! [`SecretKey::Slot`] for a key the accelerator holds and will not surrender.
//!
//! # Shape
//!
//! The backend is passed by reference, never stored in a global.
//! `docs/DISTRIBUTION.md` forbids mutable global state because `Send`/`Sync` do not
//! cross an FFI boundary a foreign scheduler calls into, and an accelerator is
//! a shared peripheral — precisely the resource where that would bite.
//!
//! Methods take `&self` rather than `&mut self`, so one backend can be shared
//! by reference across call sites. A peripheral is stateful, so a real driver
//! will need a critical section or interior mutability of its own; that
//! synchronisation is the implementer's, because only they know what else on
//! the part contends for it.

use crate::crypto::{self, CcmError, CCM_NONCE_LEN};
use crate::sha256;
use crate::sha512;
use crate::x25519::{self, KEY_LEN};
use crate::xeddsa::{self, RANDOM_LEN, SIGNATURE_LEN};

/// Why a backend could not complete an operation.
///
/// Marked `#[non_exhaustive]`: new failure modes are expected as backends are
/// written, and adding one should not break a downstream `match`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The hardware did not complete the operation — bus fault, NAK, timeout,
    /// peripheral busy, failed self-test.
    ///
    /// **This says nothing about the input.** It is the one error here that may
    /// be worth retrying, and it must never be reported for a result that is
    /// merely cryptographically unfavourable.
    Hardware,
    /// This backend cannot perform this operation as asked.
    ///
    /// The ordinary cause is a [`SecretKey::Slot`] given to a backend with no
    /// key custody, or a slot provisioned for a different algorithm. It is a
    /// statement about the request, not about the hardware's health.
    Unsupported,
    /// The peer's public key is small-order, driving the shared secret to zero
    /// whatever our private key is.
    ///
    /// RFC 7748 requires rejecting this. Accepting it would agree a "shared"
    /// secret with an attacker who knew it in advance, so this is a real
    /// finding about a real peer — never a transient condition.
    SmallOrderPeer,
    /// A CCM failure, including [`CcmError::Unauthentic`] for a tag that did
    /// not verify.
    Ccm(CcmError),
    /// A signature that does not verify under the key it was checked against.
    ///
    /// Like a CCM tag failure, this is a finding about the input and never a
    /// retryable fault: it is what a forged or corrupted message looks like.
    InvalidSignature,
}

impl From<CcmError> for Error {
    fn from(e: CcmError) -> Self {
        Self::Ccm(e)
    }
}

/// How the caller names a private key for an X25519 agreement or an XEdDSA
/// signature, which use the same key.
///
/// Deliberately **not** `#[non_exhaustive]`, unlike [`Error`]. A backend must
/// handle every way a key can be named, and `#[non_exhaustive]` would push
/// implementers toward a wildcard arm — which would silently mishandle a new
/// variant instead of failing to compile. Adding a variant here should break
/// every backend on purpose.
#[derive(Debug, Clone, Copy)]
pub enum SecretKey<'a> {
    /// The scalar itself, in memory.
    ///
    /// The only option a software implementation has, and the only one that
    /// forfeits key custody: the bytes are addressable, so anything that can
    /// read memory can read the key.
    Bytes(&'a [u8; KEY_LEN]),
    /// A key held inside the accelerator, named by slot.
    ///
    /// The scalar is never returned, and on most parts cannot be. Backends
    /// without key custody return [`Error::Unsupported`], which is what every
    /// software default below does. Storage is not enough: a part that can
    /// hold a key but not compute with it in place has nothing to name here.
    Slot(u16),
}

/// The cryptographic primitives this stack needs.
///
/// Implement it to route any subset onto hardware or onto a vetted library.
/// Everything not overridden falls back to the portable software
/// implementation, so a backend that accelerates only SHA-256 really is a
/// short `impl` with one method.
///
/// # The shapes are the common ones, not one library's
///
/// The owner's decision of 2026-12-15 (`docs/CRYPTO-DEPENDENCY.md`) is that the
/// hand-written primitives in this crate are the **reference**, and which
/// provider an implementation runs is **not yet decided**: a crypto library,
/// a hardware engine, or a mix. So no method copies any one library's API.
/// Each takes the form the widely used libraries share for that primitive, so
/// that whichever is chosen, a provider is a thin adapter rather than a
/// translation:
///
/// - **a digest** of one contiguous input, returned whole;
/// - **a keystream** applied to a buffer in place;
/// - **an AEAD with a detached tag**: encrypt in place and write the tag
///   separately, or decrypt in place given the tag, with a fixed-length nonce
///   and associated data;
/// - **a signature check** of a message against a public key, failing with a
///   distinct error, and **a signature** over a message by a named key with
///   caller-supplied randomness;
/// - **an agreement** of a private key with a peer's public key.
///
/// Three choices here are this crate's own, each for a reason:
///
/// - **Keys are arguments, not state.** The backend is shared by reference
///   and holds no per-key state, and a private key is named by [`SecretKey`]
///   so a part can use one it never reveals.
/// - **Every method returns [`Result`]**, including the hashes, because a
///   companion chip on a bus can fail where a software digest cannot.
/// - **Randomness is passed as bytes**, not as a generator: this crate has no
///   generator and no global state, so the caller supplies 64 fresh bytes.
///
/// The trait depends on no crypto library. Every third-party one measured
/// keeps panic paths in the linked image, which `gates/check_rust_rules.sh`
/// refuses, and choosing one is the open decision.
pub trait Crypto {
    /// X25519 agreement.
    ///
    /// # Errors
    ///
    /// [`Error::SmallOrderPeer`] for a small-order `peer`,
    /// [`Error::Unsupported`] for a [`SecretKey::Slot`] this backend does not
    /// hold, [`Error::Hardware`] for a peripheral or bus failure.
    fn x25519(&self, secret: SecretKey<'_>, peer: &[u8; KEY_LEN]) -> Result<[u8; KEY_LEN], Error> {
        match secret {
            SecretKey::Bytes(s) => x25519::x25519(s, peer).ok_or(Error::SmallOrderPeer),
            SecretKey::Slot(_) => Err(Error::Unsupported),
        }
    }

    /// The public key for a secret key.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a [`SecretKey::Slot`] this backend does not
    /// hold, [`Error::Hardware`] for a peripheral or bus failure.
    fn public_key(&self, secret: SecretKey<'_>) -> Result<[u8; KEY_LEN], Error> {
        match secret {
            SecretKey::Bytes(s) => Ok(x25519::public_key(s)),
            SecretKey::Slot(_) => Err(Error::Unsupported),
        }
    }

    /// SHA-256 of `data`, used for the direct-message key derivation.
    ///
    /// One-shot rather than streaming, as `Digest::digest` is: every use in
    /// this stack hashes a short, contiguous input, and a streaming hardware
    /// digest is a poor fit for a seam that must also be implementable by a
    /// companion chip over a bus.
    ///
    /// # Errors
    ///
    /// [`Error::Hardware`] for a peripheral or bus failure.
    fn sha256(&self, data: &[u8]) -> Result<[u8; sha256::DIGEST_LEN], Error> {
        Ok(sha256::sha256(data))
    }

    /// SHA-512 of `data`.
    ///
    /// # Errors
    ///
    /// [`Error::Hardware`] for a peripheral or bus failure.
    fn sha512(&self, data: &[u8]) -> Result<[u8; sha512::DIGEST_LEN], Error> {
        Ok(sha512::sha512(data))
    }

    /// AES-128-CTR over channel traffic, applied to `buffer` in place.
    ///
    /// Encryption and decryption are the same operation.
    ///
    /// # Errors
    ///
    /// [`Error::Hardware`] for a peripheral or bus failure.
    fn aes128_ctr_apply_keystream(&self, key: &[u8; 16], iv: &[u8; 16], buffer: &mut [u8]) -> Result<(), Error> {
        crypto::ctr_apply(key, iv, buffer);
        Ok(())
    }

    /// AES-256-CCM encryption of `buffer` in place, writing the tag to `tag`.
    ///
    /// `tag.len()` is the tag length: 8 for a Meshtastic direct message.
    ///
    /// # Errors
    ///
    /// [`Error::Ccm`] for a tag length CCM does not define,
    /// [`Error::Hardware`] for a peripheral or bus failure.
    fn aes256_ccm_encrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce: &[u8; CCM_NONCE_LEN],
        associated_data: &[u8],
        buffer: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        crypto::ccm_encrypt_in_place_detached(key, nonce, associated_data, buffer, tag).map_err(Error::Ccm)
    }

    /// AES-256-CCM decryption of `buffer` in place, checking `tag`.
    ///
    /// # Errors
    ///
    /// [`CcmError::Unauthentic`] if the tag does not verify — and a backend
    /// **must** preserve that: returning plaintext for a bad tag turns an
    /// authenticated path into an unauthenticated one. A tag failure is also
    /// never [`Error::Hardware`]; reporting it as a retryable fault invites a
    /// caller to retry its way past authentication.
    fn aes256_ccm_decrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce: &[u8; CCM_NONCE_LEN],
        associated_data: &[u8],
        buffer: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        crypto::ccm_decrypt_in_place_detached(key, nonce, associated_data, buffer, tag).map_err(Error::Ccm)
    }

    /// Verify an XEdDSA signature over `message` under an X25519 public key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`] if it does not verify — never
    /// [`Error::Hardware`], for the same reason as a CCM tag —
    /// and [`Error::Hardware`] for a peripheral or bus failure.
    fn xeddsa_verify(
        &self,
        public: &[u8; KEY_LEN],
        message: &[u8],
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), Error> {
        if xeddsa::verify(public, message, signature) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    /// Sign `message` with an X25519 private key, as XEdDSA specifies.
    ///
    /// `random` must be 64 fresh bytes from a cryptographic generator; see
    /// [`crate::xeddsa::sign`].
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a [`SecretKey::Slot`] this backend does not
    /// hold, [`Error::Hardware`] for a peripheral or bus failure.
    fn xeddsa_sign(
        &self,
        secret: SecretKey<'_>,
        message: &[u8],
        random: &[u8; RANDOM_LEN],
    ) -> Result<[u8; SIGNATURE_LEN], Error> {
        match secret {
            SecretKey::Bytes(s) => Ok(xeddsa::sign(s, message, random)),
            SecretKey::Slot(_) => Err(Error::Unsupported),
        }
    }
}

/// Seal `buf[..msg_len]` in place through `crypto` and append a `tag_len`-byte
/// tag after it, returning the total length: the layout a Meshtastic direct
/// message and the groups envelope carry.
///
/// The provider's CCM takes the tag detached; this is the adapter for
/// a tag that travels at the end of the message. It copies the tag through a
/// one-block buffer rather than splitting `buf`, because `split_at_mut` keeps
/// a panic path in the built object that `gates/check_rust_rules.sh` refuses.
///
/// # Errors
///
/// [`Error::Ccm`] with [`CcmError::TooShort`] if `buf` cannot hold the
/// message and tag, [`CcmError::BadTagLen`] for a tag length CCM does not
/// define, and whatever the provider reports.
pub fn ccm_seal_appending_tag(
    crypto: &(impl Crypto + ?Sized),
    key: &[u8; 32],
    nonce: &[u8; CCM_NONCE_LEN],
    associated_data: &[u8],
    buf: &mut [u8],
    msg_len: usize,
    tag_len: usize,
) -> Result<usize, Error> {
    let total = msg_len.checked_add(tag_len).ok_or(Error::Ccm(CcmError::TooShort))?;
    if buf.len() < total {
        return Err(Error::Ccm(CcmError::TooShort));
    }
    let mut tag = [0u8; crypto::BLOCK];
    let tag = tag.get_mut(..tag_len).ok_or(Error::Ccm(CcmError::BadTagLen))?;
    let body = buf.get_mut(..msg_len).ok_or(Error::Ccm(CcmError::TooShort))?;
    crypto.aes256_ccm_encrypt_in_place_detached(key, nonce, associated_data, body, tag)?;
    let dst = buf.get_mut(msg_len..total).ok_or(Error::Ccm(CcmError::TooShort))?;
    for (d, s) in dst.iter_mut().zip(tag.iter()) {
        *d = *s;
    }
    Ok(total)
}

/// Open `buf`, which is `ciphertext || tag`, in place through `crypto`,
/// returning the plaintext length. The counterpart of
/// [`ccm_seal_appending_tag`].
///
/// # Errors
///
/// [`Error::Ccm`] with [`CcmError::TooShort`] if `buf` is shorter than the
/// tag, [`CcmError::BadTagLen`] for a tag length CCM does not define,
/// [`CcmError::Unauthentic`] for a tag that does not verify, and whatever the
/// provider reports.
pub fn ccm_open_appended_tag(
    crypto: &(impl Crypto + ?Sized),
    key: &[u8; 32],
    nonce: &[u8; CCM_NONCE_LEN],
    associated_data: &[u8],
    buf: &mut [u8],
    tag_len: usize,
) -> Result<usize, Error> {
    let msg_len = buf.len().checked_sub(tag_len).ok_or(Error::Ccm(CcmError::TooShort))?;
    let mut tag = [0u8; crypto::BLOCK];
    let tag = tag.get_mut(..tag_len).ok_or(Error::Ccm(CcmError::BadTagLen))?;
    for (d, s) in tag.iter_mut().zip(buf.iter().skip(msg_len)) {
        *d = *s;
    }
    let body = buf.get_mut(..msg_len).ok_or(Error::Ccm(CcmError::TooShort))?;
    crypto.aes256_ccm_decrypt_in_place_detached(key, nonce, associated_data, body, tag)?;
    Ok(msg_len)
}

/// The portable implementation: this crate's hand-written primitives.
///
/// **It is the reference provider, not a recommendation for production.** By
/// the owner's decision of 2026-12-15 (`docs/CRYPTO-DEPENDENCY.md`) the
/// hand-written code is test and reference code, and which provider an
/// implementation should run is decided later. Until then it remains what
/// the convenience functions without a backend argument use, so no existing
/// caller changes.
///
/// Every method is the trait default, so this type exists to be named rather
/// than to add behaviour — and to make "no backend" an explicit choice at a
/// call site rather than an implicit one.
///
/// It has no key custody, so [`SecretKey::Slot`] is [`Error::Unsupported`] on
/// every path. Software cannot offer custody it does not have, and pretending
/// otherwise by accepting a slot number would be the worst outcome available.
#[derive(Debug, Clone, Copy, Default)]
pub struct Software;

impl Crypto for Software {}
