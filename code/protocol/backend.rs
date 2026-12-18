// SPDX-FileCopyrightText: 2026 Matthew Klapman
// SPDX-License-Identifier: Apache-2.0

//! Where a hardware crypto accelerator plugs in.
//!
//! tethermesh ships no cryptography: every operation the protocol needs is a
//! method of [`Crypto`], and the consumer implements it from a library, from
//! hardware, or both (`docs/CRYPTO-REQUIREMENTS.md`). The radio driver is the
//! consumer's for the same reason — tying the stack to one part would narrow
//! it for no benefit — and this is the seam that keeps that true for crypto.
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
//! The reason is **side-channel resistance**. Software on a general-purpose
//! core rarely guarantees it: this repository's own reference X25519
//! (`crate::x25519`, built for tests only) states plainly that its
//! constant-time property is a strong expectation rather than a guarantee,
//! because Rust cannot express "do not turn this mask into a branch" and
//! nothing here verifies the emitted code. Hardware designed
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
//! Every method is required, and each is one primitive, so a provider can put
//! on silicon exactly what its part covers and forward the rest to a library.
//! That is not a stylistic choice — parts differ sharply in what they
//! accelerate, and a coarser seam would force implementers to either
//! reimplement everything or use none of it.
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

/// Length of an X25519 key, private or public, and of an agreement.
pub const KEY_LEN: usize = 32;
/// Length of a SHA-256 digest.
pub const SHA256_LEN: usize = 32;
/// Length of a SHA-512 digest.
pub const SHA512_LEN: usize = 64;
/// Length of an XEdDSA signature.
pub const SIGNATURE_LEN: usize = 64;
/// Bytes of caller-supplied randomness an XEdDSA signature takes.
pub const RANDOM_LEN: usize = 64;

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
    /// without key custody return [`Error::Unsupported`], as the reference
    /// provider does. Storage is not enough: a part that can
    /// hold a key but not compute with it in place has nothing to name here.
    Slot(u16),
}

/// The cryptographic primitives this stack needs.
///
/// **The consumer implements it**, over a vetted library, hardware, or a mix:
/// this crate is the protocol and ships no crypto of its own. Every method is
/// required. `docs/CRYPTO-REQUIREMENTS.md` states exactly what each must do,
/// with the test vectors that settle it, and lists libraries that may serve.
/// A backend that accelerates only some primitives forwards the rest to its
/// library of choice.
///
/// # The shapes are the common ones, not one library's
///
/// The owner's decisions of 2026-12-15 and 2026-12-16
/// (`docs/CRYPTO-DEPENDENCY.md`) are that the hand-written primitives in this
/// crate are the **reference**, built for tests only, and that the provider is
/// the consumer's choice: a crypto library, a hardware engine, or a mix. So no
/// method copies any one library's API.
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
/// The trait depends on no crypto library. Whether a provider keeps panic
/// paths, allocates or runs in constant time is the consumer's to establish
/// for the provider it chooses; `docs/CRYPTO-REQUIREMENTS.md` says what this
/// crate holds itself to and what was measured of some candidates.
pub trait Crypto {
    /// X25519 agreement.
    ///
    /// # Errors
    ///
    /// [`Error::SmallOrderPeer`] for a small-order `peer`,
    /// [`Error::Unsupported`] for a [`SecretKey::Slot`] this backend does not
    /// hold, [`Error::Hardware`] for a peripheral or bus failure.
    fn x25519(&self, secret: SecretKey<'_>, peer: &[u8; KEY_LEN]) -> Result<[u8; KEY_LEN], Error>;

    /// The public key for a secret key.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a [`SecretKey::Slot`] this backend does not
    /// hold, [`Error::Hardware`] for a peripheral or bus failure.
    fn public_key(&self, secret: SecretKey<'_>) -> Result<[u8; KEY_LEN], Error>;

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
    fn sha256(&self, data: &[u8]) -> Result<[u8; SHA256_LEN], Error>;

    /// SHA-512 of `data`.
    ///
    /// # Errors
    ///
    /// [`Error::Hardware`] for a peripheral or bus failure.
    fn sha512(&self, data: &[u8]) -> Result<[u8; SHA512_LEN], Error>;

    /// AES-128-CTR over channel traffic, applied to `buffer` in place.
    ///
    /// Encryption and decryption are the same operation.
    ///
    /// # Errors
    ///
    /// [`Error::Hardware`] for a peripheral or bus failure.
    fn aes128_ctr_apply_keystream(&self, key: &[u8; 16], iv: &[u8; 16], buffer: &mut [u8]) -> Result<(), Error>;

    /// AES-256-CTR over channel traffic, applied to `buffer` in place: the
    /// channel cipher when the channel's PSK is 32 bytes.
    ///
    /// Same counter block and increment as the AES-128 operation; only the
    /// block cipher differs. A provider for a node that never joins an AES-256
    /// channel may return [`Error::Unsupported`], and frames on such a channel
    /// then fail with that error rather than with wrong plaintext.
    ///
    /// # Errors
    ///
    /// [`Error::Hardware`] for a peripheral or bus failure,
    /// [`Error::Unsupported`] if the provider has no AES-256-CTR.
    fn aes256_ctr_apply_keystream(&self, key: &[u8; 32], iv: &[u8; 16], buffer: &mut [u8]) -> Result<(), Error>;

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
    ) -> Result<(), Error>;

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
    ) -> Result<(), Error>;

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
    ) -> Result<(), Error>;

    /// Sign `message` with an X25519 private key, as XEdDSA specifies.
    ///
    /// `random` must be 64 fresh bytes from a cryptographic generator, as
    /// XEdDSA specifies.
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
    ) -> Result<[u8; SIGNATURE_LEN], Error>;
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

/// The reference provider: this crate's hand-written primitives.
///
/// **Test and reference code, never a consumer's provider.** By the owner's
/// decisions of 2026-12-15 and 2026-12-16 (`docs/CRYPTO-DEPENDENCY.md`) it
/// exists to check this crate bit for bit against the reference
/// implementation and published vectors, and is built only with the
/// `reference-crypto` feature, which this crate's own tests turn on, or under
/// Kani. A consumer implements [`Crypto`] itself.
///
/// It has no key custody, so [`SecretKey::Slot`] is [`Error::Unsupported`] on
/// every path. Software cannot offer custody it does not have, and pretending
/// otherwise by accepting a slot number would be the worst outcome available.
#[cfg(any(feature = "reference-crypto", kani))]
#[derive(Debug, Clone, Copy, Default)]
pub struct Software;

#[cfg(any(feature = "reference-crypto", kani))]
impl Crypto for Software {
    fn x25519(&self, secret: SecretKey<'_>, peer: &[u8; KEY_LEN]) -> Result<[u8; KEY_LEN], Error> {
        match secret {
            SecretKey::Bytes(s) => crate::x25519::x25519(s, peer).ok_or(Error::SmallOrderPeer),
            SecretKey::Slot(_) => Err(Error::Unsupported),
        }
    }

    fn public_key(&self, secret: SecretKey<'_>) -> Result<[u8; KEY_LEN], Error> {
        match secret {
            SecretKey::Bytes(s) => Ok(crate::x25519::public_key(s)),
            SecretKey::Slot(_) => Err(Error::Unsupported),
        }
    }

    fn sha256(&self, data: &[u8]) -> Result<[u8; SHA256_LEN], Error> {
        Ok(crate::sha256::sha256(data))
    }

    fn sha512(&self, data: &[u8]) -> Result<[u8; SHA512_LEN], Error> {
        Ok(crate::sha512::sha512(data))
    }

    fn aes128_ctr_apply_keystream(&self, key: &[u8; 16], iv: &[u8; 16], buffer: &mut [u8]) -> Result<(), Error> {
        crypto::ctr_apply(key, iv, buffer);
        Ok(())
    }

    fn aes256_ctr_apply_keystream(&self, key: &[u8; 32], iv: &[u8; 16], buffer: &mut [u8]) -> Result<(), Error> {
        crypto::ctr256_apply(key, iv, buffer);
        Ok(())
    }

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

    fn xeddsa_verify(&self, public: &[u8; KEY_LEN], message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> Result<(), Error> {
        if crate::xeddsa::verify(public, message, signature) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    fn xeddsa_sign(&self, secret: SecretKey<'_>, message: &[u8], random: &[u8; RANDOM_LEN]) -> Result<[u8; SIGNATURE_LEN], Error> {
        match secret {
            SecretKey::Bytes(s) => Ok(crate::xeddsa::sign(s, message, random)),
            SecretKey::Slot(_) => Err(Error::Unsupported),
        }
    }
}
