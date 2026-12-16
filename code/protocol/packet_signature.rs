// SPDX-FileCopyrightText: 2026 Matthew Klapman
// SPDX-License-Identifier: Apache-2.0

//! Packet signatures: which bytes a signature covers, and what a receiver does
//! with the result. Firmware 2.8 and later.
//!
//! The cryptography is XEdDSA, through `backend::Crypto`. This module is the wire binding, and
//! every rule in it comes from one of two places, recorded in
//! `docs/WIRE_REFERENCE.md` with its source:
//!
//! * the published encryption reference on meshtastic.org, which states the
//!   signed-bytes layout and the acceptance rules; and
//! * signatures captured from a stock 2.8.3 node, which verify against that
//!   layout and against nothing else that was tried.
//!
//! # The signed bytes
//!
//! ```text
//! version(1) | from(4) | id(4) | to(4) | portnum(4) | request_id(4)
//!            | reply_id(4) | emoji(4) | bitfield(4) | flags(1) | payload(N)
//! ```
//!
//! `version` is 1. Integers are little-endian: the documentation does not say,
//! and the captures settle it. In `flags`, bit 0 is `want_response` and bit 1
//! records whether `bitfield` is present. The channel, the hop fields,
//! `next_hop` and `relay_node` are not covered, because relays change them,
//! so a relayed copy verifies exactly as the original did.
//!
//! **Observed, and not:** every captured signature had `bitfield` present and
//! `want_response` clear. The two flag bits, and `bitfield` contributing zero
//! when absent, follow the documentation and have not yet been seen on the wire.

use crate::backend::{Crypto, Error, SecretKey};
use crate::frame::MAX_PAYLOAD;
use crate::message::Data;
use crate::backend::{KEY_LEN, RANDOM_LEN, SIGNATURE_LEN};

/// The first signed byte.
pub const SIGNED_VERSION: u8 = 1;

/// Signed bytes before the payload: the version byte, eight little-endian
/// `u32` fields and the flags byte.
pub const SIGNED_PREFIX_LEN: usize = 1 + 8 * 4 + 1;

/// The most signed bytes a packet can have: the prefix and the largest
/// payload the wire carries.
pub const SIGNED_MAX: usize = SIGNED_PREFIX_LEN + MAX_PAYLOAD;

/// Which packet a signature belongs to. These come from the packet header, not
/// from [`Data`], so they are passed alongside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    /// The originating node.
    pub from: u32,
    /// The destination node, `0xFFFF_FFFF` for a broadcast.
    pub to: u32,
    /// The packet id.
    pub id: u32,
}

/// What a received packet's signature field says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// No signature. What happens next is `packet_signature_policy`'s call.
    Unsigned,
    /// A signature that verifies under the sender's key.
    Valid,
    /// A 64-byte signature that does not verify. The documented rule is to
    /// drop the packet, under every policy.
    Invalid,
    /// A signature field that is neither empty nor 64 bytes. Also dropped.
    Malformed,
}

/// Append `bytes` at `*at`, or report that they do not fit.
fn put(out: &mut [u8], at: &mut usize, bytes: &[u8]) -> bool {
    let Some(end) = at.checked_add(bytes.len()) else {
        return false;
    };
    let Some(dst) = out.get_mut(*at..end) else {
        return false;
    };
    for (d, s) in dst.iter_mut().zip(bytes.iter()) {
        *d = *s;
    }
    *at = end;
    true
}

/// The bytes a packet signature covers, assembled into `out`.
///
/// Contiguous, because the provider's verify and sign take one message.
/// `None` for a payload longer than the wire carries, which no Meshtastic
/// packet has.
#[must_use]
pub fn signed_bytes<'b>(env: &Envelope, data: &Data<'_>, out: &'b mut [u8; SIGNED_MAX]) -> Option<&'b [u8]> {
    let flags = u8::from(data.want_response) | (u8::from(data.bitfield.is_some()) << 1);
    let mut n = 0usize;
    let ok = put(out, &mut n, &[SIGNED_VERSION])
        && put(out, &mut n, &env.from.to_le_bytes())
        && put(out, &mut n, &env.id.to_le_bytes())
        && put(out, &mut n, &env.to.to_le_bytes())
        && put(out, &mut n, &data.portnum.to_le_bytes())
        && put(out, &mut n, &data.request_id.to_le_bytes())
        && put(out, &mut n, &data.reply_id.to_le_bytes())
        && put(out, &mut n, &data.emoji.to_le_bytes())
        && put(out, &mut n, &data.bitfield.unwrap_or(0).to_le_bytes())
        && put(out, &mut n, &[flags])
        && put(out, &mut n, data.payload);
    if ok {
        out.get(..n)
    } else {
        None
    }
}

/// What the signature field's length alone says, before any arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape<'a> {
    /// Empty: the packet is unsigned.
    Absent,
    /// Exactly 64 bytes: a candidate to verify.
    Candidate(&'a [u8; SIGNATURE_LEN]),
    /// Any other length.
    Malformed,
}

/// Classify a signature field by length. Separate from [`check`] so that the
/// rule "a hostile length never reaches the curve arithmetic" is a property of
/// one small function, which the Kani harness
/// `a_signature_of_any_wrong_length_is_malformed` proves for every length.
#[must_use]
pub fn shape(field: &[u8]) -> Shape<'_> {
    if field.is_empty() {
        return Shape::Absent;
    }
    match <&[u8; SIGNATURE_LEN]>::try_from(field) {
        Ok(sig) => Shape::Candidate(sig),
        Err(_) => Shape::Malformed,
    }
}

/// Check the signature carried in `data` against the sender's X25519 public
/// key, through `crypto`.
///
/// # Errors
///
/// [`Error::Unsupported`] for a payload longer than the wire carries, and
/// whatever the provider reports for its own failure, such as
/// [`Error::Hardware`]. A signature that does not verify is not an error: it
/// is [`Verdict::Invalid`].
pub fn check(
    crypto: &(impl Crypto + ?Sized),
    sender_key: &[u8; KEY_LEN],
    env: &Envelope,
    data: &Data<'_>,
) -> Result<Verdict, Error> {
    let sig = match shape(data.xeddsa_signature) {
        Shape::Absent => return Ok(Verdict::Unsigned),
        Shape::Malformed => return Ok(Verdict::Malformed),
        Shape::Candidate(sig) => sig,
    };
    let mut buf = [0u8; SIGNED_MAX];
    let message = signed_bytes(env, data, &mut buf).ok_or(Error::Unsupported)?;
    match crypto.xeddsa_verify(sender_key, message, sig) {
        Ok(()) => Ok(Verdict::Valid),
        Err(Error::InvalidSignature) => Ok(Verdict::Invalid),
        Err(other) => Err(other),
    }
}

/// Sign a packet this node originates, through `crypto`. Any signature
/// already in `data` is ignored, because it is not part of the signed bytes.
///
/// `random` is 64 fresh bytes from a cryptographic generator; see
/// XEdDSA's `sign`. Whether to sign at all, which the documentation
/// ties to the packet fitting in one frame with its signature, is the
/// caller's decision: this crate does not know the frame budget at this layer.
///
/// # Errors
///
/// [`Error::Unsupported`] for a payload longer than the wire carries or a key
/// slot the provider does not hold, and whatever the provider reports for its
/// own failure.
pub fn sign(
    crypto: &(impl Crypto + ?Sized),
    private_key: SecretKey<'_>,
    env: &Envelope,
    data: &Data<'_>,
    random: &[u8; RANDOM_LEN],
) -> Result<[u8; SIGNATURE_LEN], Error> {
    let mut buf = [0u8; SIGNED_MAX];
    let message = signed_bytes(env, data, &mut buf).ok_or(Error::Unsupported)?;
    crypto.xeddsa_sign(private_key, message, random)
}

/// The node number a public key implies: CRC-32 of the 32 key bytes.
///
/// The documentation states that a node's number is the CRC-32 of its public
/// key, and that a signed NodeInfo from an unknown node is accepted as first
/// contact only when this matches the sender. Which CRC-32 it is (the IEEE
/// 802.3 polynomial, reflected, initial and final value all ones) was settled
/// by two nodes of a stock 2.8.3 build, whose numbers match it.
#[must_use]
pub fn node_num_for_key(public_key: &[u8; KEY_LEN]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in public_key {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Whether a signed NodeInfo may establish `public_key` for `from` on first
/// contact: the key must imply the sender's number and the signature must
/// verify under it. A packet from a node whose key is already stored is
/// checked with [`check`] instead, against the stored key.
///
/// # Errors
///
/// As [`check`], for a provider failure.
pub fn first_contact_acceptable(
    crypto: &(impl Crypto + ?Sized),
    public_key: &[u8; KEY_LEN],
    env: &Envelope,
    data: &Data<'_>,
) -> Result<bool, Error> {
    if node_num_for_key(public_key) != env.from {
        return Ok(false);
    }
    Ok(check(crypto, public_key, env, data)? == Verdict::Valid)
}
