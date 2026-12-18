// SPDX-FileCopyrightText: 2026 Matthew Klapman
// SPDX-License-Identifier: Apache-2.0

//! A crypto provider built only on third-party crates, behind the same
//! `backend::Crypto` trait as the hand-written one.
//!
//! By the owner's decision of 2026-12-15 (`docs/CRYPTO-DEPENDENCY.md`), this
//! crate's hand-written primitives are the reference, and the trait takes the
//! forms widely used libraries share, so a vetted library can be plugged in.
//! This file is the evidence for both halves of that claim. The crates below
//! were used because the tests already depended on them; they are **not** a
//! choice of provider, which is the consumer's (`docs/CRYPTO-REQUIREMENTS.md`).
//!
//! - **The shapes line up.** Every method of [`ThirdParty`] is a few lines
//!   forwarding to RustCrypto (`sha2`, `aes`, `ctr`, `ccm`) or dalek
//!   (`x25519-dalek`, `ed25519-dalek`, `curve25519-dalek`), with no
//!   translation of the data in between.
//! - **The answers line up.** Frames, CCM tags, digests, agreements and XEdDSA
//!   signatures come out byte-identical from both providers, on random inputs
//!   and on traffic a stock node put on the air.
//!
//! The crates here are dev-dependencies. Nothing shipped links them.

use aes::cipher::{KeyIvInit, StreamCipher};
use ccm::aead::{generic_array::GenericArray, AeadInPlace, KeyInit};
use ccm::consts::{U13, U8};
use curve25519_dalek::{edwards::EdwardsPoint, montgomery::MontgomeryPoint, scalar::Scalar};
use ed25519_dalek::Verifier;
use rand::{Rng, RngCore, SeedableRng};
use sha2::{Digest, Sha256, Sha512};

use tethermesh::backend::{Crypto, Error, SecretKey, Software};
use tethermesh::crypto::{expand_psk, CcmError, Psk, CCM_NONCE_LEN, CCM_TAG_LEN};
use tethermesh::frame;
use tethermesh::header::Header;
use tethermesh::message::PortNum;

use super::{hex_to_bytes, on_air_frames_with_plaintext};

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;
type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;
type Aes256Ccm8 = ccm::Ccm<aes::Aes256, U8, U13>;

/// The third-party provider. It supports the 8-byte CCM tag Meshtastic direct
/// messages use, because `ccm` fixes the tag length as a type.
pub(crate) struct ThirdParty;

impl Crypto for ThirdParty {
    fn x25519(&self, secret: SecretKey<'_>, peer: &[u8; 32]) -> Result<[u8; 32], Error> {
        let SecretKey::Bytes(s) = secret else { return Err(Error::Unsupported) };
        let shared = x25519_dalek::StaticSecret::from(*s).diffie_hellman(&x25519_dalek::PublicKey::from(*peer));
        if shared.was_contributory() {
            Ok(shared.to_bytes())
        } else {
            Err(Error::SmallOrderPeer)
        }
    }

    fn public_key(&self, secret: SecretKey<'_>) -> Result<[u8; 32], Error> {
        let SecretKey::Bytes(s) = secret else { return Err(Error::Unsupported) };
        Ok(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*s)).to_bytes())
    }

    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], Error> {
        Ok(Sha256::digest(data).into())
    }

    fn sha512(&self, data: &[u8]) -> Result<[u8; 64], Error> {
        Ok(Sha512::digest(data).into())
    }

    fn aes128_ctr_apply_keystream(&self, key: &[u8; 16], iv: &[u8; 16], buffer: &mut [u8]) -> Result<(), Error> {
        Aes128Ctr::new(key.into(), iv.into()).apply_keystream(buffer);
        Ok(())
    }

    fn aes256_ctr_apply_keystream(&self, key: &[u8; 32], iv: &[u8; 16], buffer: &mut [u8]) -> Result<(), Error> {
        Aes256Ctr::new(key.into(), iv.into()).apply_keystream(buffer);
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
        if tag.len() != CCM_TAG_LEN {
            return Err(Error::Unsupported);
        }
        let t = Aes256Ccm8::new(key.into())
            .encrypt_in_place_detached(nonce.into(), associated_data, buffer)
            .map_err(|_| Error::Unsupported)?;
        tag.copy_from_slice(&t);
        Ok(())
    }

    fn aes256_ccm_decrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce: &[u8; CCM_NONCE_LEN],
        associated_data: &[u8],
        buffer: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        if tag.len() != CCM_TAG_LEN {
            return Err(Error::Unsupported);
        }
        Aes256Ccm8::new(key.into())
            .decrypt_in_place_detached(nonce.into(), associated_data, buffer, GenericArray::from_slice(tag))
            .map_err(|_| Error::Ccm(CcmError::Unauthentic))
    }

    fn xeddsa_verify(&self, public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
        // XEdDSA verification is Ed25519 verification under the Edwards form
        // of the X25519 key, with sign bit 0.
        let edwards = MontgomeryPoint(*public).to_edwards(0).ok_or(Error::InvalidSignature)?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&edwards.compress().to_bytes()).map_err(|_| Error::InvalidSignature)?;
        key.verify(message, &ed25519_dalek::Signature::from_bytes(signature)).map_err(|_| Error::InvalidSignature)
    }

    fn xeddsa_sign(&self, secret: SecretKey<'_>, message: &[u8], random: &[u8; 64]) -> Result<[u8; 64], Error> {
        let SecretKey::Bytes(s) = secret else { return Err(Error::Unsupported) };
        // XEdDSA's calculate_key_pair: clamp, then negate the scalar when the
        // Edwards public key would have sign bit 1.
        let a0 = Scalar::from_bytes_mod_order(s.map_clamp());
        let big_a = EdwardsPoint::mul_base(&a0).compress().to_bytes();
        let a = if big_a[31] >> 7 == 1 { -a0 } else { a0 };
        let mut a_enc = big_a;
        a_enc[31] &= 0x7f;
        let mut prefix = [0xffu8; 32];
        prefix[0] = 0xfe;
        let r = Scalar::from_hash(Sha512::new().chain_update(prefix).chain_update(a.as_bytes()).chain_update(message).chain_update(random));
        let r_enc = EdwardsPoint::mul_base(&r).compress().to_bytes();
        let h = Scalar::from_hash(Sha512::new().chain_update(r_enc).chain_update(a_enc).chain_update(message));
        let s = r + h * a;
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&r_enc);
        out[32..].copy_from_slice(s.as_bytes());
        Ok(out)
    }
}

/// X25519 clamping, as RFC 7748 defines it.
trait Clamp {
    fn map_clamp(&self) -> [u8; 32];
}

impl Clamp for [u8; 32] {
    fn map_clamp(&self) -> [u8; 32] {
        let mut k = *self;
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        k
    }
}

fn rng() -> rand::rngs::StdRng {
    rand::rngs::StdRng::seed_from_u64(0x7e7e_2026_1215)
}

#[test]
fn both_providers_give_the_same_digests() {
    let mut r = rng();
    for len in 0..300 {
        let mut data = vec![0u8; len];
        r.fill_bytes(&mut data);
        assert_eq!(Software.sha256(&data), ThirdParty.sha256(&data), "sha256 at {len}");
        assert_eq!(Software.sha512(&data), ThirdParty.sha512(&data), "sha512 at {len}");
    }
}

#[test]
fn both_providers_agree_on_x25519() {
    let mut r = rng();
    for _ in 0..100 {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        r.fill_bytes(&mut a);
        r.fill_bytes(&mut b);
        let pa = Software.public_key(SecretKey::Bytes(&a)).unwrap();
        assert_eq!(Ok(pa), ThirdParty.public_key(SecretKey::Bytes(&a)));
        let pb = ThirdParty.public_key(SecretKey::Bytes(&b)).unwrap();
        assert_eq!(Software.x25519(SecretKey::Bytes(&a), &pb), ThirdParty.x25519(SecretKey::Bytes(&a), &pb));
    }
    // The small-order refusal is the same finding from both.
    assert_eq!(ThirdParty.x25519(SecretKey::Bytes(&[1u8; 32]), &[0u8; 32]), Err(Error::SmallOrderPeer));
    assert_eq!(Software.x25519(SecretKey::Bytes(&[1u8; 32]), &[0u8; 32]), Err(Error::SmallOrderPeer));
}

#[test]
fn both_providers_seal_identically_and_open_each_others_messages() {
    let mut r = rng();
    for i in 0..200 {
        let (mut key, mut nonce) = ([0u8; 32], [0u8; CCM_NONCE_LEN]);
        r.fill_bytes(&mut key);
        r.fill_bytes(&mut nonce);
        let mut aad = vec![0u8; r.gen_range(0..40)];
        r.fill_bytes(&mut aad);
        let mut plain = vec![0u8; r.gen_range(0..240)];
        r.fill_bytes(&mut plain);

        let (mut ours, mut theirs) = (plain.clone(), plain.clone());
        let (mut tag_ours, mut tag_theirs) = ([0u8; CCM_TAG_LEN], [0u8; CCM_TAG_LEN]);
        Software.aes256_ccm_encrypt_in_place_detached(&key, &nonce, &aad, &mut ours, &mut tag_ours).unwrap();
        ThirdParty.aes256_ccm_encrypt_in_place_detached(&key, &nonce, &aad, &mut theirs, &mut tag_theirs).unwrap();
        assert_eq!((&ours, tag_ours), (&theirs, tag_theirs), "case {i}: ciphertext or tag differ");

        // Each opens what the other sealed.
        Software.aes256_ccm_decrypt_in_place_detached(&key, &nonce, &aad, &mut theirs, &tag_theirs).unwrap();
        ThirdParty.aes256_ccm_decrypt_in_place_detached(&key, &nonce, &aad, &mut ours, &tag_ours).unwrap();
        assert_eq!((&ours, &theirs), (&plain, &plain), "case {i}: round trip");

        // And both refuse the same forgery.
        let mut sealed = plain.clone();
        let mut t = [0u8; CCM_TAG_LEN];
        Software.aes256_ccm_encrypt_in_place_detached(&key, &nonce, &aad, &mut sealed, &mut t).unwrap();
        t[0] ^= 1;
        let mut copy = sealed.clone();
        assert_eq!(
            ThirdParty.aes256_ccm_decrypt_in_place_detached(&key, &nonce, &aad, &mut copy, &t),
            Err(Error::Ccm(CcmError::Unauthentic))
        );
        assert_eq!(
            Software.aes256_ccm_decrypt_in_place_detached(&key, &nonce, &aad, &mut sealed, &t),
            Err(Error::Ccm(CcmError::Unauthentic))
        );
    }
}

#[test]
fn both_providers_build_and_read_the_same_frames() {
    let mut r = rng();
    for i in 0..100 {
        let mut key = [0u8; 16];
        r.fill_bytes(&mut key);
        let header = Header {
            to: r.gen(),
            from: r.gen(),
            id: r.gen(),
            hop_limit: 3,
            want_ack: false,
            via_mqtt: false,
            hop_start: 3,
            channel: r.gen(),
            next_hop: 0,
            relay_node: 0,
        };
        let mut plain = vec![0u8; r.gen_range(0..=frame::MAX_PAYLOAD)];
        r.fill_bytes(&mut plain);
        let extra = r.gen();
        let (mut a, mut b) = ([0u8; frame::MAX_FRAME], [0u8; frame::MAX_FRAME]);
        let n = frame::encode_with(&Software, &header, &plain, &key, extra, &mut a).unwrap();
        let m = frame::encode_with(&ThirdParty, &header, &plain, &key, extra, &mut b).unwrap();
        assert_eq!(a[..n], b[..m], "frame {i} differs");
        let (_, body) = frame::decode_in_place_with(&ThirdParty, &mut a[..n], &key, extra).unwrap();
        assert_eq!(body, &plain[..], "frame {i} did not round-trip across providers");
    }
}

#[test]
fn the_third_party_provider_reads_frames_a_stock_node_sent() {
    let Psk::Aes128(key) = expand_psk(&[0x01]).expect("default key") else { panic!("AES-128") };
    let frames = on_air_frames_with_plaintext();
    let mut text = 0;
    for (i, (portnum, hex, recorded)) in frames.iter().enumerate() {
        // Every captured frame decrypts to the same bytes through both.
        let (mut f, mut g) = (hex_to_bytes(hex), hex_to_bytes(hex));
        let (_, theirs) = frame::decode_in_place_with(&ThirdParty, &mut f, &key, 0).expect("decodes");
        let (_, ours) = frame::decode_in_place_with(&Software, &mut g, &key, 0).expect("decodes");
        assert_eq!(theirs, ours, "captured frame {i}");
        // The loader pairs a frame without a recorded plaintext with the next
        // one's, so only text frames, which all carry one, are compared with
        // the recording; captured_frames_decrypt_to_the_text_that_was_transmitted
        // in main.rs applies the same filter.
        if *portnum == PortNum::TEXT_MESSAGE_APP.0 {
            assert_eq!(theirs, &hex_to_bytes(recorded)[..], "captured text frame {i}");
            text += 1;
        }
    }
    assert!(text >= 3, "captured text frames: {text}");
}

#[test]
fn both_providers_make_the_same_xeddsa_signature_and_accept_each_others() {
    let mut r = rng();
    for i in 0..60 {
        let mut private = [0u8; 32];
        r.fill_bytes(&mut private);
        let mut random = [0u8; 64];
        r.fill_bytes(&mut random);
        let mut message = vec![0u8; r.gen_range(0..270)];
        r.fill_bytes(&mut message);
        let public = Software.public_key(SecretKey::Bytes(&private)).unwrap();

        // XEdDSA's nonce is a hash of the key, the message and the
        // randomness, so the same inputs give the same signature: equality,
        // not just mutual acceptance.
        let ours = Software.xeddsa_sign(SecretKey::Bytes(&private), &message, &random).unwrap();
        let theirs = ThirdParty.xeddsa_sign(SecretKey::Bytes(&private), &message, &random).unwrap();
        assert_eq!(ours, theirs, "signature {i} differs");
        assert_eq!(ThirdParty.xeddsa_verify(&public, &message, &ours), Ok(()));
        assert_eq!(Software.xeddsa_verify(&public, &message, &theirs), Ok(()));

        let mut bad = ours;
        bad[r.gen_range(0..64)] ^= 1 << r.gen_range(0..8);
        assert_eq!(ThirdParty.xeddsa_verify(&public, &message, &bad), Err(Error::InvalidSignature));
        assert_eq!(Software.xeddsa_verify(&public, &message, &bad), Err(Error::InvalidSignature));
    }
}

/// A provider whose every primitive reports a hardware fault.
struct Failing;

impl Crypto for Failing {
    fn x25519(&self, _: SecretKey<'_>, _: &[u8; 32]) -> Result<[u8; 32], Error> {
        Err(Error::Hardware)
    }
    fn public_key(&self, _: SecretKey<'_>) -> Result<[u8; 32], Error> {
        Err(Error::Hardware)
    }
    fn sha256(&self, _: &[u8]) -> Result<[u8; 32], Error> {
        Err(Error::Hardware)
    }
    fn sha512(&self, _: &[u8]) -> Result<[u8; 64], Error> {
        Err(Error::Hardware)
    }
    fn aes128_ctr_apply_keystream(&self, _: &[u8; 16], _: &[u8; 16], _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Hardware)
    }
    fn aes256_ctr_apply_keystream(&self, _: &[u8; 32], _: &[u8; 16], _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Hardware)
    }
    fn aes256_ccm_encrypt_in_place_detached(&self, _: &[u8; 32], _: &[u8; CCM_NONCE_LEN], _: &[u8], _: &mut [u8], _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Hardware)
    }
    fn aes256_ccm_decrypt_in_place_detached(&self, _: &[u8; 32], _: &[u8; CCM_NONCE_LEN], _: &[u8], _: &mut [u8], _: &[u8]) -> Result<(), Error> {
        Err(Error::Hardware)
    }
    fn xeddsa_verify(&self, _: &[u8; 32], _: &[u8], _: &[u8; 64]) -> Result<(), Error> {
        Err(Error::Hardware)
    }
    fn xeddsa_sign(&self, _: SecretKey<'_>, _: &[u8], _: &[u8; 64]) -> Result<[u8; 64], Error> {
        Err(Error::Hardware)
    }
}

#[test]
fn every_routed_path_uses_the_provider_it_is_given() {
    // If a path quietly called the hand-written code instead of the provider,
    // the agreement tests above would still pass: both give the same bytes.
    // A provider that fails every call is what tells the two apart.
    use tethermesh::message::Data;
    use tethermesh::packet_signature::{self, Envelope};

    let header = Header {
        to: 0xffff_ffff,
        from: 0x1234_5678,
        id: 42,
        hop_limit: 3,
        want_ack: false,
        via_mqtt: false,
        hop_start: 3,
        channel: 8,
        next_hop: 0,
        relay_node: 0,
    };
    let mut out = [0u8; frame::MAX_FRAME];
    assert_eq!(frame::encode_with(&Failing, &header, b"hi", &[1u8; 16], 0, &mut out), Err(frame::Error::Crypto(Error::Hardware)));
    let n = frame::encode(&header, b"hi", &[1u8; 16], 0, &mut out).expect("software encode");
    assert_eq!(frame::decode_in_place_with(&Failing, &mut out[..n], &[1u8; 16], 0).map(|_| ()), Err(frame::Error::Crypto(Error::Hardware)));

    let env = Envelope { from: 1, to: 2, id: 3 };
    let signed = Data { portnum: 1, payload: b"x", xeddsa_signature: &[7u8; 64], ..Default::default() };
    assert_eq!(packet_signature::check(&Failing, &[9u8; 32], &env, &signed), Err(Error::Hardware));
    assert_eq!(packet_signature::sign(&Failing, SecretKey::Bytes(&[5u8; 32]), &env, &signed, &[0u8; 64]), Err(Error::Hardware));
    // An unsigned packet needs no arithmetic, so the provider is not asked.
    let unsigned = Data { portnum: 1, payload: b"x", ..Default::default() };
    assert_eq!(packet_signature::check(&Failing, &[9u8; 32], &env, &unsigned), Ok(tethermesh::packet_signature::Verdict::Unsigned));
}
