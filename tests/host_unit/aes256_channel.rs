// SPDX-FileCopyrightText: 2026 Matthew Klapman
// SPDX-License-Identifier: Apache-2.0

//! Channels whose PSK is 32 bytes: AES-256-CTR.
//!
//! Three independent answers are checked here: the published SP 800-38A
//! vectors, frames a reference node put on the mesh under a 32-byte key
//! (`tests/captures/aes256_channel.json`, two builds), and a third-party
//! AES-256-CTR across random inputs. Each runs through the reference crypto
//! and through the third-party provider behind the same trait.

use std::fs;

use aes::cipher::{KeyIvInit, StreamCipher};
use rand::{Rng, RngCore, SeedableRng};

use tethermesh::backend::{Crypto, Software};
use tethermesh::channel::channel_hash;
use tethermesh::crypto::{expand_psk, Psk};
use tethermesh::frame::{self, ChannelKey};
use tethermesh::header::{Header, BROADCAST_ADDR, HEADER_LEN};

use super::provider::ThirdParty;
use super::{captures_dir, hex_to_bytes, json_str, json_u32, objects};

/// NIST SP 800-38A, F.5.5 CTR-AES256.Encrypt.
#[test]
fn aes256_ctr_matches_sp800_38a_f55_in_both_providers() {
    let key: [u8; 32] = hex_to_bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4").try_into().unwrap();
    let iv: [u8; 16] = hex_to_bytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").try_into().unwrap();
    let plain = hex_to_bytes(concat!(
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411e5fbc1191a0a52ef",
        "f69f2445df4f9b17ad2b417be66c3710",
    ));
    let want = hex_to_bytes(concat!(
        "601ec313775789a5b7a7f504bbf3d228",
        "f443e3ca4d62b59aca84e990cacaf5c5",
        "2b0930daa23de94ce87017ba2d84988d",
        "dfc9c58db67aada613c2dd08457941a6",
    ));
    for (name, p) in [("reference", &Software as &dyn Crypto), ("third-party", &ThirdParty)] {
        let mut buf = plain.clone();
        p.aes256_ctr_apply_keystream(&key, &iv, &mut buf).unwrap();
        assert_eq!(buf, want, "{name}: SP 800-38A F.5.5");
        p.aes256_ctr_apply_keystream(&key, &iv, &mut buf).unwrap();
        assert_eq!(buf, plain, "{name}: applying the keystream twice is the identity");
    }
}

/// The reference against `ctr::Ctr128BE<aes::Aes256>` across random keys,
/// lengths up to past a whole frame, and counter blocks placed so the
/// increment carries across bytes, and wraps the whole 128 bits.
#[test]
fn aes256_ctr_agrees_with_a_third_party_implementation_across_random_inputs() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xae5_256);
    for round in 0..600 {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 16];
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut iv);
        match round % 3 {
            0 => {}
            1 => iv[12..].fill(0xff),                    // carry out of the low word
            _ => iv.fill(0xff),                          // the full 128-bit wrap
        }
        let len = rng.gen_range(0..=300);
        let mut ours = vec![0u8; len];
        rng.fill_bytes(&mut ours);
        let mut theirs = ours.clone();
        Software.aes256_ctr_apply_keystream(&key, &iv, &mut ours).unwrap();
        ctr::Ctr128BE::<aes::Aes256>::new(&key.into(), &iv.into()).apply_keystream(&mut theirs);
        assert_eq!(ours, theirs, "round {round}, length {len}");
    }
}

struct Captured {
    header: Header,
    ciphertext: Vec<u8>,
    plaintext: Vec<u8>,
    text: String,
}

fn captured() -> ([u8; 32], Vec<Captured>) {
    let doc = fs::read_to_string(captures_dir().join("aes256_channel.json")).expect("fixture");
    let key: [u8; 32] = hex_to_bytes(json_str(&doc, "key_hex").expect("key_hex")).try_into().expect("32-byte key");
    let rows: Vec<Captured> = objects(&doc, "ciphertext_hex")
        .into_iter()
        .map(|row| Captured {
            header: Header {
                to: BROADCAST_ADDR,
                from: json_u32(row, "from").expect("from"),
                id: json_u32(row, "id").expect("id"),
                hop_limit: 3,
                hop_start: 3,
                channel: json_u32(row, "channel_hash").expect("channel_hash") as u8,
                ..Header::default()
            },
            ciphertext: hex_to_bytes(json_str(row, "ciphertext_hex").expect("ciphertext_hex")),
            plaintext: hex_to_bytes(json_str(row, "plaintext_hex").expect("plaintext_hex")),
            text: json_str(row, "text").expect("text").to_owned(),
        })
        .collect();
    // Three texts on each of two builds: one block, three, and eight.
    assert_eq!(rows.len(), 6, "fixture rows");
    assert!(rows.iter().any(|r| r.ciphertext.len() > 7 * 16), "a frame spanning many blocks");
    (key, rows)
}

/// A reference node's AES-256 frames: rebuilt byte for byte and decrypted,
/// through both providers, and the channel hash it put on them.
#[test]
fn a_reference_nodes_aes256_channel_frames_rebuild_and_decrypt_in_both_providers() {
    let (key, rows) = captured();
    let psk = expand_psk(&key).expect("32 bytes is a defined length");
    assert_eq!(psk, Psk::Aes256(key));
    assert_eq!(ChannelKey::from_psk(&psk), Some(ChannelKey::Aes256(&key)));

    for (name, p) in [("reference", &Software as &dyn Crypto), ("third-party", &ThirdParty)] {
        for r in &rows {
            assert_eq!(channel_hash(b"LongFast", &key), r.header.channel, "channel hash, {:?}", r.text);
            let text = r.text.as_bytes();
            assert!(r.plaintext.windows(text.len()).any(|w| w == text), "fixture plaintext carries its text");

            let mut out = [0u8; frame::MAX_FRAME];
            let n = frame::encode_with(p, &r.header, &r.plaintext, &key, 0, &mut out).unwrap();
            assert_eq!(&out[HEADER_LEN..n], &r.ciphertext[..], "{name}: the node's ciphertext, {:?}", r.text);

            let (h, plain) = frame::decode_in_place_with(p, &mut out[..n], &key, 0).unwrap();
            assert_eq!(h, r.header);
            assert_eq!(plain, &r.plaintext[..], "{name}: decrypted, {:?}", r.text);
        }
    }
}

/// The control the capture also ran: AES-128 under either half of the key
/// is not the channel cipher. This is the truncation the C key type made
/// before ABI 11, so it is checked through the frame API a caller would use.
#[test]
fn neither_half_of_a_32_byte_key_decrypts_an_aes256_frame() {
    let (key, rows) = captured();
    let first: [u8; 16] = key[..16].try_into().unwrap();
    let last: [u8; 16] = key[16..].try_into().unwrap();
    for r in &rows {
        for (half, k) in [("first", &first), ("last", &last)] {
            let mut buf = r.header.encode().to_vec();
            buf.extend_from_slice(&r.ciphertext);
            let (_, plain) = frame::decode_in_place(&mut buf, k, 0).unwrap();
            assert_ne!(plain, &r.plaintext[..], "the {half} 16 bytes decrypted {:?}", r.text);
        }
    }
}
