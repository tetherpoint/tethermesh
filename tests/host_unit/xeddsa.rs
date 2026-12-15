// SPDX-FileCopyrightText: 2026 Matthew Klapman
// SPDX-License-Identifier: Apache-2.0

//! SHA-512, XEdDSA and packet signatures, each against someone else's answer:
//!
//! * SHA-512 against the FIPS 180-4 examples, and against `sha2` at every
//!   length up to several blocks.
//! * Ed25519 verification against the RFC 8032 §7.1 vectors.
//! * Both directions against `ed25519-dalek` over random keys and messages:
//!   its signatures must verify here, and signatures made here must verify
//!   there, under the key XEdDSA's conversion produces.
//! * The packet layer against signatures a stock 2.8.3 node made, captured in
//!   `tests/captures/xeddsa_2_8_3.json`.

use std::fs;

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand::{Rng, RngCore, SeedableRng};
use sha2::Digest;

use tethermesh::crypto::{ctr_apply, nonce, DEFAULT_KEY};
use tethermesh::message::{Data, MeshPacket};
use tethermesh::packet_signature::{self, Envelope, Verdict};
use tethermesh::sha512::{sha512, Sha512};
use tethermesh::x25519::public_key;
use tethermesh::xeddsa::{edwards_from_montgomery, sign, verify, verify_ed25519};

use super::{captures_dir, hex_to_bytes, json_str, json_u32, objects};

use tethermesh::backend::{SecretKey, Software};

// The packet-signature functions take a crypto provider. These fixtures run
// them through the software provider, the reference this crate ships; the
// provider tests in main.rs show another provider gets the same answers.
fn ps_check(key: &[u8; 32], env: &Envelope, data: &Data<'_>) -> Verdict {
    packet_signature::check(&Software, key, env, data).expect("the software provider does not fail")
}

fn ps_sign(private: &[u8; 32], env: &Envelope, data: &Data<'_>, random: &[u8; 64]) -> [u8; 64] {
    packet_signature::sign(&Software, SecretKey::Bytes(private), env, data, random).expect("the software provider does not fail")
}

fn ps_first_contact(key: &[u8; 32], env: &Envelope, data: &Data<'_>) -> bool {
    packet_signature::first_contact_acceptable(&Software, key, env, data).expect("the software provider does not fail")
}

fn arr32(hex: &str) -> [u8; 32] {
    hex_to_bytes(hex).try_into().expect("32 bytes")
}

fn arr64(bytes: &[u8]) -> [u8; 64] {
    bytes.try_into().expect("64 bytes")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ── SHA-512 ─────────────────────────────────────────────────────────────────

#[test]
fn sha512_matches_the_fips_180_4_examples() {
    // FIPS 180-4's one-block ("abc") and two-block (896-bit) examples, and the
    // empty message, whose padding alone fills a block.
    let cases: [(&[u8], &str); 3] = [
        (b"", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"),
        (b"abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
        (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
         "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"),
    ];
    for (msg, want) in cases {
        assert_eq!(hex(&sha512(msg)), want, "message of {} bytes", msg.len());
    }
}

#[test]
fn sha512_agrees_with_an_independent_implementation_at_every_length() {
    // Every length through four blocks, which crosses each padding boundary
    // (111/112 bytes, where the length field stops fitting in the last block),
    // fed both whole and in uneven pieces.
    let mut rng = rand::rngs::StdRng::seed_from_u64(512);
    for len in 0..=512usize {
        let mut msg = vec![0u8; len];
        rng.fill_bytes(&mut msg);
        let want = sha2::Sha512::digest(&msg);
        assert_eq!(sha512(&msg)[..], want[..], "one-shot, length {len}");

        let mut h = Sha512::new();
        let mut rest = &msg[..];
        while !rest.is_empty() {
            let take = rng.gen_range(1..=rest.len().min(200));
            h.update(&rest[..take]);
            rest = &rest[take..];
        }
        assert_eq!(h.finalize()[..], want[..], "streamed, length {len}");
    }
}

// ── Ed25519 and XEdDSA ──────────────────────────────────────────────────────

/// RFC 8032 §7.1, the Ed25519 vectors: public key, message, signature.
const RFC8032: [(&str, &str, &str); 4] = [
    ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    // "TEST SHA(abc)": the message is SHA-512("abc"), 64 bytes.
    ("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"),
];

#[test]
fn ed25519_verification_accepts_the_rfc_8032_vectors() {
    for (pk, msg, sig) in RFC8032 {
        let sig = arr64(&hex_to_bytes(sig));
        assert!(verify_ed25519(&arr32(pk), &hex_to_bytes(msg), &sig), "vector with key {pk}");
    }
}

#[test]
fn ed25519_verification_rejects_every_single_bit_change() {
    // Every bit of the signature and of the message, and the key's sign bit.
    let (pk, msg, sig) = RFC8032[2];
    let pk = arr32(pk);
    let msg = hex_to_bytes(msg);
    let sig = arr64(&hex_to_bytes(sig));
    for bit in 0..512 {
        let mut s = sig;
        s[bit / 8] ^= 1 << (bit % 8);
        assert!(!verify_ed25519(&pk, &msg, &s), "signature bit {bit} flipped");
    }
    for bit in 0..msg.len() * 8 {
        let mut m = msg.clone();
        m[bit / 8] ^= 1 << (bit % 8);
        assert!(!verify_ed25519(&pk, &m, &sig), "message bit {bit} flipped");
    }
    let mut k = pk;
    k[31] ^= 0x80;
    assert!(!verify_ed25519(&k, &msg, &sig), "public key sign bit flipped");
}

#[test]
fn a_signature_with_s_at_or_above_the_group_order_is_rejected() {
    // s + q encodes the same group element in the equation, so an implementation
    // that does not insist on s < q accepts it. That is signature malleability.
    let (pk, msg, sig) = RFC8032[1];
    let sig = hex_to_bytes(sig);
    let q: [u8; 32] = arr32("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut s_plus_q = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(sig[32 + i]) + u16::from(q[i]) + carry;
        s_plus_q[i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0);
    let mut forged = [0u8; 64];
    forged[..32].copy_from_slice(&sig[..32]);
    forged[32..].copy_from_slice(&s_plus_q);
    assert!(!verify_ed25519(&arr32(pk), &hex_to_bytes(msg), &forged));
}

#[test]
fn ed25519_verification_agrees_with_dalek_on_random_inputs() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(8032);
    for i in 0..300 {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let sk = SigningKey::from_bytes(&seed);
        let mut msg = vec![0u8; rng.gen_range(0..300)];
        rng.fill_bytes(&mut msg);
        let sig = sk.sign(&msg).to_bytes();
        let pk = sk.verifying_key().to_bytes();
        assert!(verify_ed25519(&pk, &msg, &sig), "dalek signature {i} must verify here");

        // And a corrupted copy, which both must reject.
        let mut bad = sig;
        let bit = rng.gen_range(0..512);
        bad[bit / 8] ^= 1 << (bit % 8);
        let theirs = VerifyingKey::from_bytes(&pk)
            .map(|k| k.verify(&msg, &ed25519_dalek::Signature::from_bytes(&bad)).is_ok())
            .unwrap_or(false);
        assert_eq!(verify_ed25519(&pk, &msg, &bad), theirs, "corrupted signature {i}");
    }
}

#[test]
fn xeddsa_signatures_made_here_verify_under_dalek() {
    // The strongest check on signing available on a host: an independent
    // Ed25519 verifier accepts what this crate signed, under the Edwards key
    // XEdDSA's conversion gives for the X25519 public key.
    let mut rng = rand::rngs::StdRng::seed_from_u64(25519);
    for i in 0..200 {
        let mut private = [0u8; 32];
        rng.fill_bytes(&mut private);
        let mut random = [0u8; 64];
        rng.fill_bytes(&mut random);
        let mut msg = vec![0u8; rng.gen_range(0..300)];
        rng.fill_bytes(&mut msg);

        let public = public_key(&private);
        let sig = sign(&private, &msg, &random);
        let edwards = edwards_from_montgomery(&public).expect("an X25519 public key is canonical");
        let key = VerifyingKey::from_bytes(&edwards).expect("a valid point");
        key.verify_strict(&msg, &ed25519_dalek::Signature::from_bytes(&sig))
            .unwrap_or_else(|e| panic!("signature {i} rejected by dalek: {e}"));
        assert!(verify(&public, &msg, &sig), "signature {i} rejected here");
    }
}

#[test]
fn signing_is_randomised_and_both_results_verify() {
    let private = [7u8; 32];
    let public = public_key(&private);
    let a = sign(&private, b"same message", &[1u8; 64]);
    let b = sign(&private, b"same message", &[2u8; 64]);
    assert_ne!(a, b, "different randomness must give a different nonce");
    assert!(verify(&public, b"same message", &a));
    assert!(verify(&public, b"same message", &b));
}

#[test]
fn a_non_canonical_x25519_key_is_rejected() {
    // u >= p is not an X25519 public key. The XEdDSA specification rejects it,
    // and so must we, or two encodings would name one key.
    let p_plus_9 = arr32("f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    assert_eq!(edwards_from_montgomery(&p_plus_9), None);
    let mut top_bit = public_key(&[3u8; 32]);
    top_bit[31] |= 0x80;
    assert_eq!(edwards_from_montgomery(&top_bit), None);
}

// ── packet signatures, against a stock 2.8.3 node ───────────────────────────

struct Captured {
    from: u32,
    to: u32,
    id: u32,
    hop_limit: Option<u32>,
    signed: bool,
    meshpacket: Vec<u8>,
    data: Vec<u8>,
}

struct Node {
    num: u32,
    public: [u8; 32],
    private: [u8; 32],
}


fn fixture() -> (Vec<Node>, Vec<Captured>) {
    let doc = fs::read_to_string(captures_dir().join("xeddsa_2_8_3.json")).expect("fixture");
    let nodes: Vec<Node> = objects(&doc, "private_key")
        .into_iter()
        .map(|o| Node {
            num: json_u32(o, "node_num").expect("node_num"),
            public: arr32(json_str(o, "public_key").expect("public_key")),
            private: arr32(json_str(o, "private_key").expect("private_key")),
        })
        .collect();
    let packets: Vec<Captured> = objects(&doc, "meshpacket_hex")
        .into_iter()
        .map(|o| Captured {
            from: json_u32(o, "from").expect("from"),
            to: json_u32(o, "to").expect("to"),
            id: json_u32(o, "id").expect("id"),
            hop_limit: json_u32(o, "hop_limit"),
            signed: o.contains("\"signed\": true"),
            meshpacket: hex_to_bytes(json_str(o, "meshpacket_hex").expect("meshpacket_hex")),
            data: hex_to_bytes(json_str(o, "data_hex").expect("data_hex")),
        })
        .collect();
    // A fixture that silently parsed to nothing would make every test below
    // vacuous. These counts are what xeddsa_observe.py captured.
    assert_eq!(nodes.len(), 2, "nodes in the fixture");
    assert_eq!(packets.len(), 8, "packets in the fixture");
    assert_eq!(packets.iter().filter(|p| p.signed).count(), 5, "signed packets in the fixture");
    (nodes, packets)
}

fn key_for(nodes: &[Node], num: u32) -> [u8; 32] {
    nodes.iter().find(|n| n.num == num).expect("sender in fixture").public
}

#[test]
fn every_signature_a_stock_node_made_verifies() {
    let (nodes, packets) = fixture();
    let mut valid = 0;
    for p in &packets {
        let data = Data::decode(&p.data).expect("captured Data decodes");
        let env = Envelope { from: p.from, to: p.to, id: p.id };
        let verdict = ps_check(&key_for(&nodes, p.from), &env, &data);
        let want = if p.signed { Verdict::Valid } else { Verdict::Unsigned };
        assert_eq!(verdict, want, "packet {:#010x} hop_limit {:?}", p.id, p.hop_limit);
        if verdict == Verdict::Valid {
            valid += 1;
        }
    }
    assert_eq!(valid, 5);
}

#[test]
fn the_captured_ciphertext_decrypts_to_the_recorded_data() {
    // Ties the fixture's data_hex to the packet that carried it, using this
    // crate's own decryption rather than the harness's.
    let (_, packets) = fixture();
    for p in &packets {
        let mp = MeshPacket::decode(&p.meshpacket).expect("MeshPacket decodes");
        assert_eq!((mp.from, mp.to, mp.id), (p.from, p.to, p.id));
        let mut plain = mp.encrypted.to_vec();
        ctr_apply(&DEFAULT_KEY, &nonce(mp.id, mp.from, 0), &mut plain);
        assert_eq!(plain, p.data, "packet {:#010x}", p.id);
    }
}

#[test]
fn a_relayed_copy_verifies_because_hop_fields_are_not_signed() {
    let (nodes, packets) = fixture();
    let copies: Vec<&Captured> =
        packets.iter().filter(|p| p.signed && p.hop_limit.is_some()).collect();
    // The boot NodeInfo was heard twice: as sent and as relayed by node 1.
    let ids: Vec<u32> = copies.iter().map(|p| p.id).collect();
    assert_eq!(copies.len(), 2);
    assert_eq!(ids[0], ids[1]);
    assert_ne!(copies[0].hop_limit, copies[1].hop_limit);
    for p in copies {
        let data = Data::decode(&p.data).unwrap();
        let env = Envelope { from: p.from, to: p.to, id: p.id };
        assert_eq!(ps_check(&key_for(&nodes, p.from), &env, &data), Verdict::Valid);
    }
}

#[test]
fn every_covered_field_is_covered() {
    // Change each thing the documentation says is signed, one at a time, and
    // the captured signature must stop verifying. A field left out of the
    // signed bytes would survive this.
    let (nodes, packets) = fixture();
    let p = packets.iter().find(|p| p.signed).unwrap();
    let key = key_for(&nodes, p.from);
    let data = Data::decode(&p.data).unwrap();
    let env = Envelope { from: p.from, to: p.to, id: p.id };
    assert_eq!(ps_check(&key, &env, &data), Verdict::Valid);

    let envs = [
        Envelope { from: env.from ^ 1, ..env },
        Envelope { to: env.to ^ 1, ..env },
        Envelope { id: env.id ^ 1, ..env },
    ];
    for e in envs {
        assert_eq!(ps_check(&key, &e, &data), Verdict::Invalid, "{e:?}");
    }
    let mut payload = data.payload.to_vec();
    payload[0] ^= 1;
    let altered = [
        Data { portnum: data.portnum ^ 1, ..data },
        Data { request_id: 1, ..data },
        Data { reply_id: 1, ..data },
        Data { emoji: 1, ..data },
        Data { bitfield: data.bitfield.map(|b| b ^ 1), ..data },
        Data { bitfield: None, ..data },
        Data { want_response: !data.want_response, ..data },
        Data { payload: &payload, ..data },
    ];
    for (i, d) in altered.iter().enumerate() {
        assert_eq!(ps_check(&key, &env, d), Verdict::Invalid, "alteration {i}");
    }
    // dest and source are NOT in the documented layout, so changing them must
    // leave the signature valid. If this fails, the layout changed.
    let uncovered = Data { dest: 1, source: 2, ..data };
    assert_eq!(ps_check(&key, &env, &uncovered), Verdict::Valid);
}

#[test]
fn a_signature_of_the_wrong_length_is_malformed_not_invalid() {
    let (nodes, packets) = fixture();
    let p = packets.iter().find(|p| p.signed).unwrap();
    let data = Data::decode(&p.data).unwrap();
    let env = Envelope { from: p.from, to: p.to, id: p.id };
    for len in [1usize, 63, 65] {
        let sig = vec![0u8; len];
        let d = Data { xeddsa_signature: &sig, ..data };
        assert_eq!(ps_check(&key_for(&nodes, p.from), &env, &d), Verdict::Malformed, "{len}");
    }
}

#[test]
fn the_wrong_key_does_not_verify() {
    let (nodes, packets) = fixture();
    let p = packets.iter().find(|p| p.signed).unwrap();
    let other = nodes.iter().find(|n| n.num != p.from).unwrap();
    let data = Data::decode(&p.data).unwrap();
    let env = Envelope { from: p.from, to: p.to, id: p.id };
    assert_eq!(ps_check(&other.public, &env, &data), Verdict::Invalid);
}

#[test]
fn node_numbers_are_the_crc32_of_the_key() {
    let (nodes, packets) = fixture();
    for n in &nodes {
        assert_eq!(packet_signature::node_num_for_key(&n.public), n.num);
        // The same key this crate derives from the node's private key.
        assert_eq!(public_key(&n.private), n.public);
    }
    // The CRC-32 check value from the CRC catalogue: "123456789" -> cbf43926.
    // That is a 9-byte input, so it goes through the same loop by hand.
    let mut crc = 0xFFFF_FFFFu32;
    for b in b"123456789" {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    assert_eq!(!crc, 0xCBF4_3926, "the reference loop itself");

    // First contact: the signed NodeInfo from node 0 is acceptable, and the
    // same packet claimed by a different node number is not.
    let p = packets.iter().find(|p| p.signed).unwrap();
    let data = Data::decode(&p.data).unwrap();
    let key = key_for(&nodes, p.from);
    let env = Envelope { from: p.from, to: p.to, id: p.id };
    assert!(ps_first_contact(&key, &env, &data));

    // The case the key-to-number rule exists for: a node signs, correctly,
    // while claiming another node's number. The signature verifies, so only
    // the CRC check can refuse it. Changing `from` on a captured packet would
    // not test this, because `from` is signed and the signature fails first.
    let signer = nodes.iter().find(|n| n.num == p.from).unwrap();
    let victim = nodes.iter().find(|n| n.num != p.from).unwrap();
    let claimed = Envelope { from: victim.num, ..env };
    let sig = ps_sign(&signer.private, &claimed, &data, &[9u8; 64]);
    let forged = Data { xeddsa_signature: &sig, ..data };
    assert_eq!(ps_check(&signer.public, &claimed, &forged), Verdict::Valid);
    assert!(!ps_first_contact(&signer.public, &claimed, &forged));
}

#[test]
fn packets_signed_here_verify_under_the_same_rules() {
    // Re-sign every captured packet with the stock node's own private key.
    // The signatures differ (fresh randomness) and must still verify, which
    // shows sign() covers the same bytes check() does.
    let (nodes, packets) = fixture();
    let node = nodes.iter().find(|n| packets.iter().any(|p| p.signed && p.from == n.num)).unwrap();
    for p in packets.iter().filter(|p| p.from == node.num) {
        let data = Data::decode(&p.data).unwrap();
        let env = Envelope { from: p.from, to: p.to, id: p.id };
        let sig = ps_sign(&node.private, &env, &data, &[0x5a; 64]);
        assert_ne!(&sig[..], data.xeddsa_signature);
        let resigned = Data { xeddsa_signature: &sig, ..data };
        assert_eq!(ps_check(&node.public, &env, &resigned), Verdict::Valid);
    }
}

#[test]
fn a_third_party_provider_gives_the_same_verdict_on_every_captured_packet() {
    // The same fixture through ed25519-dalek and curve25519-dalek, behind the
    // same trait: the packet binding is provider-independent, and a provider
    // built on vetted crates reads a stock node's signatures as ours does.
    use super::provider::ThirdParty;
    let (nodes, packets) = fixture();
    let mut valid = 0;
    for p in &packets {
        let data = Data::decode(&p.data).expect("captured Data decodes");
        let env = Envelope { from: p.from, to: p.to, id: p.id };
        let key = key_for(&nodes, p.from);
        let theirs = packet_signature::check(&ThirdParty, &key, &env, &data).expect("provider");
        assert_eq!(theirs, ps_check(&key, &env, &data), "packet {:#010x}", p.id);
        if theirs == Verdict::Valid {
            valid += 1;
        }
        // Re-signed by each provider with the same randomness: the same bytes.
        let node = nodes.iter().find(|n| n.num == p.from).expect("sender");
        let a = packet_signature::sign(&ThirdParty, SecretKey::Bytes(&node.private), &env, &data, &[0x33; 64]).expect("provider");
        assert_eq!(a, ps_sign(&node.private, &env, &data, &[0x33; 64]), "packet {:#010x} re-signed", p.id);
    }
    assert_eq!(valid, 5, "every signed packet verified through the third-party provider");
}
