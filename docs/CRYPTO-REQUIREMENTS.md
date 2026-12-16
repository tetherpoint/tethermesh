<!-- SPDX-FileCopyrightText: 2026 Matthew Klapman -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The cryptography tethermesh needs, which the consumer supplies

**tethermesh ships no cryptography.** It is the Meshtastic protocol: framing, channels, direct messages, packet signatures and the forwarding decision. Every cryptographic operation the protocol needs is named by one interface — the `backend::Crypto` trait in Rust (`code/protocol/backend.rs`), the `tm_crypto_t` table of function pointers in C (`code/c-api/include/tethermesh.h`) — and **the consumer implements it**, from a library, hardware, or both. Decided by the owner on 2026-12-15 and 2026-12-16; `docs/CRYPTO-DEPENDENCY.md` records the reasoning.

The hand-written primitives in this repository are the **reference**: they exist so the repository can build frames and check them bit for bit against the reference implementation and published vectors. They compile only with the `reference-crypto` Cargo feature, which this repository's own tests turn on, and under Kani. No consumer build contains them, and they are not offered as a provider.

## The operations

Ten operations, each one method of the trait and one function in the table. Lengths are fixed where the protocol fixes them. Every operation can report a failure; the Rust and C error sets map one to one.

| operation | used for | inputs → output | must refuse |
|---|---|---|---|
| `aes128_ctr_apply_keystream` / `aes128_ctr` | channel traffic: every broadcast and channel message, both directions | 16-byte key, 16-byte initial counter block, buffer → keystream XORed in place | — |
| `aes256_ctr_apply_keystream` / `aes256_ctr` | channel traffic on a channel whose PSK is 32 bytes | 32-byte key, 16-byte initial counter block, buffer → keystream XORed in place | — |
| `aes256_ccm_encrypt_in_place_detached` / `aes256_ccm_encrypt` | PKI direct messages (and the groups extension) | 32-byte key, 13-byte nonce, associated data, buffer → ciphertext in place, tag of the requested length | a tag length CCM does not define |
| `aes256_ccm_decrypt_in_place_detached` / `aes256_ccm_decrypt` | as above | the same, and the tag → plaintext in place | **a tag that does not verify**, reported as unauthentic and never as a hardware fault |
| `x25519` | PKI agreement with a peer | 32-byte private key, 32-byte peer public key → 32-byte shared secret | **a small-order peer key** (all-zero result), reported distinctly |
| `public_key` | publishing this node's key in NodeInfo | 32-byte private key → 32-byte public key | — |
| `sha256` | the PKI key: `SHA-256(X25519(private, peer))`; the groups extension's key derivation | bytes → 32-byte digest | — |
| `sha512` | inside XEdDSA | bytes → 64-byte digest | — |
| `xeddsa_verify` | checking a 2.8 packet signature | 32-byte X25519 public key, message, 64-byte signature → verdict | **a signature that does not verify**, reported distinctly |
| `xeddsa_sign` | signing a packet this node originates | 32-byte X25519 private key, message, 64 random bytes → 64-byte signature | — |

### Exactly what each must compute

**AES-CTR (channels).** AES-128 in counter mode, or AES-256 when the channel's PSK is 32 bytes, with the whole key; nothing else differs between the two. The counter block starts at the 16 bytes tethermesh passes and **increments as one 128-bit big-endian integer** across blocks, carrying through every byte; a counter that increments only the low 32 or 64 bits gives the same answer for any frame shorter than the carry and a different one past it. tethermesh builds the initial block itself (`crypto::nonce`: packet id as a little-endian u64, then `from` and `extra_nonce` as little-endian u32s) and expands the stored channel PSK itself (`crypto::expand_psk`), so the provider sees only a key and a counter block. Encryption and decryption are the same operation.

**AES-CCM (direct messages).** RFC 3610 with AES-256, a 13-byte nonce (so L = 2, messages up to 65,535 bytes) and, for Meshtastic, an 8-byte tag and no associated data. tethermesh builds the nonce (packet id, `extra_nonce`, `from`, each little-endian, then a zero byte) and carries the tag after the ciphertext on the wire; the provider sees it detached. On a bad tag the provider must not hand back plaintext as if it were authentic; tethermesh discards the buffer, but a provider that reports success has turned an authenticated path into an unauthenticated one.

**X25519.** RFC 7748. The public key is the scalar multiple of the base point 9. A small-order peer key, which drives the shared secret to zero whatever the private key, must be refused rather than agreed. The private key is clamped as RFC 7748 specifies.

**SHA-256 and SHA-512.** FIPS 180-4, one-shot over a contiguous input.

**XEdDSA.** Signal's XEdDSA specification: an Ed25519-form signature made and checked with an X25519 key, using SHA-512. Verification converts the X25519 public key to its Edwards form as the specification does — including its handling of non-canonical and small-order encodings — requires `s` below the group order, and compares `R` as an encoding with the cofactorless equation. Signing takes 64 bytes of fresh randomness from the caller; tethermesh has no random source. The bytes a 2.8 packet signature covers are tethermesh's to assemble (`code/protocol/packet_signature.rs`), so the provider signs and verifies an opaque message.

### What a provider is not asked to do

- **No random number generation.** Every input that must be random arrives as bytes.
- **No key storage.** Keys are arguments. The Rust trait can also name a key the hardware holds and never reveals (`SecretKey::Slot`); a provider without key custody answers `Unsupported`. The C table passes keys as bytes only, for now.
- **No streaming.** Every input is one contiguous buffer: a frame is at most 249 bytes (`frame::MAX_FRAME`), its payload at most 233.

### Optional for some consumers

- **AES-256-CTR** is needed only to join a channel whose PSK is 32 bytes; the default channel and every one-byte or 16-byte PSK use AES-128. A provider without it answers `Unsupported` (C: a null `aes256_ctr`), and frames on such a channel then fail with that error rather than decrypting to wrong bytes.

## How a provider is checked

**Against someone else's answer, not against itself.** The X25519 defect this repository once shipped was self-consistent and only published vectors exposed it. For each operation:

| operation | published vectors | captured traffic in this repository |
|---|---|---|
| AES-CTR | NIST SP 800-38A F.5.1 (AES-128 CTR) and F.5.5 (AES-256 CTR) | `tests/captures/on_air_frames.json`: frames from a stock node with the plaintext each decrypts to, several spanning two blocks; `tests/captures/aes256_channel.json`: frames from two builds on a 32-byte-key channel, up to eight blocks |
| AES-CCM | NIST CAVP CCM vectors for AES-256; RFC 3610's own vectors are AES-128 only | `tests/captures/pki_dm_record.json` and `pki_dm_outbound_record.json`: direct messages to and from a stock node |
| X25519 | RFC 7748 §5.2 and §6.1 | — |
| SHA-256, SHA-512 | FIPS 180-4 examples (NIST CSRC) | — |
| XEdDSA | none published for XEdDSA as such | `tests/captures/xeddsa_2_8_3.json`: signatures from a stock 2.8.3 node, which must verify; a flipped bit, and `s + q`, which must not |

A provider in Rust can be run against this repository's reference directly: `tests/host_unit/provider.rs` does exactly that for one built on third-party crates, comparing digests, agreements, ciphertexts, tags, frames and signatures on random inputs and on the captures. The reference is reachable from a consumer's own tests by depending on `tethermesh` with `features = ["reference-crypto"]` as a dev-dependency.

## Libraries that may serve

Listed so a consumer has somewhere to start. **None is endorsed, and none was chosen here**: whether a library fits is the consumer's to establish on its own target, compiler and linker. What this repository measured is said; everything else is marked unverified.

| library | language | covers | gaps for this protocol |
|---|---|---|---|
| Mbed TLS 3.6 LTS | C | AES (CTR, CCM), SHA-256, SHA-512, X25519 | no Ed25519 or XEdDSA, so signatures need a second library. Vendor SDKs carry modified copies with hardware hooks (ESP-IDF, nRF Connect SDK); their versions lag upstream. |
| Monocypher | C | X25519; SHA-512 and Ed25519 in its optional Ed25519 module (its default EdDSA uses BLAKE2b) | no AES, so channels and direct messages need a second library; XEdDSA must be composed from its primitives (unverified that its public API exposes all of them) |
| libsodium | C | X25519, SHA-256, SHA-512, Ed25519 and low-level Edwards operations | no AES-CTR or AES-CCM; targets hosts more than microcontrollers (unverified on the parts here) |
| RustCrypto `aes`, `ctr`, `ccm`, `sha2` | Rust | AES-CTR, AES-CCM, SHA-256, SHA-512 | measured here on 2026-12-15, linked for Cortex-M33 with `--gc-sections`: `sha2` 0.10.9 kept 4 panic paths (`docs/CRYPTO-DEPENDENCY.md`); the AES crates were not in that table. NCC Group's 2020 audit covered `aes-gcm`, not `ccm`. |
| `curve25519-dalek` | Rust | X25519 and the Edwards arithmetic XEdDSA needs | XEdDSA must be composed; `ed25519-dalek` alone does not sign with an X25519 key. Measured here on 2026-12-15 with `sha2` and `ed25519-dalek` 2.2.0: 6 panic paths kept in the linked image (`docs/CRYPTO-DEPENDENCY.md`). Audited by Quarkslab in 2019. |
| hardware engines | — | varies by part | `docs/HARDWARE-BACKENDS.md` surveys nine parts: AES and SHA engines are common, a Curve25519 engine is rare (one of nine), and an "ECC accelerator" is often NIST curves only. |

A library that keeps panic paths, allocates, or is not constant time is not refused by anything in this repository, because none of it is linked here. Those properties matter on a device holding keys that an attacker can reach over the air, and they are the consumer's to check for the build it ships.
