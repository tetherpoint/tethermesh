<!-- SPDX-FileCopyrightText: 2026 Matthew Klapman -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Supplying the cryptography

**tethermesh ships no cryptography; the consumer supplies it.** tethermesh is the Meshtastic protocol: it builds the nonces, expands the channel keys, assembles the bytes a signature covers and decides what to do with every result. The arithmetic of each cipher, hash and curve operation is yours, from a library, from hardware, or a mix of the two. One interface names all of it: the `backend::Crypto` trait in Rust (`code/protocol/backend.rs`) and the `tm_crypto_t` table of function pointers in C (`code/c-api/include/tethermesh.h`).

This document is how to plug it in. `docs/CRYPTO-REQUIREMENTS.md` is the contract: exactly what each operation must compute, the vectors that settle it, and libraries that may serve.

## What is needed, by what you want to do

You supply only what the features you use call for. In C, a slot you leave null makes the library function that needs it return `TM_E_CRYPTO`, never wrong bytes.

| to do this | you need | C functions that call it |
|---|---|---|
| route and relay | nothing: forwarding reads only the unencrypted header | `tm_rx_observe`, `tm_relay_prepare` |
| read and send channel traffic | AES-128-CTR | `tm_frame_decrypt`, `tm_text_encode`, `tm_extension_encode`, `tm_ack_encode`, `tm_nodeinfo_encode` |
| join a channel whose PSK is 32 bytes | AES-256-CTR as well | the same |
| publish this node's public key | X25519 public key | `tm_x25519_public` |
| PKI direct messages | X25519, SHA-256 and AES-256-CCM | `tm_pki_agree`, `tm_pki_encode`, `tm_pki_decrypt` |
| 2.8 packet signatures | XEdDSA sign and verify (SHA-512 is used inside your XEdDSA; tethermesh never calls it directly) | Rust only today (`packet_signature::sign`, `check`); the C API has slots for them but no signature functions yet |

**What you are not asked for:** random numbers (anything random arrives as bytes you pass in, such as packet ids and XEdDSA's signing randomness), key storage (keys are arguments), or streaming (every input is one buffer of at most 249 bytes).

## Adding it from C

1. **Write one function per operation you need**, with the signature in `tm_crypto_t`, wrapping your library or hardware. Each returns `TM_CRYPTO_OK` or a `TM_CRYPTO_E_*` code, and the first argument is the `ctx` pointer you put in the table, passed back unchanged.
2. **Fill a `tm_crypto_t`**, leaving null whatever your build never calls.
3. **Pass `&crypto` to each call that takes one.** It is read for the length of that call and not kept, so the table and its `ctx` can live wherever suits you.
4. **Make channel keys with `tm_key_from_index` or `tm_key_from_bytes`** (16 or 32 bytes; any other length is refused with `TM_E_BAD_KEY_LEN`). tethermesh picks AES-128 or AES-256 from the key's length.

```c
#include "tethermesh.h"

/* A sketch of the shape, not compiled here: the body calls your library or engine. */
static int32_t my_aes128_ctr(void *ctx, const uint8_t *key, const uint8_t *iv,
                             uint8_t *buf, size_t len)
{
    /* AES-128-CTR over buf[0..len) in place. The 16-byte counter block
       starts at iv and increments as ONE big-endian 128-bit integer. */
    return my_library_ok ? TM_CRYPTO_OK : TM_CRYPTO_E_HARDWARE;
}

static const tm_crypto_t crypto = {
    .ctx        = NULL,
    .aes128_ctr = my_aes128_ctr,
    /* every other slot null: channel traffic only */
};

/* ...then, for example: */
int32_t len = tm_text_encode(&crypto, from, 0xFFFFFFFF, id, 3, hash, 0,
                             &key, text, text_len, out, sizeof out);
```

## Adding it in Rust

Implement `tethermesh::backend::Crypto` for your own type. All ten methods are required; each returns `Result<_, backend::Error>`, and an operation you do not provide returns `Err(Error::Unsupported)`. Pass `&your_provider` to `frame::encode` and `frame::decode_in_place`, to `backend::ccm_seal_appending_tag` and `ccm_open_appended_tag`, and to `packet_signature::sign` and `check`. A key that hardware holds and never reveals is passed as `SecretKey::Slot`; a provider with no such custody answers `Unsupported` for it. `tests/host_unit/provider.rs` is a complete provider built on third-party crates, and a working example to copy from.

**Hardware acceleration fits the same seam.** A consumer's `Crypto` implementation can put any subset of the primitives onto silicon and forward the rest to its library. The motive is side-channel resistance and key custody rather than speed. **But X25519 acceleration is rare** — of nine parts surveyed in `docs/HARDWARE-BACKENDS.md`, exactly one accelerates Curve25519; most "ECC accelerators" are NIST-curve only. Check your specific part.

## What tends to go wrong

Each of these gives correct results on some inputs and wrong ones on others, so it can pass a quick test:

- **The CTR counter.** It must carry across all 16 bytes as one big-endian integer. One that increments only the low 32 or 64 bits agrees on short frames and differs past the carry.
- **A failed CCM tag must be reported as `TM_CRYPTO_E_UNAUTHENTIC`** (`Error::Ccm` with `Unauthentic` in Rust), never as success and never as a hardware fault. A provider that returns success has made an authenticated path unauthenticated.
- **A small-order X25519 peer key must be refused** with `TM_CRYPTO_E_SMALL_ORDER`, distinct from a hardware failure: one is an attack, the other is retryable.
- **A 32-byte channel key is AES-256 under the whole key.** Truncating it to 16 bytes decrypts nothing.

## Checking your provider

Check it against someone else's answers, not against itself. `docs/CRYPTO-REQUIREMENTS.md` lists, for each operation, the published vectors that settle it (NIST SP 800-38A, NIST CAVP CCM, RFC 7748, FIPS 180-4) and the traffic captured from stock nodes in `tests/captures/`, including XEdDSA signatures from a 2.8.3 node.

From Rust you can also compare against this repository's reference directly: add `tethermesh = { ..., features = ["reference-crypto"] }` as a **dev-dependency**, and run your provider and `backend::Software` side by side on random inputs, as `tests/host_unit/provider.rs` does. Keep that feature out of your normal dependencies: it is for tests.

**Which library to use is yours to decide.** `docs/CRYPTO-REQUIREMENTS.md` lists libraries that may serve (Mbed TLS, Monocypher, libsodium, RustCrypto, `curve25519-dalek`) with what each lacks for this protocol, and `docs/HARDWARE-BACKENDS.md` covers what common parts accelerate. None is endorsed. Panic paths, allocation and constant-time behaviour in the library you link are not checked by anything here, because none of it is linked here; on a device holding keys an attacker can reach over the air, they are yours to check.
