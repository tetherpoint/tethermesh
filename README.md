<!-- SPDX-FileCopyrightText: 2026 Matthew Klapman -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# tethermesh

**Talk to the Meshtastic mesh from your own firmware, under a permissive licence.**

Meshtastic works, and its network already exists. What it does not offer is a way for someone else to build on that network: the firmware and schemas are GPL-3.0, so software derived from them has to be distributed under GPL-3.0 too, and channel traffic carries no authentication by default (2.8.3 adds optional packet signatures and an experimental, off-by-default AEAD channel mode).

tethermesh is an independent, clean-room implementation of the Meshtastic on-air protocol. It is `no_std` Rust with no allocator, and it links into C or C++ firmware as an ordinary static library. A stock, unmodified Meshtastic device sees a tethermesh node as a normal peer — reads its messages, direct-messages it, relays for it.

**Meshtastic version: 2.8.3.** The wire format is read from the `.proto` files at tag `v2.8.3` (commit `62b09edf`) of `meshtastic/protobufs`, and behaviour is checked against stock firmware 2.8.3 (build `2.8.3.65961e2`, a prerelease) and 2.7.26, run unmodified as `meshtasticd` on a host. On-air interoperability with real radios was established against 2.7.26; 2.8.3 has not yet been tested on radios. `docs/DEPS.md` pins every version used.

It also carries **extensions** that stock nodes relay without being able to read, so you can add authenticated messaging and managed groups to a mesh you do not control. Everything is **Apache-2.0**, including the specification, with an explicit patent grant.

## Quick start

```sh
git clone --recurse-submodules <this repo> && cd tethermesh
cargo test --workspace          # the whole suite; no hardware or network needed
./gates/check_all.sh            # every check this project holds itself to
```

To build the C library for your target:

```sh
cargo build --release -p tmffi --target thumbv7em-none-eabihf
#   -> target/thumbv7em-none-eabihf/release/libtmffi.a
#   -> code/c-api/include/tethermesh.h
```

Link the `.a`, include the header, and supply a radio driver and the cryptography (see [Cryptography](#cryptography)): the library contains none of its own. Four targets are built and size-checked on every run: `thumbv7em-none-eabihf`, `thumbv8m.main-none-eabi`, `thumbv8m.main-none-eabihf` and `riscv32imc-unknown-none-elf`.

## Repository layout

```
tethermesh/
│
├── code/                     everything that compiles
│   ├── protocol/             the Meshtastic-compatible implementation
│   │                           header · channel hash · protobuf codec
│   │                           flood forwarding · delivery · airtime
│   │                           crypto interface (reference crypto: tests only)
│   ├── groups/               an extension: owner, member roster, revocation
│   ├── roles/                optional: Meshtastic device roles and rebroadcast modes
│   ├── c-api/                the static library you link
│   │   ├── src/                the C ABI
│   │   └── include/            tethermesh.h (generated, and checked)
│   └── third_party/          vendored, pinned: fiat-crypto · libcrux
│
├── docs/                     every written document
│   ├── WIRE_REFERENCE.md       the on-air facts, each one sourced
│   ├── PLAN.md                 the roadmap and what each phase closed
│   ├── SCOPE.md                what may and may not enter this repository
│   ├── DISTRIBUTION.md         the rules the shipped artifact must meet
│   ├── DEPS.md                 what every result was measured against
│   ├── TESTING.md              how to run everything, including on hardware
│   ├── EXTENSIONS.md           the extension suite, and its patent pledge
│   ├── CRYPTO-INTEGRATION.md   how to supply the cryptography, from C or Rust
│   └── …                       crypto audit, formal verification, backends
│
├── tests/
│   ├── host_unit/            the test suite — runs with no hardware
│   ├── captures/             recorded real traffic, replayed as fixtures
│   └── instrument/           the SX1262 receiver used to MEASURE the wire
│                               evidence for the clean-room claim, not a driver
│
└── gates/                    the checks — see "How this stays honest"
```

Nothing outside this tree is needed to build or test. Every fixture is committed, so the full suite, the proofs and `gates/check_all.sh` all run against a bare clone with no radio, no network and no reference implementation.

## What you get, and what you must supply

This is a **protocol layer, not a node.** You bring a radio driver below it and a scheduler above it.

**Below is yours.** The part's command set, SPI, interrupts and modulation. From the physical layer you get forward error correction and a CRC — and **nothing else**. LoRa has no link-layer acknowledgement and no retry: a frame corrupted beyond FEC's reach is simply lost, silently.

**Above is yours too**, because this library holds no state it does not have to:

- **The clock.** There is none in here. Anything time-dependent takes `now_us` as an argument.
- **The scheduler and the radio.** We answer *"wait a backoff drawn from this window, then transmit if nobody else did"*. The waiting and the arbitration are yours.
- **Locking, if two tasks share one context.** Concurrency safety here is a property of API shape, not of the language — `Send`/`Sync` do not cross an FFI boundary a foreign RTOS calls into.
- **Buffers, and they are not small.** Nothing allocates, so every stateful type is yours to place:

  | type | bytes |
  |---|---|
  | `DutyCycle` | 32 |
  | `Outbox<4>` | 1,096 |
  | `PacketHistory<64>` | 528 |
  | `PacketHistory<400>` | 3,216 |

  A node using the history depth the reference was observed using needs roughly **4.3 KB of state**, plus call depth: about 1 KB was measured when the library carried its own crypto, its own depth without it is unmeasured, and your crypto provider's stack comes on top. "No allocation" means the memory does not vanish — it becomes yours to place deliberately.

### Delivery confirmation is yours to drive

LoRa has no link-layer acknowledgement or retry, so a lost frame is lost silently. Meshtastic adds acknowledgement and retransmission on top, and tethermesh implements its part: it builds the acknowledgement for a `want_ack` packet addressed to you, matches incoming acknowledgements to what you sent, and keeps a fixed-size queue of pending transmissions that says when each is due again (`tm_ack_encode`, `tm_wants_ack`, `tm_acknowledges` and the `tm_outbox_*` functions in C; `delivery` in Rust). The retry policy is yours to set; `RetryPolicy::MEASURED_CEILING` is what a stock node was measured doing (three attempts about 7 seconds apart), and a policy more aggressive than that takes more than its share of a shared channel.

What stays yours is the clock and the transmission: call the queue with the time, send what it says is due, and charge it to the duty cycle like any other frame. Flood forwarding alone gives redundancy, not confirmation.

## What the extensions are, and where the line falls

Two things share one radio, one preset and one mesh — not switched between:

- **Meshtastic-native channels** — fully compatible, both directions.
- **Extension channels** — authenticated messaging and managed groups, carried on a private PortNum (≥ 256, the range upstream reserves for this) that stock nodes **relay without being able to read**.

That works because Meshtastic's flood forwarding decides on the *unencrypted header*, not on whether it can decrypt the payload. So extensions travel over stock infrastructure for free — and the header and modem preset are therefore fixed, because changing either stops stock nodes relaying.

An extension belongs here only if **both** hold: an unmodified stock node relays it, and a node without the extension still communicates normally. Work that fails either test — a different modulation, or a mode that deliberately silences the mesh to take a measurement — lives in a separate repository and nothing here depends on it.

## How this stays honest

`gates/check_all.sh` runs every check and exits non-zero if any fails. Nothing is advisory, and **each of these has already caught a real defect**.

| the rule | how it is checked |
|---|---|
| Clean-room from the protocol, never the source | `check_cleanroom.sh` — refuses vendored `.proto`, generated `*.pb.*` and GPL headers, across the working tree *and* the submodules |
| No panics on hostile input | `check_rust_rules.sh` — inspects the **built object and shipped archive**, not the source. This caught a live panic path in `frame::encode` that source review had missed |
| No allocation, no mutable global state, no `unsafe` | the same check, plus crate-level `deny` attributes |
| Every file declares its licence | `check_spdx.sh` |
| Documentation matches the code | `check_docs.sh` — named tests must exist, cited tooling must be present, pinned commits must match the submodules |
| The C header matches the crate | `check_header.sh` — regenerates and compares |
| The ABI does not break within a major version | `check_abi_stability.sh` |
| The artifact fits the target | `check_size_budget.sh`, per target |
| The build is reproducible | `check_reproducible.sh` — builds twice, the second time from a copy at a different path |
| Nothing about a consuming product leaks in | `check_scope.sh` |

**The checks are themselves checked.** `check_rust_rules_selftest.sh` runs the artifact check against archives built to be refused, and against deliberately broken copies of itself — because a check that has never failed proves nothing. Several were found to be vacuous when first tested, and that is recorded rather than quietly fixed.

## Cryptography

**This library ships no cryptography; the consumer supplies it**, from a library, from hardware, or both. tethermesh builds the nonces, expands the keys and decides what to do with every result; the cipher, hash and curve arithmetic is yours, behind one interface: the `backend::Crypto` trait in Rust and the `tm_crypto_t` table in C.

You implement only what the features you use need:

- **Routing and relaying:** nothing.
- **Channel traffic:** AES-128-CTR, and AES-256-CTR for a channel whose key is 32 bytes.
- **PKI direct messages:** X25519, SHA-256 and AES-256-CCM.
- **2.8 packet signatures:** XEdDSA (which itself uses SHA-512). Rust only for now; the C API has no signature functions yet.

How to plug it in from C or Rust, the mistakes that pass a quick test, and how to check your provider: **`docs/CRYPTO-INTEGRATION.md`**. The exact contract for each operation, and libraries that may serve: `docs/CRYPTO-REQUIREMENTS.md`.

### The reference crypto in this repository

**The hand-written crypto here is the reference, for tests only.** It exists so this repository can build frames and verify them bit for bit against the reference implementation and published vectors. It is compiled only with the `reference-crypto` feature, which this repository's own tests turn on, and under Kani; no consumer build contains it. What follows describes that reference.

**The X25519 field arithmetic is formally verified, and is not ours.** It comes from [`fiat-crypto`](https://github.com/mit-plv/fiat-crypto) — generated from Coq proofs by MIT PLV, the same pipeline BoringSSL uses — called unmodified from a pinned submodule.

**Be precise about the split.** What is proven is the field arithmetic. The Montgomery ladder and the inversion built on it are **ours and are not proven**; they are checked against RFC 7748's vectors and against two independent implementations across hundreds of random agreements per run. That split is deliberate: the ladder is short and public, while field arithmetic is where subtle bugs live — and the one bug this project actually shipped, an `fe_sub` biased by `p` instead of `2p`, was in the half that is now verified.

## Clean-room

Meshtastic's firmware and its protobuf definitions are both GPL-3.0. **This project derives from neither.** Compatibility does not require shared code — two independent implementations interoperate by putting the same bytes on the air.

The line is **facts versus expression**. Field numbers, wire layouts and transcribed constants are facts about the wire. Implementation is expression. Reading upstream `.proto` as specification is fine; vendoring one or running a code generator over it is not, which is why the protobuf codec here is hand-written.

Everything in `docs/WIRE_REFERENCE.md` is tagged with which of four sources it came from — the `.proto` files read as specification, published documentation, black-box observation of a pinned reference binary, and our own on-air captures — and anything from none of them is marked UNVERIFIED rather than assumed.

**Source is the line, not availability.** Reference *binaries* are installed, because observing them requires it. Reference *source* is never fetched at all — not fetched-then-ignored, never present.

**The byte-level facts were obtained with a receiver written from the vendor datasheet**, the SX126x's, rather than from any existing radio library. It is committed in `tests/instrument/` as the evidence, so the facts can be re-derived independently.

**Correctness is proven in both directions.** Their encoder → our decoder: every message in the committed corpus decodes and re-encodes bit-identically. Our encoder → their decoder: a stock unmodified node displays our text, relays it, lists us as a peer, answers an addressed traceroute, and accepts a PKI direct message — deriving the shared secret independently and matching ours byte for byte.

## Status

**L0–L6 complete:** the wire reference is settled on hardware, the codec, forwarding and delivery confirmation are done, and a stock node accepts our traffic including PKI direct messages.

**Since then:** the wire format and the reference moved to Meshtastic 2.8.3, with its packet signatures (XEdDSA); the cryptography became the consumer's to supply, with the hand-written code kept for tests; channels with 32-byte keys (AES-256) are supported; and Meshtastic device roles and rebroadcast modes are available as an optional crate.

**L7, the extension suite, is in progress.** The groups extension is specified and implemented, and a stock node relays it without reading it. Two nodes running this stack exchanging it on the air is still to be shown.

**L8, release engineering, is in progress.** The C header, ABI stability, size budgets and reproducible builds are generated and gated.

`docs/PLAN.md` carries the phase ledger and what closed each one. The interoperability gate is real hardware, not simulation: *simulation green is not interoperability green*, and treating it as such is the most likely way a project like this fools itself.

## Licence

**Apache-2.0**, for the code and the specification alike — see `LICENSE` and `NOTICE`, with the reasoning in `docs/LICENSING-OPTIONS.md`.

Apache over MIT for its **explicit patent grant**, because the aim is adoption by other implementers — possibly commercial ones — of a *cryptographic* suite. The specification carries the same licence rather than CC-BY-4.0 for the same reason: CC-BY-4.0 licenses no patent rights at all, which would deny a patent grant to exactly the adopter this project exists for.

`docs/EXTENSIONS.md` additionally carries an **unconditional patent non-assertion pledge**. You may implement this specification independently, commercially, in any language, without permission and without telling anyone.

## How this was built

tethermesh was written with Anthropic's Claude, working against a hardware bench and a pinned reference implementation.

That is recorded so a reader can weigh the evidence, and it changes nothing about what is claimed: the checks in `gates/` do not care what wrote the code, the proofs in `code/protocol/proofs.rs` hold or they do not, and a stock node either accepted our frames or it did not. Those checks exist precisely so correctness rests on measurement rather than on who produced a line.

It matters most for the clean-room position, which was enforced mechanically rather than trusted: reference source was never fetched into the environment, `gates/check_cleanroom.sh` covers every run, and the history was audited separately for material committed and later removed. The instrument that measured the wire is committed in `tests/instrument/` so the byte-level facts can be re-derived independently.
