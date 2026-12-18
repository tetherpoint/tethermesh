<!-- SPDX-FileCopyrightText: 2026 Matthew Klapman -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# What is proven, what is checked, and what is neither

**2026-08-16.** Three different kinds of assurance are used in this crate and
they are not interchangeable. Conflating them is the main way a security
claim gets overstated, so they are separated here.

## Proven — machine-checked, over every input

`cargo kani` runs the harnesses in `code/protocol/proofs.rs` against **our
own code**. No third-party library is involved. Kani explores the whole input
space symbolically, so a harness that passes has ruled out panics, arithmetic
overflow and out-of-bounds access on that path altogether — not for the inputs
a test happened to try.

**The scope grew on 2026-08-16** from the parse path to the L5 arithmetic —
airtime, the duty budget and the contention window. Those are total-function
claims over wide numeric ranges, which is precisely what a bounded test samples
badly and a proof settles outright: `slots_for_snr` takes every `i16`, and
`airtime_us` every payload length against every parameter combination.

**One harness is deliberately narrowed, and the narrowing is worth reading.**
`a_duty_cycle_can_never_be_charged_beyond_its_budget` leaves the **charges
symbolic and the configuration fixed**. The first version made the window and
permille symbolic too and did not terminate in nine minutes; `budget_us`
divides, and bit-vector division is expensive for a solver whatever the operand
size. Bounding the operands did not help, so the *shape* changed rather than the
bound — and it then verified in 65 milliseconds.

That is a real reduction in what is claimed. What remains proven is the part
that can actually be wrong — the guard in `charge`, over **every** pair of
charge values, plus the property that a refused charge bills nothing — at a
representative 1% hourly budget. The multiply and divide in `budget_us` are
covered by tests instead.

Recorded because the alternative was a harness that looked stronger and hung. A
proof that does not terminate proves nothing.

| harness | property |
|---|---|
| `header_decode_never_panics` | no 16-byte input panics |
| `header_roundtrip_is_the_identity` | decode then encode returns the original bytes, for all inputs |
| `relaying_spends_one_hop_and_preserves_the_rest` | relaying decrements `hop_limit` by exactly one and alters nothing else; refuses at zero |
| `short_frames_are_rejected_not_read_past` | every under-length input is rejected |
| `protobuf_reader_never_panics_on_arbitrary_bytes` | no 8-byte input panics the wire reader |
| `channel_hash_is_total` | total over its inputs |
| `symbol_time_never_panics_for_any_modem_parameters` | no spreading factor or bandwidth panics it; out-of-range inputs are refused rather than approximated |
| `airtime_never_panics_for_any_payload_or_parameters` | total over every payload length and parameter set, including the short-payload case where the symbol count goes negative and must clamp |
| `a_duty_cycle_can_never_be_charged_beyond_its_budget` | no accepted sequence of charges overruns the budget |
| `the_contention_window_is_total_and_stays_within_its_bounds` | every SNR yields a window inside the configured bounds; a degenerate range still answers |
| `should_relay_is_total_and_spends_exactly_one_hop` | relaying decrements `hop_limit` by exactly one and never relays a spent frame |
| `should_relay_never_relays_a_frame_addressed_to_us` | a frame addressed to this node is refused with `AddressedToUs` over every hop limit, SNR, history state, role, airtime and time; found on hardware 2026-09-27 as a destination rebroadcasting its own direct messages |
| `retransmission_never_exceeds_the_configured_ceiling` | the outbox never hands out more transmissions than the policy allows, counting the caller's own first send — over arbitrary times, including clocks that run backwards |
| `an_acknowledged_entry_is_never_retransmitted` | an acknowledgement retires only the entry its id names, and nothing is retransmitted afterwards; `acknowledge` and `reap` are total |
| `scalar_reduction_step_stays_reduced` | from every reduced scalar and either bit, one step of reduction modulo the group order stays below the order and congruent to `2r + bit`; judged by a comparison and five-limb sums written in the harness, not by the crate's own comparison. Every XEdDSA scalar is reduced by repeating this step; the loop around it is not proven |
| `a_signature_of_any_wrong_length_is_malformed` | every signature-field length up to a whole frame is classified exactly: empty is unsigned, 64 is the only candidate, anything else is malformed, so a hostile length is settled before any curve arithmetic. It proves the classifier rather than `check`, because a model checker must encode the whole verification branch of `check` even though no wrong length reaches it, and that did not finish in 25 minutes |

### `code/groups` — the extension bundle

`docs/SCOPE.md` requires a bundle crate to inherit the whole regime, and the proof
table is part of it. Run with `cargo kani --workspace`, which covers all four crates.

> **Not bare `cargo kani`.** That builds the workspace's default member only
> and reports only the core's harnesses (16 today) — every one passing, and silently missing this
> table entirely. `--workspace` failed with a duplicate `panic_handler` until
> the FFI crate's was gated on `not(any(test, kani))`, so the command that
> covered everything did not work and the one that worked did not cover
> everything.

| harness | property |
|---|---|
| `parsing_an_envelope_never_panics` | no input panics the parser — the attacker-reachable path, which runs **before** the tag is checked and so cannot be protected by it |
| `a_short_envelope_is_refused_not_read_past` | every under-length input is refused rather than read past |
| `the_aad_ignores_every_mutable_header_field` | two headers differing only in `hop_limit`, `next_hop` or `relay_node` produce the identical AAD — so a relayed frame authenticates as the one that was sent |
| `the_aad_covers_every_immutable_header_field` | and changing any immutable field *does* change the tag input. Not redundant: an AAD that returned a constant would satisfy the row above perfectly while authenticating nothing |
| `the_epoch_never_wraps_from_any_starting_value` | from any epoch, a bump either advances by exactly one or refuses at 255. A wrap would reproduce epoch 0's key and reuse every nonce under it |
| `nonce_construction_is_total_and_carries_the_epoch` | total, 13 bytes, and the epoch reaches the nonce |

### `code/roles` — device roles and rebroadcast modes

A separate crate the core does not depend on, so it carries its own proofs. Run with `cargo kani --workspace`.

| harness | property |
|---|---|
| `a_role_never_relays_what_the_core_refuses` | over every frame, defined role, defined mode and favourite or channel fact, the decision is total, a relay spends exactly one hop, and nothing is relayed that the core refuses a node that never defers: a role only narrows the core's decision and picks a window. `ClientMute` and mode `None` never relay. It does not prove a role matches a stock node; `tests/captures/role_relay.json` is what that is checked against |
| `wire_values_round_trip` | every defined role (0–12) and mode (0–5) decodes and encodes back to its own value, and every other value decodes to nothing |

## The C ABI — `code/c-api/src/proofs.rs`

**This crate had no proofs until 2026-08-18, which was the wrong way round.** It
is the surface a C consumer actually reaches, it grew from ABI v3 to v7 in a
single day, and it was the least proven code here while the protocol crate had
thirteen harnesses and the extension bundle six.

Every property below was already covered by *examples*, and examples are chosen
by whoever writes them. That is the difference these rows buy.

| harness | property |
|---|---|
| `no_request_can_beat_the_retry_ceiling` | over every `(max_attempts, interval_us)`, no accepted policy exceeds the measured ceiling. This is the mechanism enforcing `docs/PLAN.md`'s shared-airtime rule, and it had four example tests; a single attempt is exempt because it never retransmits |
| `classify_ack_is_total_on_arbitrary_bytes` | no payload panics it — attacker-reachable, because channel decryption authenticates nothing and turns any bytes into some other bytes |
| `tm_header_peek_refuses_every_short_frame_and_reads_every_full_one` | every length below a header is refused and every full one decodes, proven across the boundary rather than at the two points a test would pick |
| `tm_pki_decrypt_refuses_every_frame_too_short_to_hold_one` | every frame below `header(16) + tag(8) + extra_nonce(4)` is refused, never read past |
| `tm_key_from_index_accepts_exactly_the_defined_range` | exactly `1..=255`, each index adding `index - 1` to the default key's last byte and nothing else, and `0` — which means "no crypto" on the wire — never silently yields a key. It said `1..=10` until 2026-12-15, when two stock builds were observed using 11 to 255 (`tests/captures/psk_index.json`): the proof was correct about a range that was wrong |
| `the_private_use_boundary_is_exactly_256` | `PRIVATE_APP` is a line, and a line checked at samples is checked nowhere in particular — this covers every `u32`, so no portnum upstream defines can ever be claimed by an extension. Proven on the helper rather than on `tm_extension_encode`, because putting protobuf encoding and AES-CTR under a model checker cost more than fifteen minutes and bought nothing; the tests carry the other half, that the encoder consults it |
| `tm_data_decode_is_total_on_arbitrary_bytes` | no payload panics the decoder a consumer calls on anything that decrypted |

**Three of these need an explicit `#[kani::unwind]`, and that is worth
understanding before trusting them.** `Data::decode` walks protobuf fields in a
loop Kani cannot bound by itself, and `tm_pki_decrypt`'s harness iterates every
length below the minimum frame. Without a bound the checker searches instead of
proving: the first attempt at these ran **past ten minutes without reporting a
single harness**.

**A bound that is too small would silently prove less**, which is why the
unwinding assertions matter more than the bound: they are themselves checks, and
they report `SUCCESS` here — meaning the loops are fully covered within the
bound rather than cut off inside it. A truncated proof and a complete one look
identical in the summary line, and only that check separates them.

The same lesson applies to symbolic lengths. A `usize` drawn by `kani::any()`
and passed to `slice::from_raw_parts` makes the checker model a slice of unknown
extent and is what made the first attempt intractable. These harnesses iterate
**concrete** lengths with symbolic **contents**, because the question — does
each length refuse or decode — is finite and is better asked that way.

**What these do not cover, and it is the larger half.** Nothing here says
anything about **pointer validity**. The FFI boundary is the trust edge
`docs/DISTRIBUTION.md` names — a caller passing a bad pointer or a wrong length
cannot be validated — so these harnesses supply real buffers and prove what
happens for arbitrary contents and lengths *within* them. That is the half that
is ours to guarantee. Null is checked at run time everywhere, because null is
the one bad pointer that can be recognised.

**What these do not cover, stated because the gap is easy to misread.** Nothing
here proves the AEAD is sound — that is AES-CCM's property, checked instead
against an independent implementation's answers in
`tests/captures/ccm_aad_vectors.json`. And `epoch_key` is deliberately absent:
proving anything about a digest's output means modelling SHA-256, and an earlier
draft of that harness asserted "distinct epochs derive distinct keys" — SHA-256
injectivity — which did not terminate.

**Why this matters more than the artifact check.** `check_rust_rules.sh`
inspects the built object for panic machinery. That is evidence — it says the
compiler emitted no panic path *it could see*, on one target, at one
optimisation level. A proof says no such path exists at all. Both are kept:
the check runs on every invocation and costs nothing, the proofs run on
demand.

The round-trip harness is the more interesting one. It rules out an
endianness or bit-position error across the entire input space, which is
exactly the class of bug that is self-consistent and only wrong against the
wire.

## Checked against someone else's answer

Not proven, but not self-referential either. Each of these is compared to a
value computed by an implementation that is not ours:

- **AES-128 / AES-256** — FIPS-197 published vectors.
- **SHA-256** — FIPS 180-4 vectors, and the derived key a stock node logged.
- **AES-256-CCM** — vectors from an independent implementation.
- **X25519** — RFC 7748 vectors, plus differential testing against `x25519-dalek` across 512 random agreements per run.
- **SHA-512** — the FIPS 180-4 examples, and agreement with `sha2` at every length from 0 to 512 bytes, whole and in uneven pieces.
- **Ed25519 verification** — the RFC 8032 §7.1 vectors, every single-bit corruption of one of them, rejection of `s + q`, and agreement with `ed25519-dalek` on 300 random signatures and corrupted copies of them.
- **XEdDSA signing** — 200 random signatures made here, each accepted by `ed25519-dalek`'s strict verifier under the Edwards key XEdDSA's conversion gives. That is an independent verifier accepting our output, which is the check signing can have without a reference signer.
- **Packet signatures** — every signature a stock 2.8.3 node made in `tests/captures/xeddsa_2_8_3.json` verifies, including a relayed copy, and stops verifying when any field the layout covers is changed.
- **The crypto provider seam** — a provider built only on RustCrypto (`sha2`, `aes`, `ctr`, `ccm`) and dalek (`x25519-dalek`, `ed25519-dalek`, `curve25519-dalek`), in `tests/host_unit/provider.rs`, gives byte-identical digests, X25519 agreements, CCM ciphertexts and tags, frames and XEdDSA signatures to the hand-written one on random inputs; it decrypts the captured on-air frames to the same bytes and gives the same verdict on every captured 2.8.3 packet. A provider that fails every call makes each routed path report the failure, which is what shows no path bypasses the provider it is given.
- **CCM tag lengths and forged messages** — a tag length RFC 3610 does not define (including zero, which would accept any forgery) is refused, and a message whose tag fails is put back to its ciphertext rather than left as unauthenticated plaintext. Both seen red.
- **The whole frame path** — real traffic captured off the air, decoded and
  re-encoded byte for byte.

## Proven by someone else, in the reference X25519

The X25519 **field arithmetic** is `fiat-crypto`'s, generated from Coq proofs.
Addition, subtraction, multiplication, squaring, carrying, the 121666 scalar
multiply, serialisation and the constant-time select are all verified upstream
and used unmodified. The Montgomery ladder and the inversion chain built on
them are ours.

That split is deliberate: the ladder is short, public and checked against RFC
7748 vectors and two independent implementations; the field arithmetic is
where subtle bugs live and where a proof is worth having. The bug this project
actually shipped — `fe_sub` biased by `p` instead of `2p` — was in the half
that is now verified.

## Neither proven nor independently checked

Stated plainly, because the gap is real:

- **Constant-time behaviour.** `x25519.rs` uses arithmetic masks rather than
  branches, but Rust cannot express "do not turn this into a branch" and no
  tool here verifies the emitted code. This is a strong expectation, not a
  guarantee, and it is not a defence against physical side-channel attack.
  Hardware can close this gap where software cannot: of the parts surveyed in
  `docs/HARDWARE-BACKENDS.md`, only the nRF54LM20's CRACEN accelerates
  Curve25519, and Nordic documents extended side-channel countermeasures for
  Montgomery curve multiplication on some SoCs. `code/protocol/backend.rs`
  is the seam that lets an implementer take it.
- **The ladder.** The field operations under it are proven; that the Montgomery ladder composes them into the right group operation is supported by RFC 7748 vectors and agreement with two independent implementations, not by proof.
- **The Edwards group law, point decoding and encoding, and both scalar multiplications in `xeddsa.rs`.** Same position as the ladder: built on proven field operations, checked against RFC 8032 and `ed25519-dalek`, not proven. Signing's base-point multiplication adds on every bit and selects with fiat's `selectznz`, and its scalar arithmetic reduces with masks; the constant-time caveat above applies to it unchanged.
- **XEdDSA nonce derivation.** Signing derives its nonce as the specification says, from the private scalar, the message and 64 caller-supplied random bytes. No verifier can see whether it did, because any nonce yields a valid signature. What is now checked is that the derivation computed here equals the same recipe computed with `curve25519-dalek`'s scalars and points and `sha2` (`tests/host_unit/provider.rs`): the signatures are byte-identical for the same randomness. That checks the arithmetic, not the recipe, since both were written from one reading of the specification. A reference signer from someone else, with fixed randomness, would settle the recipe, and none was available.

## Why the verified library was not used instead

Measured, not argued — see `docs/CRYPTO-DEPENDENCY.md`. `libcrux-curve25519`
is genuinely formally verified Rust, derived from HACL*. It also **requires a
global allocator**, which `docs/DISTRIBUTION.md` forbids outright, and adds 37
panic-related symbols over a no-dependency baseline where ours adds zero.

That is not a contradiction, and it is worth understanding rather than
dismissing: **"formally verified" names a specific property.** libcrux proves
functional correctness and secret independence. It does not prove
panic-freedom or allocation-freedom, and on those two it is the worst of the
options measured. Different proofs, different properties.
