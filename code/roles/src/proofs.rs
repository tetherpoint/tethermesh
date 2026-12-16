// SPDX-FileCopyrightText: 2026 Matthew Klapman
// SPDX-License-Identifier: Apache-2.0

//! Machine-checked proofs for the roles crate.
//!
//! `docs/SCOPE.md` requires a separate crate to inherit the whole regime, and
//! the proof table is part of it. Two properties a sampled test covers badly:
//! that a role only ever narrows the core's decision, and that the wire values
//! round-trip.
//!
//! Nothing here proves a role does what a stock node does; that is what the
//! captured observations in `tests/captures/role_relay.json` are checked
//! against.
//!
//! Run with `cargo kani -p tethermesh_roles`.

use crate::{should_relay, Decision, DeviceRole, RebroadcastMode, Received};
use tethermesh::airtime::DutyCycle;
use tethermesh::message::PortNum;
use tethermesh::routing::{self, ContentionWindow, Observed, Relay, Role};

/// For every frame, role and mode, the decision is total, a relay spends
/// exactly one hop, and nothing is relayed that the core refuses a node that
/// never defers. A role adds windows and refusals; it never adds a relay.
#[kani::proof]
fn a_role_never_relays_what_the_core_refuses() {
    let observed = Observed {
        addressed_to_us: kani::any(),
        hop_limit: kani::any(),
        snr_quarter_db: kani::any(),
        duplicate: kani::any(),
        heard_relayed: kani::any(),
        airtime_us: kani::any(),
    };
    let received = Received {
        observed,
        on_own_channel: kani::any(),
        sender_known: kani::any(),
        portnum: if kani::any() { Some(PortNum(kani::any())) } else { None },
        involves_favourite: kani::any(),
    };
    let Some(role) = DeviceRole::from_wire(kani::any()) else { return };
    let Some(mode) = RebroadcastMode::from_wire(kani::any()) else { return };
    let window = ContentionWindow::MESHTASTIC_SHAPE;
    let now: u64 = 0;
    let Some(duty) = DutyCycle::new(1000, 60_000, 0) else { return };

    let mut ours = duty;
    let mut core = duty;
    let decision = should_relay(&received, role, mode, &window, &mut ours, now);
    if let Decision::Relay { hop_limit, .. } = decision {
        assert!(observed.hop_limit >= 1, "a relay needs a hop to spend");
        assert!(hop_limit == observed.hop_limit - 1, "exactly one hop");
        match routing::should_relay(&observed, Role::Router, &window, &mut core, now) {
            Relay::After { hop_limit: h, .. } => assert!(h == hop_limit),
            Relay::No(_) => panic!("relayed what the core refuses"),
        }
    }
    if role == DeviceRole::ClientMute || mode == RebroadcastMode::None {
        assert!(!matches!(decision, Decision::Relay { .. }), "mute and NONE never relay");
    }
}

/// Every defined wire value decodes and encodes back to itself; every other
/// value decodes to nothing.
#[kani::proof]
fn wire_values_round_trip() {
    let v: u32 = kani::any();
    match DeviceRole::from_wire(v) {
        Some(r) => assert!(r.to_wire() == v && v <= 12),
        None => assert!(v > 12),
    }
    match RebroadcastMode::from_wire(v) {
        Some(m) => assert!(m.to_wire() == v && v <= 5),
        None => assert!(v > 5),
    }
}
