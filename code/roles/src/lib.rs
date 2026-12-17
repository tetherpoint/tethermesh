// SPDX-FileCopyrightText: 2026 Matthew Klapman
// SPDX-License-Identifier: Apache-2.0

//! `roles` — Meshtastic's device roles and rebroadcast modes.
//!
//! A Meshtastic node's role (`Config.DeviceConfig.role`) and rebroadcast mode
//! (`Config.DeviceConfig.rebroadcast_mode`) decide which received frames it
//! relays and in which contention window. This crate implements that decision
//! on top of the core's [`tethermesh::routing::should_relay`].
//!
//! # Optional by construction
//!
//! A separate crate the core does not depend on. A consumer building a plain
//! client calls `routing::should_relay` with `Role::Client` and never compiles
//! a line of this; one that wants every role takes this crate as well.
//!
//! # Where each rule comes from
//!
//! - The role and mode values and their meanings: the pinned schema
//!   (`config.proto`, v2.8.3), read as a specification.
//! - The contention windows: the published documentation, which names three
//!   (early, default, late) and says which role uses which.
//! - Which frames each role and mode relays at all, and how a node stores a
//!   role it is given: observed on 2026-12-16 against the pinned 2.8.3
//!   reference, with frames injected from nodes that do not exist
//!   (`tests/captures/role_relay.json`).
//!
//! # What is not settled, stated before anyone relies on it
//!
//! **The early and late windows have no published length**, and the reference
//! cannot show one over its UDP transport, where it relays within about 100 ms
//! with no contention wait at all. So a [`Decision::Relay`] names its
//! [`Window`] and carries the default window's width; how much shorter an early
//! window is, and how much later a late one starts, is the caller's radio layer
//! to decide and is unmeasured. Settling it needs radios.
//!
//! **A window may have no single length.** The published mesh-algorithm page
//! says the contention window's size "depends on the current channel
//! utilization" and is "larger for a higher channel utilization", as well as
//! being smaller for a low SNR. The core scales its default window by SNR
//! only; channel utilization is not modelled there or here. Its one measured
//! width (23 to 142 slots at about 6 dB SNR, on 2.7-era hardware) was taken at
//! a channel load that was not recorded. Whether utilization also moves the
//! early and late windows is unpublished. Gateway analytics built on MQTT
//! cannot settle any of this: `rx_time` is whole seconds by one gateway's
//! clock, and a slot is tens of milliseconds.
//!
//! **Deferral** (a client cancelling when it hears another node relay first)
//! cannot be observed over UDP either, for the same reason. It follows the
//! core's documented and bench-measured rule.
//!
//! **`CLIENT_BASE` for a favourite**: the schema's comment says it is treated
//! "as `ROUTER_LATE`"; all three published pages say it takes the **early**
//! window and always relays. This follows the published pages, and records the
//! disagreement in `docs/WIRE_REFERENCE.md`.

#![no_std]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(unsafe_code)]
#![deny(missing_docs)]

use tethermesh::airtime::DutyCycle;
use tethermesh::message::PortNum;
use tethermesh::routing::{self, ContentionWindow, Observed, Relay, Role, Suppressed};

/// `Config.DeviceConfig.Role`, by its wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceRole {
    /// 0: an ordinary node. Relays in the default window, and cancels if it
    /// hears another node relay first.
    Client,
    /// 1: never relays frames from other nodes.
    ClientMute,
    /// 2: infrastructure. Always relays, in the early window.
    Router,
    /// 3: deprecated in 2.3.15. Kept so the value decodes; relays as `Client`.
    RouterClient,
    /// 4: deprecated in 2.7.11. Relays as `Router`. A 2.8.3 node given this
    /// role stores `Client` instead (see [`stored_by_2_8_3`]).
    Repeater,
    /// 5: prioritises its own position broadcasts; relays as `Client`.
    Tracker,
    /// 6: prioritises its own telemetry; relays as `Client`.
    Sensor,
    /// 7: for an ATAK end-user device; relays as `Client`.
    Tak,
    /// 8: only broadcasts as needed, and is not shown in node lists. Relays as
    /// `Client`; a 2.8.3 node stores it with `LocalOnly`.
    ClientHidden,
    /// 9: broadcasts its position as a text message for recovery; relays as
    /// `Client`.
    LostAndFound,
    /// 10: automatic TAK position reports; relays as `Client`.
    TakTracker,
    /// 11: relays as `Client`, but on hearing another node relay first it
    /// moves to the late window instead of cancelling.
    RouterLate,
    /// 12: for frames from or to a favourite node, relays as `Router`; for all
    /// others, as `Client`.
    ClientBase,
}

impl DeviceRole {
    /// The role for a wire value, or `None` for one this schema does not
    /// define. A caller that meets an unknown value should treat the node as a
    /// client, which is the default the schema gives value 0.
    #[must_use]
    // Not inlined: compiled here, so gates/check_rust_rules.sh inspects this
    // crate's own code for panic paths. Left to the compiler, these small
    // functions are emitted only into callers, and this crate's object held
    // nothing but `should_relay`.
    #[inline(never)]
    pub fn from_wire(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Client,
            1 => Self::ClientMute,
            2 => Self::Router,
            3 => Self::RouterClient,
            4 => Self::Repeater,
            5 => Self::Tracker,
            6 => Self::Sensor,
            7 => Self::Tak,
            8 => Self::ClientHidden,
            9 => Self::LostAndFound,
            10 => Self::TakTracker,
            11 => Self::RouterLate,
            12 => Self::ClientBase,
            _ => return None,
        })
    }

    /// The wire value.
    #[must_use]
    #[inline(never)]
    pub fn to_wire(self) -> u32 {
        match self {
            Self::Client => 0,
            Self::ClientMute => 1,
            Self::Router => 2,
            Self::RouterClient => 3,
            Self::Repeater => 4,
            Self::Tracker => 5,
            Self::Sensor => 6,
            Self::Tak => 7,
            Self::ClientHidden => 8,
            Self::LostAndFound => 9,
            Self::TakTracker => 10,
            Self::RouterLate => 11,
            Self::ClientBase => 12,
        }
    }

    /// Marked deprecated in the schema.
    #[must_use]
    pub fn is_deprecated(self) -> bool {
        matches!(self, Self::RouterClient | Self::Repeater)
    }

    /// Shown in other nodes' lists. The published comparison table says no
    /// only for `ClientHidden`; the schema says the same of the deprecated
    /// `Repeater`.
    #[must_use]
    pub fn visible_in_node_list(self) -> bool {
        !matches!(self, Self::ClientHidden | Self::Repeater)
    }
}

/// `Config.DeviceConfig.RebroadcastMode`, by its wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebroadcastMode {
    /// 0: relay everything heard on the same modem settings, including
    /// channels this node cannot decrypt.
    All,
    /// 1: kept for compatibility; behaves as `All`.
    AllSkipDecoding,
    /// 2: relay only frames on this node's own channels.
    LocalOnly,
    /// 3: as `LocalOnly`, and only from senders this node already knows.
    KnownOnly,
    /// 4: relay nothing, as `ClientMute`.
    None,
    /// 5: relay only the core portnums ([`is_core_portnum`]), and frames this
    /// node cannot decrypt.
    CorePortnumsOnly,
}

impl RebroadcastMode {
    /// The mode for a wire value, or `None` for one this schema does not
    /// define.
    #[must_use]
    #[inline(never)]
    pub fn from_wire(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::All,
            1 => Self::AllSkipDecoding,
            2 => Self::LocalOnly,
            3 => Self::KnownOnly,
            4 => Self::None,
            5 => Self::CorePortnumsOnly,
            _ => return None,
        })
    }

    /// The wire value.
    #[must_use]
    #[inline(never)]
    pub fn to_wire(self) -> u32 {
        match self {
            Self::All => 0,
            Self::AllSkipDecoding => 1,
            Self::LocalOnly => 2,
            Self::KnownOnly => 3,
            Self::None => 4,
            Self::CorePortnumsOnly => 5,
        }
    }
}

/// A portnum `CorePortnumsOnly` relays.
///
/// The nine the schema's enum description lists: Text, Position, NodeInfo,
/// Routing, Admin, Waypoint, Store and Forward, Telemetry and Traceroute. The
/// schema's comment on the value lists only five (NodeInfo, Text, Position,
/// Telemetry, Routing); the reference settles it for the description (2026-12-16,
/// `tests/captures/role_relay.json`): under this mode a 2.8.3 node relayed all
/// nine and dropped Detection Sensor, Reply, PAX Counter, Range Test, ATAK,
/// Map Report and a private-range port. Ports never probed are treated as not
/// core, which is what the description implies.
#[must_use]
#[inline(never)]
pub fn is_core_portnum(portnum: PortNum) -> bool {
    matches!(portnum.0, 1 | 3 | 4 | 5 | 6 | 8 | 65 | 67 | 70)
}


/// What a 2.8.3 reference node stores when it is given this role and mode.
///
/// A node does not always keep what it is told. Observed on 2026-12-16
/// (`tests/captures/role_relay.json`), and only for these inputs:
///
/// | given | stored |
/// |---|---|
/// | `Repeater`, `All` | `Client`, `All`: the deprecated role is refused |
/// | `Router`, `All` or `None` | `Router`, `CorePortnumsOnly` |
/// | `ClientHidden`, `All` | `ClientHidden`, `LocalOnly` |
/// | `RouterLate`, `None` | `RouterLate`, `All` |
///
/// Every other observed pair was stored unchanged, including `None` on
/// `Client`, `Tracker`, `Sensor` and `TakTracker` (the published page says
/// `None` is permitted only on the last three; the node accepted it on
/// `Client` too). Pairs never observed are returned unchanged, apart from the
/// two role-wide rules above (`Repeater` and `Router`), which are extended to
/// every mode and are **unverified** beyond the modes in the table.
///
/// This is a node's configuration behaviour, not the relay decision: a
/// consumer that wants to behave as a 2.8.3 node does on being configured
/// applies it before storing; [`should_relay`] takes whatever is stored.
#[must_use]
#[inline(never)]
pub fn stored_by_2_8_3(role: DeviceRole, mode: RebroadcastMode) -> (DeviceRole, RebroadcastMode) {
    match (role, mode) {
        (DeviceRole::Repeater, m) => (DeviceRole::Client, m),
        (DeviceRole::Router, _) => (DeviceRole::Router, RebroadcastMode::CorePortnumsOnly),
        (DeviceRole::ClientHidden, RebroadcastMode::All) => (DeviceRole::ClientHidden, RebroadcastMode::LocalOnly),
        (DeviceRole::RouterLate, RebroadcastMode::None) => (DeviceRole::RouterLate, RebroadcastMode::All),
        pair => pair,
    }
}

/// Which contention window a relay is drawn from.
///
/// The published documentation names three. Only the default one has a
/// measured width in this repository (the core's [`ContentionWindow`]), at one
/// unrecorded channel load; the published pages say a window also grows with
/// channel utilization, which is not modelled. See the crate documentation for
/// what is not settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// Before the default window: `Router`, `Repeater`, and `ClientBase` for a
    /// favourite. Pre-empts other nodes' relays.
    Early,
    /// The ordinary window, scaled by SNR.
    Default,
    /// After the default window: `RouterLate` once it has heard another node
    /// relay the frame.
    Late,
}

/// What the caller knows about a received frame, beyond what the core needs.
#[derive(Debug, Clone, Copy)]
pub struct Received {
    /// The facts the core's decision takes.
    pub observed: Observed,
    /// The frame decrypted under one of this node's own channels. `LocalOnly`
    /// and `KnownOnly` relay nothing else.
    pub on_own_channel: bool,
    /// The sender is in this node's node database. `KnownOnly` relays only
    /// frames from known senders.
    pub sender_known: bool,
    /// The decrypted portnum, or `None` when the frame was not decrypted.
    pub portnum: Option<PortNum>,
    /// The sender or the destination is one of this node's favourites. Only
    /// `ClientBase` reads it.
    pub involves_favourite: bool,
}

/// Why a role or mode refused a frame the core alone might have relayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The core refused it, for the reason given.
    Core(Suppressed),
    /// The role is `ClientMute`.
    Muted,
    /// The rebroadcast mode is `None`.
    ModeNone,
    /// `LocalOnly` or `KnownOnly`, and the frame is not on one of this node's
    /// channels.
    ForeignChannel,
    /// `KnownOnly`, and the sender is not in the node database.
    UnknownSender,
    /// `CorePortnumsOnly`, and the decrypted portnum is not a core one.
    NotCorePortnum,
}

/// The rebroadcast decision for a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Relay, drawing the backoff from `window`.
    ///
    /// As with the core's [`Relay::After`], `window_slots` is a width to draw
    /// from uniformly, not a wait. It is the default window's width at this
    /// SNR whatever the window; see [`Window`].
    Relay {
        /// Which window.
        window: Window,
        /// The default window's width at the frame's SNR, in slots.
        window_slots: u8,
        /// `hop_limit` already decremented, to write into the relayed frame.
        hop_limit: u8,
    },
    /// Do not relay.
    No(Refused),
}

/// Decide whether a node with this role and mode relays a received frame, and
/// in which window.
///
/// The role and mode only ever **narrow** the core's decision: anything the
/// core refuses for a non-deferring node (addressed to us, duplicate, hop limit
/// exhausted, duty budget) is refused here too. What a role adds is whether
/// hearing another relay cancels ours, and which window ours is drawn from.
///
/// Like the core's, this checks the duty budget and does not charge it.
#[must_use]
pub fn should_relay(
    received: &Received,
    role: DeviceRole,
    mode: RebroadcastMode,
    window: &ContentionWindow,
    duty: &mut DutyCycle,
    now_us: u64,
) -> Decision {
    if role == DeviceRole::ClientMute {
        return Decision::No(Refused::Muted);
    }
    match mode {
        RebroadcastMode::All | RebroadcastMode::AllSkipDecoding => {}
        RebroadcastMode::None => return Decision::No(Refused::ModeNone),
        RebroadcastMode::LocalOnly | RebroadcastMode::KnownOnly => {
            if !received.on_own_channel {
                return Decision::No(Refused::ForeignChannel);
            }
            if mode == RebroadcastMode::KnownOnly && !received.sender_known {
                return Decision::No(Refused::UnknownSender);
            }
        }
        // A frame this node could not decrypt has no portnum to judge, and
        // the reference relays it under this mode (observed 2026-12-16): the
        // mode filters what the node can read, not what it cannot.
        RebroadcastMode::CorePortnumsOnly => {
            if received.portnum.is_some_and(|p| !is_core_portnum(p)) {
                return Decision::No(Refused::NotCorePortnum);
            }
        }
    }

    let heard = received.observed.heard_relayed;
    let (core_role, chosen) = match role {
        DeviceRole::Router | DeviceRole::Repeater => (Role::Router, Window::Early),
        DeviceRole::ClientBase if received.involves_favourite => (Role::Router, Window::Early),
        DeviceRole::RouterLate if heard => (Role::Router, Window::Late),
        _ => (Role::Client, Window::Default),
    };
    match routing::should_relay(&received.observed, core_role, window, duty, now_us) {
        Relay::After { window_slots, hop_limit } => Decision::Relay { window: chosen, window_slots, hop_limit },
        Relay::No(why) => Decision::No(Refused::Core(why)),
    }
}

#[cfg(kani)]
mod proofs;
