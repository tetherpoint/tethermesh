// SPDX-FileCopyrightText: 2026 Matthew Klapman
// SPDX-License-Identifier: Apache-2.0

//! The roles crate against a 2.8.3 reference node
//! (`tests/captures/role_relay.json`), and against the published windows.

use tethermesh::airtime::DutyCycle;
use tethermesh::message::PortNum;
use tethermesh::routing::{ContentionWindow, Observed, Suppressed};
use tethermesh_roles::{
    is_core_portnum, should_relay, stored_by_2_8_3, Decision, DeviceRole, RebroadcastMode, Received, Refused, Window,
};

fn fixture() -> String {
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/captures/role_relay.json"))
        .expect("role_relay.json")
}

/// The innermost JSON objects that contain `key`.
fn objects<'a>(doc: &'a str, key: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(hit) = doc[from..].find(&format!("\"{key}\"")) {
        let at = from + hit;
        let open = doc[..at].rfind('{').expect("open");
        let close = at + doc[at..].find('}').expect("close");
        out.push(&doc[open..=close]);
        from = close;
    }
    out
}

fn field<'a>(obj: &'a str, key: &str) -> &'a str {
    let at = obj.find(&format!("\"{key}\"")).unwrap_or_else(|| panic!("{key} in {obj}"));
    let rest = obj[at + key.len() + 2..].trim_start_matches([':', ' ']);
    let end = rest.find([',', '}', '\n']).unwrap_or(rest.len());
    rest[..end].trim()
}

fn num(obj: &str, key: &str) -> u32 {
    field(obj, key).parse().unwrap_or_else(|_| panic!("{key} in {obj}"))
}

fn flag(obj: &str, key: &str) -> bool {
    match field(obj, key) {
        "true" => true,
        "false" => false,
        v => panic!("{key} = {v}"),
    }
}

fn observed(heard: bool) -> Observed {
    Observed { addressed_to_us: false, hop_limit: 3, snr_quarter_db: 20, duplicate: false, heard_relayed: heard, airtime_us: 50_000 }
}

fn decide(r: &Received, role: DeviceRole, mode: RebroadcastMode) -> Decision {
    let mut duty = DutyCycle::new(1000, 60_000, 0).expect("duty");
    should_relay(r, role, mode, &ContentionWindow::MESHTASTIC_SHAPE, &mut duty, 0)
}

fn relays(d: Decision) -> bool {
    matches!(d, Decision::Relay { .. })
}

/// Every case the reference was given: what it stored, and for each probe
/// whether it relayed, under what it stored.
#[test]
fn every_role_and_mode_matches_a_2_8_3_reference_node() {
    let doc = fixture();
    let cases = objects(&doc, "set_role");
    assert_eq!(cases.len(), 21, "fixture cases");
    let mut compared = 0;
    for c in cases {
        let given = (
            DeviceRole::from_wire(num(c, "set_role")).expect("role"),
            RebroadcastMode::from_wire(num(c, "set_mode")).expect("mode"),
        );
        let stored = (
            DeviceRole::from_wire(num(c, "stored_role")).expect("stored role"),
            RebroadcastMode::from_wire(num(c, "stored_mode")).expect("stored mode"),
        );
        assert_eq!(stored_by_2_8_3(given.0, given.1), stored, "stored, given {given:?}");

        let text = Some(PortNum(1));
        let probes = [
            ("plain", Received { observed: observed(false), on_own_channel: true, sender_known: false, portnum: text, involves_favourite: false }),
            ("foreign", Received { observed: observed(false), on_own_channel: false, sender_known: false, portnum: None, involves_favourite: false }),
            ("known", Received { observed: observed(false), on_own_channel: true, sender_known: true, portnum: text, involves_favourite: false }),
        ];
        for (name, r) in probes {
            assert_eq!(relays(decide(&r, stored.0, stored.1)), flag(c, name), "{name}, stored {stored:?}");
            compared += 1;
        }
    }
    assert_eq!(compared, 63);
}

/// Every portnum the reference was probed with, under `All` and
/// `CorePortnumsOnly`. NeighborInfo (71) is left out on purpose: the
/// reference relayed it under neither mode, from any sender, with any
/// payload, so whatever withholds it is not the rebroadcast mode, and this
/// crate does not model it (`docs/WIRE_REFERENCE.md`).
#[test]
fn the_core_portnums_are_the_ones_a_2_8_3_reference_node_relays() {
    let doc = fixture();
    let ports = objects(&doc, "portnum");
    assert!(ports.len() >= 17, "fixture ports");
    let mut compared = 0;
    for p in ports {
        let port = PortNum(num(p, "portnum"));
        if port.0 == 71 {
            assert!(!flag(p, "mode_0") && !flag(p, "mode_5"), "71 is withheld under every mode");
            continue;
        }
        let r = Received { observed: observed(false), on_own_channel: true, sender_known: true, portnum: Some(port), involves_favourite: false };
        assert_eq!(relays(decide(&r, DeviceRole::Client, RebroadcastMode::All)), flag(p, "mode_0"), "port {} under All", port.0);
        assert_eq!(relays(decide(&r, DeviceRole::Client, RebroadcastMode::CorePortnumsOnly)), flag(p, "mode_5"), "port {} under CorePortnumsOnly", port.0);
        assert_eq!(is_core_portnum(port), flag(p, "mode_5"), "port {}", port.0);
        compared += 1;
    }
    assert_eq!(compared, 16);
}

/// The published documentation's windows: routers early, `ROUTER_LATE` late
/// only after hearing another relay, `CLIENT_BASE` early for favourites and a
/// client otherwise, and a client cancels.
#[test]
fn each_role_relays_in_the_published_window_or_defers() {
    let r = |heard, fav| Received { observed: observed(heard), on_own_channel: true, sender_known: true, portnum: Some(PortNum(1)), involves_favourite: fav };
    let window = |d| match d {
        Decision::Relay { window, .. } => Some(window),
        Decision::No(_) => None,
    };
    let all = RebroadcastMode::All;
    for role in [DeviceRole::Router, DeviceRole::Repeater] {
        assert_eq!(window(decide(&r(false, false), role, all)), Some(Window::Early));
        assert_eq!(window(decide(&r(true, false), role, all)), Some(Window::Early), "{role:?} never defers");
    }
    assert_eq!(window(decide(&r(false, false), DeviceRole::RouterLate, all)), Some(Window::Default));
    assert_eq!(window(decide(&r(true, false), DeviceRole::RouterLate, all)), Some(Window::Late));
    assert_eq!(window(decide(&r(true, true), DeviceRole::ClientBase, all)), Some(Window::Early));
    assert_eq!(decide(&r(true, false), DeviceRole::ClientBase, all), Decision::No(Refused::Core(Suppressed::AlreadyRelayedByAnother)));
    for role in [DeviceRole::Client, DeviceRole::Tracker, DeviceRole::Sensor, DeviceRole::Tak, DeviceRole::ClientHidden, DeviceRole::LostAndFound, DeviceRole::TakTracker, DeviceRole::RouterClient] {
        assert_eq!(window(decide(&r(false, false), role, all)), Some(Window::Default), "{role:?}");
        assert_eq!(decide(&r(true, false), role, all), Decision::No(Refused::Core(Suppressed::AlreadyRelayedByAnother)), "{role:?}");
    }
    assert_eq!(decide(&r(false, false), DeviceRole::ClientMute, all), Decision::No(Refused::Muted));
}

/// The refusals name their reason, and the core's own refusals come first
/// only where the role layer has none of its own.
#[test]
fn each_refusal_names_its_reason() {
    let base = Received { observed: observed(false), on_own_channel: true, sender_known: true, portnum: Some(PortNum(1)), involves_favourite: false };
    let c = DeviceRole::Client;
    assert_eq!(decide(&base, c, RebroadcastMode::None), Decision::No(Refused::ModeNone));
    assert_eq!(decide(&Received { on_own_channel: false, ..base }, c, RebroadcastMode::LocalOnly), Decision::No(Refused::ForeignChannel));
    assert_eq!(decide(&Received { sender_known: false, ..base }, c, RebroadcastMode::KnownOnly), Decision::No(Refused::UnknownSender));
    assert!(relays(decide(&Received { sender_known: false, ..base }, c, RebroadcastMode::LocalOnly)));
    assert_eq!(decide(&Received { portnum: Some(PortNum(66)), ..base }, c, RebroadcastMode::CorePortnumsOnly), Decision::No(Refused::NotCorePortnum));
    assert!(relays(decide(&Received { portnum: None, on_own_channel: false, ..base }, c, RebroadcastMode::CorePortnumsOnly)));
    let spent = Received { observed: Observed { hop_limit: 0, ..observed(false) }, ..base };
    assert_eq!(decide(&spent, DeviceRole::Router, RebroadcastMode::All), Decision::No(Refused::Core(Suppressed::HopLimitExhausted)));
    let ours = Received { observed: Observed { addressed_to_us: true, ..observed(false) }, ..base };
    assert_eq!(decide(&ours, DeviceRole::Router, RebroadcastMode::All), Decision::No(Refused::Core(Suppressed::AddressedToUs)));
}
