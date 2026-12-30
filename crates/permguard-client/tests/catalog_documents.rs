// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A zone and a ledger keep their JSON now that the client reads the core's own records: each
//! sample is one a Control Plane answers, every optional member once present and once left out.

#![cfg(feature = "catalog")]
#![allow(clippy::expect_used, clippy::panic)]

use permguard_client::catalog::{Imported, ServedLedger, ZonePage};
use permguard_core::catalog::{Ledger, Zone};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// `text` read as `T` and written again is `text`, byte for byte.
fn kept<T: DeserializeOwned + Serialize>(text: &str) {
    written_as::<T>(text, text);
}

/// `text`, which leaves out a member `T` always writes, is written `written`.
fn written_as<T: DeserializeOwned + Serialize>(text: &str, written: &str) {
    let name = std::any::type_name::<T>();
    let read: T = serde_json::from_str(text).unwrap_or_else(|why| panic!("{name}: {why}: {text}"));
    let again = serde_json::to_string(&read).expect("a document is written");
    assert_eq!(again, written, "{name}");
}

/// `text` with a member no version of `T` has.
fn with_an_unknown_member(text: &str) -> String {
    let inside = text.strip_suffix('}').expect("a document is an object");
    format!(r#"{inside},"unknown":1}}"#)
}

/// A document an older client still reads once the Authority Plane adds a member to it.
fn open<T: DeserializeOwned + Serialize>(text: &str) {
    written_as::<T>(&with_an_unknown_member(text), text);
}

const ZONE: &str = r#"{"id":"01010101-0101-0101-0101-010101010101","name":"shop","tenant":"platform","created_at":10,"updated_at":20,"revision":3}"#;
const PROVENANCE: &str = r#"{"manifest_digest":"sha256:00","source_host_id":"07070707070707070707070707070707","source_zone_id":"00000000-0000-0000-0000-00000000000a","source_ledger_id":"00000000-0000-0000-0000-00000000000b","exported_at":5,"heads":[{"ref":"main","head":"sha256:01"}]}"#;
const LEDGER_LEAST: &str = r#"{"id":"02020202-0202-0202-0202-020202020202","zone_id":"01010101-0101-0101-0101-010101010101","name":"policies","default_ref":"main","created_at":10,"updated_at":20,"revision":3,"state":"active"}"#;

fn ledger() -> String {
    format!(
        r#"{{"id":"02020202-0202-0202-0202-020202020202","zone_id":"01010101-0101-0101-0101-010101010101","name":"policies","default_ref":"stable","created_at":10,"updated_at":20,"revision":3,"state":"archived","provenance":{PROVENANCE},"import_incomplete":true}}"#
    )
}

#[test]
fn a_zone_and_a_ledger_read_and_write_as_they_did() {
    kept::<Zone>(ZONE);
    open::<Zone>(ZONE);
    let page = format!(r#"{{"zones":[{ZONE}],"next_page_token":"p2"}}"#);
    kept::<ZonePage>(&page);
    open::<ZonePage>(&page);
    let ledger = ledger();
    for text in [ledger.as_str(), LEDGER_LEAST] {
        kept::<Ledger>(text);
        open::<Ledger>(text);
        let imported = format!(
            r#"{{"mode":"re-home","manifest_digest":"sha256:00","source_host_id":"07070707070707070707070707070707","source_zone_id":"00000000-0000-0000-0000-00000000000a","ledgers":[{text}]}}"#
        );
        kept::<Imported>(&imported);
        open::<Imported>(&imported);
    }
}

#[test]
fn a_ledger_read_alone_carries_the_members_that_serve_it() {
    let member = r#"{"host_id":"07070707-0707-0707-0707-070707070707","membership_id":"m1","task_id":"t1","declared_assurance":"standard","assurance_binding_status":{"verdict":"accepted","current":true,"policy_revision":"r1","claims":[{"control":"c","class":"k","by":"b"}],"expires_at":"e"},"lease_state":"live","last_session_at":"s","progress":{"report_seq":4,"reported_at":"r","received_at":"v","state":"ready","checkpoint_digest":"sha256:02","stale":false}}"#;
    for text in [ledger().as_str(), LEDGER_LEAST] {
        kept::<ServedLedger>(text);
        open::<ServedLedger>(text);
        let served = format!(
            r#"{},"serving_members":[{member}]}}"#,
            text.strip_suffix('}').expect("an object")
        );
        kept::<ServedLedger>(&served);
        open::<ServedLedger>(&served);
    }
}

/// A Control Plane older than a member leaves it out: it reads as the core reads a record written
/// before the member was, and a member that says what no version says is refused.
#[test]
fn what_an_older_control_plane_leaves_out_reads_as_the_core_reads_it() {
    written_as::<Zone>(
        r#"{"id":"01010101-0101-0101-0101-010101010101","name":"shop","tenant":"platform","created_at":10,"updated_at":20}"#,
        r#"{"id":"01010101-0101-0101-0101-010101010101","name":"shop","tenant":"platform","created_at":10,"updated_at":20,"revision":1}"#,
    );
    written_as::<ServedLedger>(
        r#"{"id":"02020202-0202-0202-0202-020202020202","zone_id":"01010101-0101-0101-0101-010101010101","name":"p","created_at":10,"updated_at":20}"#,
        r#"{"id":"02020202-0202-0202-0202-020202020202","zone_id":"01010101-0101-0101-0101-010101010101","name":"p","default_ref":"main","created_at":10,"updated_at":20,"revision":1,"state":"active"}"#,
    );
    let unknown = LEDGER_LEAST.replace("active", "frozen");
    assert!(serde_json::from_str::<ServedLedger>(&unknown).is_err());
}
