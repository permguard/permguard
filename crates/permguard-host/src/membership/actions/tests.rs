// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::identifier::HostId;
use permguard_core::{AuditEvent, AuditOutcome, AuditPhase, Fact, Subject};
use permguard_host_core::storage::volume::Volume;
use permguard_objects::digest::Digest;

use super::*;
use crate::audit::{CONTROL, Engine, Stamp, query};
use crate::time::{ManualClock, ManualMonotonic, TimeGuard};

/// An audit engine on `volume` that records the memberships' actions beside the Host's.
fn engine(volume: &Volume) -> Engine {
    let time = Arc::new(TimeGuard::new(
        Arc::new(ManualClock::at(1_800_000_000)),
        Arc::new(ManualMonotonic::default()),
        Duration::from_secs(30),
    ));
    let stamp = Stamp {
        host_id: HostId::from_bytes([1; 16]),
        boot_id: [2; 16],
        build: "9.9.9".to_owned(),
        config_revision: Digest::compute(b"settings"),
    };
    Engine::open(volume, registry(), stamp, time, None).expect("the engine opens")
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-membership-actions-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

/// A member's session is recorded with the registration it resolved, its Host and its space:
/// the facts `session::Context::establish` writes are the ones the action declares, so no session
/// on a registration is refused for its own record.
#[test]
fn a_session_established_on_a_registration_is_recorded() {
    let root = scratch("session-established");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let engine = engine(&volume);
    let plane_id = "01a27c94-52a8-78c2-b006-f676433aa7d0";
    engine
        .append(
            &AuditEvent::new(
                crate::session::AUDIT_ESTABLISHED,
                Subject::System("host:01a27c94-52a8-7c04-98e9-d0007758c813"),
            )
            .with_outcome(AuditOutcome::Ok)
            .with_facts(&[
                ("operation", Fact::Text("enroll")),
                ("declared_assurance", Fact::Text("production")),
                (
                    "host_id",
                    Fact::Text("01a27c94-52a8-7c04-98e9-d0007758c813"),
                ),
                ("plane_id", Fact::Text(plane_id)),
            ])
            .on(plane_id),
            None,
        )
        .expect("the session is recorded");
    let _ = std::fs::remove_dir_all(root);
}

/// Audit Plane ("The Host's trail: kept apart from each space's trail"); Restore and clone: a
/// coordinating side's membership change, which names the Control Plane's space, is kept in that
/// space's own trail, never the Host's, whose batch would carry a record of another space.
#[test]
fn a_coordinating_sides_membership_change_is_recorded_in_its_spaces_trail_never_the_hosts() {
    let root = scratch("membership-space-root");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let control = permguard_core::identifier::PermguardId::parse(
        "permguard://cluster.local/global/local-region/platform/control-plane/billing",
    )
    .expect("an identifier");
    let opened = crate::spaces::open(
        &crate::spaces::VolumeSpaces::new(&volume),
        std::slice::from_ref(&control),
        1_800_000_000_000,
    )
    .expect("the registry");
    let control = *opened
        .spaces
        .of(&control)
        .expect("its space")
        .plane_id()
        .as_bytes();
    let engine = engine(&volume);
    let facts = [
        ("change", Fact::Text("granted")),
        ("after", Fact::Text("{}")),
        ("security_epoch", Fact::Uint(0)),
        ("security_number", Fact::Uint(4)),
    ];
    let kept = engine
        .record(
            &AuditEvent::new(
                crate::membership::security::AUDIT_RECORDED,
                Subject::System("host"),
            )
            .in_operation(&[7; 16], AuditPhase::Intent)
            .on("01a2830b-5a28-7ef4-8a60-fc0a75f7b881")
            .in_space(control)
            .with_facts(&facts),
            None,
        )
        .expect("kept")
        .expect("a security record");
    assert_eq!(kept.trail, format!("security:{CONTROL}"));
    let host = engine
        .read(Class::Security, HOST, &query::Query::default())
        .expect("read");
    assert!(
        host.records.iter().all(|record| record.plane_id.is_none()),
        "the Host's trail holds no space's record"
    );
    let _ = std::fs::remove_dir_all(root);
}
