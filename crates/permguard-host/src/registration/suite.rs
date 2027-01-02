// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The conformance suite of the registrations' two stores: what a volume and `postgresql-s3` keep
//! the same (`req1-iam-community.md` One semantics on both backends). Tests only.
//!
//! | Rule of the contract                                                  | Proved by        |
//! | --------------------------------------------------------------------- | ---------------- |
//! | a registry is the empty one before its first change                   | [`registrations`] |
//! | a change made over a revision another handle moved is refused, nothing written | [`registrations`] |
//! | each coordinating space keeps a registry of its own                   | [`registrations`] |
//! | the Host's state is replaced whole, and every handle reads the last   | [`registered`]   |

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;

use super::host::{AtCoordinator, Registered, RegisteredStore, SpaceRegistered};
use super::registrar::{EnrolledHost, RegistrationStore, Registry};
use permguard_core::identifier::{HostId, PermguardId};
use permguard_host_core::ids::PlaneId;

const SPACE: PlaneId = PlaneId::from_bytes([0x51; 16]);
const OTHER: PlaneId = PlaneId::from_bytes([0x52; 16]);

/// A registry at `revision`, holding one Host enrolled and one challenge.
fn registry(revision: u64, challenge: &str) -> Registry {
    let mut hosts = BTreeMap::new();
    hosts.insert(
        HostId::parse_hyphenated("01a26437-4af8-7cdf-a862-9ef8d58f9abf").expect("a Host's id"),
        EnrolledHost {
            identifier: PermguardId::parse(
                "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
            )
            .expect("an identifier"),
            host_key: "thumbprint".to_owned(),
            suite: "ed25519-sha256-v1".to_owned(),
            epoch: 1,
            public_key: "cHVibGlj".to_owned(),
            enrollment: "ZW5yb2xsbWVudA".to_owned(),
            revoked_at: None,
            reported: false,
        },
    );
    let mut challenges = BTreeMap::new();
    challenges.insert(challenge.to_owned(), 1_800_000_300);
    Registry {
        revision,
        operation: Some(format!("operation-{revision}")),
        hosts,
        challenges,
        ..Registry::default()
    }
}

/// A coordinator's registry: `open` answers a new handle of a space's registry each time, as
/// another instance of the coordinator opens it.
pub fn registrations(open: &dyn Fn(PlaneId) -> Arc<dyn RegistrationStore>) {
    let store = open(SPACE);
    assert_eq!(store.load().expect("loads"), Registry::default());

    let first = registry(1, "first");
    store.store(0, &first).expect("the first change");
    assert_eq!(store.load().expect("loads"), first);

    // Another handle of the same space, another instance: it reads the same registry, and a
    // change over the revision it read before the other's write is refused, nothing written.
    let instance = open(SPACE);
    assert_eq!(instance.load().expect("loads"), first);
    let second = registry(2, "second");
    instance.store(1, &second).expect("the next change");
    store
        .store(1, &registry(2, "lost"))
        .expect_err("moved by the other instance");
    store
        .store(0, &registry(1, "again"))
        .expect_err("a first change made over one held");
    assert_eq!(store.load().expect("loads"), second);
    store.store(2, &registry(3, "third")).expect("read again");
    assert_eq!(instance.load().expect("loads").revision, 3);

    // Another coordinating space keeps a registry of its own.
    let other = open(OTHER);
    assert_eq!(other.load().expect("loads"), Registry::default());
    other.store(0, &registry(1, "other")).expect("its first");
    assert_eq!(open(SPACE).load().expect("loads").revision, 3);
    assert_eq!(
        open(OTHER).load().expect("loads").challenges.keys().next(),
        Some(&"other".to_owned())
    );
}

/// What a Host keeps of its enrollments and registrations: `open` answers a new handle each time.
pub fn registered(open: &dyn Fn() -> Arc<dyn RegisteredStore>) {
    let store = open();
    assert_eq!(store.load().expect("loads"), Registered::default());

    let at = |acknowledged: &str| {
        let mut spaces = BTreeMap::new();
        spaces.insert(
            SPACE.to_string(),
            SpaceRegistered {
                acknowledged: Some(acknowledged.to_owned()),
                made: None,
                pending: None,
            },
        );
        let mut coordinators = BTreeMap::new();
        coordinators.insert(
            "permguard://acme.com/global/eu-west-1/platform/audit-plane/default".to_owned(),
            AtCoordinator {
                enrolled_epoch: Some(1),
                enrolled_boot: Some("0198f2aa-0000-7000-8000-0000000000b1".to_owned()),
                spaces,
            },
        );
        Registered { coordinators }
    };
    store.store(&at("sha256:first")).expect("kept");
    assert_eq!(open().load().expect("loads"), at("sha256:first"));
    open().store(&at("sha256:second")).expect("replaced");
    assert_eq!(store.load().expect("loads"), at("sha256:second"));
}
