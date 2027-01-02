// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the memberships give the backend of a Host, which its Planes are never handed.
//!
//! The tests need both servers, as `permguard_host_postgres::testing` and `permguard_s3::testing`
//! say, and are skipped without them.

#![allow(clippy::expect_used)]

use permguard_core::identifier::HostId;
use permguard_host::backend::Shared;
use permguard_host::composition::Backend;
use permguard_host::membership::store::SharedMembers;
use permguard_host::membership::task::SharedSessions;
use permguard_host::secrets::SharedSecrets;
use permguard_host::standing::testing::{ANOTHER, entry, joined};
use permguard_host::standing::{SharedEntries, of_space};
use permguard_host::tasks::watch::Relayed;
use permguard_host_core::ids::PlaneId;
use permguard_host_postgres::testing::{Cases, server};
use permguard_host_postgres_s3::{Connected, shared};
use permguard_membership_postgres::{OWNER, SCHEMA};

/// SEC-018: the memberships of every space, their sessions, their secrets and their hints are the
/// Host's alone.
#[test]
fn a_plane_is_handed_nothing_of_the_memberships_on_postgresql_and_s3() {
    let test = "a_plane_is_handed_nothing_of_the_memberships_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test)) else {
        return;
    };
    let cases = Cases::with(server, &[SCHEMA]);
    let backend = shared(
        &Connected {
            database: cases.next(),
            bucket,
        },
        &[OWNER],
    )
    .expect("the stores");

    of_the_host::<SharedMembers>(&backend);
    of_the_host::<SharedEntries>(&backend);
    of_the_host::<SharedSessions>(&backend);
    of_the_host::<SharedSecrets>(&backend);
    of_the_host::<Relayed>(&backend);
}

/// D-033: on the database too a Host reads which memberships of a space have not ended with none of
/// what runs them, each space its own.
#[test]
fn the_memberships_of_a_space_are_read_without_what_runs_them_on_postgresql_and_s3() {
    let test = "the_memberships_of_a_space_are_read_without_what_runs_them_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test)) else {
        return;
    };
    let cases = Cases::with(server, &[SCHEMA]);
    let backend = shared(
        &Connected {
            database: cases.next(),
            bucket,
        },
        &[OWNER],
    )
    .expect("the stores");
    let (space, another) = (PlaneId::from_bytes([1; 16]), PlaneId::from_bytes([2; 16]));
    let member = HostId::parse_hyphenated("01a26437-4af8-7cdf-a862-9ef8d58f9abf").expect("an id");
    let stands = |space| {
        of_space(Backend::Shared(&backend), space)
            .expect("the entries read")
            .into_iter()
            .map(|standing| standing.membership_id)
            .collect::<Vec<_>>()
    };
    let side = (backend
        .host_handle::<SharedMembers>()
        .expect("the memberships")
        .space)(space);
    assert!(stands(space).is_empty(), "an empty side");

    side.append(1, &joined([5; 16], ANOTHER, member).expect("encodes"))
        .expect("recorded");

    assert_eq!(stands(space), [[5; 16]]);
    assert!(stands(another).is_empty(), "the other space keeps none");
    side.append(2, &entry("orphaned", [5; 16], None).expect("encodes"))
        .expect("recorded");
    assert!(stands(space).is_empty(), "it ended");
}

fn of_the_host<T: Send + Sync + 'static>(backend: &Shared) {
    let name = std::any::type_name::<T>();
    assert!(backend.host_handle::<T>().is_some(), "{name}");
    assert!(backend.handle::<T>().is_none(), "{name}");
}
