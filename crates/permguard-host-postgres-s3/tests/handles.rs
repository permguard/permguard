// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! In which list each handle of the Host's own is: what the Planes' stores are made of, or what the
//! Host alone uses.
//!
//! The tests need both servers, as `permguard_host_postgres::testing` and `permguard_s3::testing`
//! say, and are skipped without them.

#![allow(clippy::expect_used)]

use permguard_host::audit::ship::ShippedState;
use permguard_host::backend::Shared;
use permguard_host::composition::Backend;
use permguard_host::jobs::Jobs;
use permguard_host::registration::store::SharedRegistrations;
use permguard_host::standing::{SharedEntries, of_space};
use permguard_host_core::ids::PlaneId;
use permguard_host_postgres::testing::{Cases, server};
use permguard_host_postgres_s3::{Connected, shared};

/// SEC-018: the database and the bucket are the Host's alone, and a Plane finds what its own stores
/// are made of.
#[test]
fn a_plane_is_handed_nothing_of_the_hosts_on_postgresql_and_s3() {
    let test = "a_plane_is_handed_nothing_of_the_hosts_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test)) else {
        return;
    };
    let cases = Cases::new(server);
    let backend = shared(
        &Connected {
            database: cases.next(),
            bucket,
        },
        &[],
    )
    .expect("the Host's stores");

    of_the_host::<Connected>(&backend);
    of_the_host::<SharedEntries>(&backend);
    of_the_host::<ShippedState>(&backend);
    of_the_planes::<Jobs>(&backend);
    of_the_planes::<SharedRegistrations>(&backend);
}

/// A Host none of whose Planes is granted anything by another Host says so of each of its spaces,
/// and starts: who keeps what they are granted is not linked (D-033, D-044).
#[test]
fn the_spaces_of_a_host_alone_are_granted_nothing_on_postgresql_and_s3() {
    let test = "the_spaces_of_a_host_alone_are_granted_nothing_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test)) else {
        return;
    };
    let cases = Cases::new(server);
    let backend = shared(
        &Connected {
            database: cases.next(),
            bucket,
        },
        &[],
    )
    .expect("the Host's stores");

    let standing = of_space(Backend::Shared(&backend), PlaneId::from_bytes([1; 16]))
        .expect("the entries read");

    assert!(standing.is_empty(), "none stands");
}

fn of_the_host<T: Send + Sync + 'static>(backend: &Shared) {
    let name = std::any::type_name::<T>();
    assert!(backend.host_handle::<T>().is_some(), "{name}");
    assert!(backend.handle::<T>().is_none(), "{name}");
}

fn of_the_planes<T: Send + Sync + 'static>(backend: &Shared) {
    let name = std::any::type_name::<T>();
    assert!(backend.handle::<T>().is_some(), "{name}");
    assert!(backend.host_handle::<T>().is_none(), "{name}");
}
