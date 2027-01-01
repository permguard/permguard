// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! In which list each handle of the backend is: what the Planes' stores are made of, or what the
//! Host alone uses.
//!
//! The test needs both servers, as `permguard_host_postgres::testing` and `permguard_s3::testing`
//! say, and is skipped without them.

#![allow(clippy::expect_used)]

use permguard_host::audit::ship::ShippedState;
use permguard_host::backend::Shared;
use permguard_host::composition::ArrivalsRelayed;
use permguard_host::jobs::Jobs;
use permguard_host::membership::store::SharedMembers;
use permguard_host::membership::task::SharedSessions;
use permguard_host::registration::store::SharedRegistrations;
use permguard_host::tasks::watch::Relayed;
use permguard_host_postgres::testing::{Cases, server};
use permguard_host_postgres_s3::{Connected, shared};
use permguard_stream::engine::consumer::store::ConsumerRuns;

/// SEC-018: the database, the bucket and the memberships of every space are the Host's alone, and a
/// Plane finds what its own stores are made of.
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
    of_the_host::<SharedMembers>(&backend);
    of_the_host::<SharedSessions>(&backend);
    of_the_host::<ShippedState>(&backend);
    of_the_host::<Relayed>(&backend);
    of_the_host::<ArrivalsRelayed>(&backend);
    of_the_planes::<Jobs>(&backend);
    of_the_planes::<ConsumerRuns>(&backend);
    of_the_planes::<SharedRegistrations>(&backend);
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
