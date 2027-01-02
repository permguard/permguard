// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The all-in-one binary on the `postgresql-s3` backend (ISO-005): the tables its start makes are the
//! Host's and those of what it is told to run, with the capabilities that needs, and no other
//! owner's. It is refused there a Data Plane, which keeps its state on files.
//!
//! The first test needs both servers: `scripts/test-s3.sh --then scripts/test-postgres.sh` starts
//! them.

#![cfg(unix)]
#![allow(clippy::expect_used)]

mod support;

use permguard_host_postgres::testing::tables_of;
use permguard_host_postgres_s3::testing::{Served, refused};
use support::hosts;

const BINARY: &str = env!("CARGO_BIN_EXE_permguard-all-in-one");

/// The sections of a server that runs `planes`, each of those this names with a listener.
fn running(planes: &[&str]) -> String {
    let authority = hosts::free_port();
    let listener = |plane: &str, port: u16| {
        format!(
            "{plane}Plane:\n{}  public:\n    http:\n      addr: 127.0.0.1:{port}\n      \
             tls: {{ cert: tls/{plane}-plane.pem, key: tls/{plane}-plane.key }}\n",
            if plane == "authority" {
                ""
            } else {
                "  name: default\n"
            },
        )
    };
    let mut sections = format!(
        "runtime:\n  planes: [{}]\n{}",
        planes.join(", "),
        support::platform(
            hosts::free_port(),
            &format!("https://localhost:{authority}"),
            &support::SHARED
        ),
    );
    for plane in planes.iter().filter(|plane| **plane != "platform") {
        let port = match *plane {
            "authority" => authority,
            _ => hosts::free_port(),
        };
        sections.push_str(&listener(plane, port));
    }
    sections
}

/// The tables are read from the database's catalog while the server serves, and compared with those
/// the steps of each owner expected create, so one more is a failure too: every Plane it serves
/// there, the Platform Plane alone, which keeps nothing, and two Planes of those it carries.
#[test]
fn iso_005_the_all_in_one_makes_the_tables_it_serves_alone_on_postgresql_and_s3() {
    let host = permguard_host_postgres::SCHEMA;
    let authority = permguard_authority_plane_postgres_s3::PLANE.schema;
    let audit = permguard_audit_plane_postgres_s3::PLANE.schema;
    for (deployment, planes, expected) in [
        (
            "all-in-one-every",
            &["platform", "authority", "audit", "control", "inventory"][..],
            &[
                host,
                permguard_membership_postgres::SCHEMA,
                permguard_stream_postgres_s3::SCHEMA,
                authority,
                permguard_control_plane_postgres_s3::PLANE.schema,
                audit,
                permguard_inventory_plane_postgres_s3::PLANE.schema,
            ][..],
        ),
        ("all-in-one-platform", &["platform"], &[host]),
        (
            "all-in-one-two",
            &["platform", "authority", "audit"],
            &[host, authority, audit],
        ),
    ] {
        let Some(mut served) = Served::start(
            "iso_005_the_all_in_one_makes_the_tables_it_serves_alone_on_postgresql_and_s3",
            deployment,
            BINARY,
            &running(planes),
        ) else {
            return;
        };
        assert_eq!(served.tables(), tables_of(expected), "{deployment}");
    }
}

/// Refused before anything is opened, whatever else it is told to run.
#[test]
fn iso_005_the_all_in_one_runs_a_data_plane_on_files_alone() {
    let said = refused(
        "all-in-one-data",
        BINARY,
        &running(&["platform", "authority", "control", "data"]),
    );
    assert!(
        said.contains(
            "storage.backend is `postgresql-s3`, and a process that runs the Data Plane keeps its \
             state on `files`: run the Data Plane in a process of its own"
        ),
        "{said}"
    );
}
