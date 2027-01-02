// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Generates the selected contracts of `contracts/proto`, once for the whole workspace.
//!
//! Each contract is a feature: its messages are generated when it is on, the client stubs of its
//! services with `<contract>-client`, the server stubs with `<contract>-server`. Before this
//! package the client library, each server, the Host and the conformance crate generated their own
//! copies, so one message was a different Rust type in each.
//!
//! A contract's file is read only by a build that selects the contract, or one that imports it: a
//! Plane's contract can be changed or taken away and no other Plane is built again (ISO-011).
//! `scripts/check-contracts-apart.sh` holds it.

use std::collections::BTreeSet;
use std::error::Error;
use std::path::{Path, PathBuf};

/// The messages the Host's own contract and its memberships' both say, of the package
/// `permguard.host.v1`.
const HOST_COMMON: &str = "permguard/host/v1/common.proto";

/// The contracts: the feature, as Cargo spells it in the environment, the files, and whether the
/// `serde` feature makes its messages serialize.
const CONTRACTS: &[(&str, &[&str], bool)] = &[
    (
        "CONTROL",
        &[
            "permguard/control/v1/control_plane.proto",
            "permguard/control/v1/notp.proto",
            "permguard/control/v1/decisions.proto",
            "permguard/control/v1/events.proto",
        ],
        false,
    ),
    (
        "DATA",
        &[
            "permguard/data/v1/data_plane.proto",
            "permguard/data/v1/pdp.proto",
        ],
        false,
    ),
    ("HOST", &[HOST_COMMON, "permguard/host/v1/host.proto"], true),
    (
        "MEMBERSHIP",
        &["permguard/membership/v1/membership.proto"],
        true,
    ),
    ("STREAM", &["permguard/stream/v1/stream.proto"], true),
    (
        "AUTHORITY",
        &["permguard/authority/v1/authority.proto"],
        true,
    ),
    ("AUDIT", &["permguard/audit/v1/audit_plane.proto"], false),
    (
        "INVENTORY",
        &["permguard/inventory/v1/inventory_plane.proto"],
        true,
    ),
    ("HEALTH", &["grpc/health/v1/health.proto"], false),
];

fn on(feature: &str) -> bool {
    std::env::var_os(format!("CARGO_FEATURE_{feature}")).is_some()
}

/// Names to Cargo each of `files` and every file they import, so that a change of one of them, and
/// of no other, runs this script again, and refuses one that is not there. What protoc brings of
/// its own, `google/protobuf`, is left out.
fn watched(root: &Path, files: &[&str]) -> Result<(), Box<dyn Error>> {
    let mut seen = BTreeSet::new();
    let mut waiting: Vec<String> = files.iter().map(ToString::to_string).collect();
    while let Some(file) = waiting.pop() {
        if file.starts_with("google/protobuf/") || !seen.insert(file.clone()) {
            continue;
        }
        let path = root.join(&file);
        println!("cargo:rerun-if-changed={}", path.display());
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("a contract is not at {}: {error}", path.display()))?;
        waiting.extend(
            text.lines()
                .filter(|line| line.trim_start().starts_with("import "))
                .filter_map(|line| line.split('"').nth(1))
                .map(ToOwned::to_owned),
        );
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let root = Path::new("../../contracts/proto");
    // Cargo watches this script by itself only while it names no other file.
    println!("cargo:rerun-if-changed=build.rs");

    for (feature, files, serializes) in CONTRACTS {
        if !on(feature) {
            continue;
        }
        watched(root, files)?;
        let protos: Vec<PathBuf> = files.iter().map(|file| root.join(file)).collect();
        let configured = || {
            let builder = tonic_prost_build::configure()
                .build_client(on(&format!("{feature}_CLIENT")))
                .build_server(on(&format!("{feature}_SERVER")));
            if *serializes && on("SERDE") {
                builder.type_attribute(".", "#[derive(serde::Serialize)]")
            } else {
                builder
            }
        };
        let mut builder = configured();
        if *feature == "MEMBERSHIP" {
            // What it imports of the Host's package stays one Rust type: the Host's. A build that
            // selects the memberships alone generates that one file of it and reads no other.
            builder = builder.extern_path(".permguard.host.v1", "crate::host::v1");
            if !on("HOST") {
                configured().compile_protos(&[root.join(HOST_COMMON)], &[root.to_path_buf()])?;
            }
        }
        builder.compile_protos(&protos, &[root.to_path_buf()])?;
    }

    if on("DESCRIPTORS") {
        // Every Permguard contract, whatever is selected: the set describes the contracts, not
        // this build. Generated apart, so it adds no type to the library.
        let out = PathBuf::from(std::env::var("OUT_DIR")?);
        let scratch = out.join("descriptors");
        std::fs::create_dir_all(&scratch)?;
        let every: Vec<&str> = CONTRACTS
            .iter()
            .filter(|(feature, _, _)| *feature != "HEALTH")
            .flat_map(|(_, files, _)| files.iter().copied())
            .collect();
        watched(root, &every)?;
        let every: Vec<PathBuf> = every.iter().map(|file| root.join(file)).collect();
        tonic_prost_build::configure()
            .build_client(false)
            .build_server(false)
            .out_dir(&scratch)
            .file_descriptor_set_path(out.join("contracts.bin"))
            .compile_protos(&every, &[root.to_path_buf()])?;
    }

    Ok(())
}
