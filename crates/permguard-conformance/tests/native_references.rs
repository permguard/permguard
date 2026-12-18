// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Every Control or Data Plane resource a contract writes is in the native form
//! (`req1-iam-community.md`, Resource profile): below the tenant, `profile/native`, then the zone
//! and the ledger. A contract that still names `plane/<plane>/zone/…`, a zone without its tenant
//! and profile, fails here, whichever document, proto or registry it is in.

#![allow(clippy::expect_used)]

use std::path::Path;

/// Every file under `dir`, recursively.
fn files(dir: &Path, into: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("the directory lists") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            files(&path, into);
        } else {
            into.push(path);
        }
    }
}

/// The places in `text` where a zone follows something else than `profile/native/`.
fn zones_outside_the_profile(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("/zone/") {
        let before = &rest[..at];
        let start = before.rfind("plane/");
        if let Some(start) = start {
            let resource = &before[start..];
            if !resource.ends_with("/profile/native")
                && !resource.contains(char::is_whitespace)
                && !resource.contains('`')
            {
                let end = (at + 30).min(rest.len());
                found.push(rest[start..end].to_owned());
            }
        }
        rest = &rest[at + "/zone/".len()..];
    }
    found
}

#[test]
fn the_reader_tells_a_native_reference_from_another() {
    for held in [
        "plane/control/tenant/<tenant>/profile/native/zone/<zone_id>",
        "plane/data/tenant/application/profile/native/zone/0198/ledger/0199",
        "plane/<data|control>[/tenant/<tenant>[/profile/native/zone/<zone_id>]]",
        "the zone, `zones/{zone}`",
    ] {
        assert!(zones_outside_the_profile(held).is_empty(), "{held}");
    }
    for refused in [
        "plane/control/zone/<zone_id>",
        "plane/data/tenant/application/zone/0198/*",
        "plane/<p>/zone/<z>/ledger/<l>",
        "plane/data/tenant/application/profile/iam/zone/0198",
    ] {
        assert_eq!(zones_outside_the_profile(refused).len(), 1, "{refused}");
    }
}

#[test]
fn every_contract_names_a_zone_below_the_native_profile() {
    let root = permguard_conformance::contracts::root();
    let mut paths = Vec::new();
    for dir in ["openapi", "proto", "cbor"] {
        files(&root.join(dir), &mut paths);
    }
    let mut offences = Vec::new();
    for path in &paths {
        let text = std::fs::read_to_string(path).expect("a contract is text");
        for found in zones_outside_the_profile(&text) {
            offences.push(format!("{}: {found}", path.display()));
        }
    }
    assert!(paths.len() > 30, "the contracts were read");
    assert!(
        offences.is_empty(),
        "a zone outside `…/tenant/<tenant>/profile/native/`:\n{}",
        offences.join("\n")
    );
}
