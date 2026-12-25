// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! ARCH-013 (`req1-iam-community.md` The contract of an Authority Plane, Release gate): the
//! runtime contract and the permission catalogue compile and are read without the Authority
//! Plane's crate. The tree cargo resolves for this crate, every kind of edge, holds no crate of
//! Permguard but itself, so a Plane, a client and an Authority Plane of another product compile
//! against it alone.

#![allow(clippy::expect_used)]

use std::path::Path;
use std::process::Command;

#[test]
fn arch_013_the_contract_reaches_no_crate_of_permguard_but_itself() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .args([
            "tree",
            "--package",
            env!("CARGO_PKG_NAME"),
            "--edges",
            "normal,build,dev",
            "--prefix",
            "none",
            "--format",
            "{p}",
            "--locked",
        ])
        .current_dir(&root)
        .output()
        .expect("cargo tree runs");
    assert!(
        output.status.success(),
        "cargo tree: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8(output.stdout).expect("cargo tree prints UTF-8");
    let packages: Vec<&str> = tree
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(
        packages.contains(&env!("CARGO_PKG_NAME")),
        "the tree is this crate's: {tree}"
    );
    let reached: Vec<&&str> = packages
        .iter()
        .filter(|name| name.starts_with("permguard") && **name != env!("CARGO_PKG_NAME"))
        .collect();
    assert!(
        reached.is_empty(),
        "the contract reaches {reached:?}: it depends on no crate of Permguard, the Authority \
         Plane's least of all"
    );
}
