// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `scripts/check-external-plane-fixture.sh` refuses a run that tested nothing, in each of its two
//! runs: the edition's tests, and the Plane's table on `postgresql-s3`.
//!
//! The script runs in a copy of its own, beside an empty fixture, with a stand-in `cargo`: nothing
//! is built, and the repository is not written to.

#![cfg(unix)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SCRIPT: &str = "check-external-plane-fixture.sh";

/// A tree with the script and a `cargo` that links what the script asks for, and says `edition`
/// tests passed in the first run and `table` in the one with the backend's feature. What it links
/// is more than a pipe holds, so a script that stops reading it at the first match is seen.
fn tree(tag: &str, edition: u32, table: u32) -> PathBuf {
    let root = std::env::temp_dir().join(format!("pg-external-plane-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for directory in ["scripts", "fixtures/external-plane", "bin"] {
        std::fs::create_dir_all(root.join(directory)).expect("the tree is created");
    }
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts")
            .join(SCRIPT),
        root.join("scripts").join(SCRIPT),
    )
    .expect("the script is copied");
    std::fs::write(root.join("Cargo.lock"), "").expect("the lockfile is written");

    let cargo = root.join("bin/cargo");
    std::fs::write(
        &cargo,
        format!(
            r#"#!/bin/sh
case "$*" in
    tree*) printf '%s\n' permguard_server permguard_runtime permguard_transport permguard_host \
        permguard_data_plane_server permguard_data_plane
        head -c 200000 /dev/zero | tr '\0' z ;;
    *test-postgresql-s3*) echo 'test result: ok. {table} passed; 0 failed' ;;
    *) echo 'test result: ok. {edition} passed; 0 failed' ;;
esac
"#
        ),
    )
    .expect("the stand-in is written");
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755))
        .expect("the stand-in is made executable");

    root
}

fn run(root: &Path) -> Output {
    let path = std::env::var("PATH").unwrap_or_default();

    Command::new("bash")
        .arg(root.join("scripts").join(SCRIPT))
        .env("PATH", format!("{}:{path}", root.join("bin").display()))
        .env("CARGO_TARGET_DIR", root.join("target"))
        .output()
        .expect("bash runs the script")
}

#[test]
fn a_run_of_the_external_plane_that_tested_nothing_is_refused() {
    for (tag, edition, table, refusal) in [
        ("both", 7, 1, None),
        (
            "edition",
            0,
            1,
            Some("error: the external server ran no test"),
        ),
        (
            "table",
            7,
            0,
            Some("error: the external server on postgresql-s3 ran no test"),
        ),
    ] {
        let root = tree(tag, edition, table);
        let output = run(&root);
        let _ = std::fs::remove_dir_all(&root);
        let said = String::from_utf8_lossy(&output.stderr);

        assert_eq!(output.status.success(), refusal.is_none(), "{tag}: {said}");
        if let Some(refusal) = refusal {
            assert!(said.contains(refusal), "{tag}: {said}");
        }
    }
}
