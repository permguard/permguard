// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard host spaces remove` on a volume (`req1-iam-community.md` Configuration and runtime
//! state; D-884): offline, under the volume's lock, confirmed by the space's identifier, its
//! directory and its registry entry removed, a security mutation recorded in the Host's trail.
//! The same on `postgresql-s3` is `restore_shared.rs`'s.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use permguard_host::spaces::SpaceStore as _;

const CONTROL: &str = "permguard://cluster.local/global/local-region/platform/control-plane/test";
const DATA: &str = "permguard://cluster.local/global/local-region/platform/data-plane/test";

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "permguard-cli-host-spaces-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    dir
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_permguard"))
        .arg("-w")
        .arg(dir)
        .arg("-o")
        .arg("json")
        .args(args)
        .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary runs")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Every file below `root` whose bytes hold `text`.
fn holding(root: &Path, text: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut walk = vec![root.to_path_buf()];
    while let Some(dir) = walk.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk.push(path);
            } else if std::fs::read(&path).is_ok_and(|bytes| {
                bytes
                    .windows(text.len())
                    .any(|window| window == text.as_bytes())
            }) {
                found.push(path);
            }
        }
    }
    found
}

/// D-884: refused without the space's identifier as its confirmation, or with another's; then
/// the space's directory and its registry entry go, the other space stays, and the removal is
/// recorded in the Host's own trail, the record `restore reconcile` replays; a second removal
/// finds no space, and an unknown plane id is refused.
#[test]
fn d_884_a_space_is_removed_offline_under_the_volumes_lock() {
    let root = scratch("remove");
    let volume = root.join("volume");
    let (_, control_data) =
        permguard_host::spaces::testing::registered(&volume, CONTROL).expect("registered");
    let (data, data_dir) =
        permguard_host::spaces::testing::registered(&volume, DATA).expect("registered");
    std::fs::write(data_dir.join("held"), b"what the space held").expect("written");
    let plane_id = data.plane_id().to_string();
    let volume_arg = volume.to_str().unwrap();
    let remove = |confirm: Option<&str>| {
        let mut args = vec![
            "host",
            "spaces",
            "remove",
            "--volume",
            volume_arg,
            "--space",
            plane_id.as_str(),
        ];
        if let Some(confirm) = confirm {
            args.extend(["--confirm", confirm]);
        }
        run(&root, &args)
    };

    for confirm in [None, Some(CONTROL)] {
        let refused = remove(confirm);
        assert_eq!(refused.status.code(), Some(64), "{}", stderr(&refused));
        assert!(stderr(&refused).contains(DATA), "{}", stderr(&refused));
    }
    assert!(data_dir.join("held").exists(), "nothing was removed");

    let removed = remove(Some(DATA));
    assert!(removed.status.success(), "{}", stderr(&removed));
    let answer: serde_json::Value = serde_json::from_slice(&removed.stdout).expect("JSON");
    assert_eq!(answer["plane_id"], plane_id.as_str(), "{answer}");
    assert_eq!(answer["identifier"], DATA, "{answer}");
    assert!(
        !volume.join("spaces").join(&plane_id).exists(),
        "its directory is gone"
    );
    assert!(control_data.exists(), "the other space stays");
    let held = permguard_host_core::storage::volume::Volume::claim(
        &volume,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("claimed");
    let registry = permguard_host::spaces::VolumeSpaces::new(&held)
        .load()
        .expect("read")
        .expect("a registry");
    drop(held);
    assert!(
        registry.get(data.plane_id()).is_none(),
        "out of the registry"
    );
    assert!(
        registry
            .of(&permguard_core::identifier::PermguardId::parse(CONTROL).unwrap())
            .is_some()
    );
    assert!(
        !holding(
            &volume.join("host"),
            permguard_host::restore::host::SPACE_REMOVED
        )
        .is_empty(),
        "the removal is recorded in the Host's trail"
    );

    let again = remove(Some(DATA));
    assert_eq!(again.status.code(), Some(64), "{}", stderr(&again));
    assert!(
        stderr(&again).contains("holds no space"),
        "{}",
        stderr(&again)
    );
    let unknown = run(
        &root,
        &[
            "host",
            "spaces",
            "remove",
            "--volume",
            volume_arg,
            "--space",
            "not-a-plane-id",
            "--confirm",
            DATA,
        ],
    );
    assert_eq!(unknown.status.code(), Some(64), "{}", stderr(&unknown));
}

/// D-884: `host spaces remove` names its space by plane id and reaches no Operations API, so
/// `--host` is refused; the Host's own space is never removed.
#[test]
fn d_884_the_hosts_own_space_and_an_operations_flag_are_refused() {
    let root = scratch("refused");
    let volume = root.join("volume");
    permguard_host::spaces::testing::registered(&volume, CONTROL).expect("registered");
    let volume_arg = volume.to_str().unwrap();
    let own = permguard_host_core::ids::PlaneId::HOST.to_string();
    let refused = run(
        &root,
        &[
            "host",
            "spaces",
            "remove",
            "--volume",
            volume_arg,
            "--space",
            &own,
            "--confirm",
            CONTROL,
        ],
    );
    assert_eq!(refused.status.code(), Some(64), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("plane id"),
        "{}",
        stderr(&refused)
    );
    let with_host = run(
        &root,
        &[
            "host",
            "spaces",
            "remove",
            "--volume",
            volume_arg,
            "--host",
            "permguard://cluster.local/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
            "--space",
            &own,
        ],
    );
    assert_eq!(with_host.status.code(), Some(64), "{}", stderr(&with_host));
    assert!(
        stderr(&with_host).contains("--host"),
        "{}",
        stderr(&with_host)
    );
}
