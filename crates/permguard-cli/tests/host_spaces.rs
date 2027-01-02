// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard host spaces remove` on a volume (`req1-iam-community.md` Configuration and runtime
//! state; D-884): offline, under the volume's lock, confirmed by the space's identifier, its
//! directory, its registry entry and the layouts no space left uses removed, a security mutation
//! recorded in the Host's trail; cut half way, finished by the same command.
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

const AUTHORITY: &str = "permguard://cluster.local/global/local-region/platform/authority-plane";
/// The Authority Plane of another partition: a partition has one.
const ANOTHER: &str = "permguard://cluster.local/0192a000-0000-7000-8000-000000000001/local-region/platform/authority-plane";

/// The volume at `root`, held.
fn claimed(root: &Path) -> permguard_host_core::storage::volume::Volume {
    permguard_host_core::storage::volume::Volume::claim(
        root,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("claimed")
}

/// The identifiers of the spaces the registry of `volume` names.
fn named(volume: &Path) -> Vec<String> {
    let held = claimed(volume);
    permguard_host::spaces::VolumeSpaces::new(&held)
        .load()
        .expect("read")
        .unwrap_or_default()
        .iter()
        .map(|space| space.identifier().to_string())
        .collect()
}

/// `host spaces remove` of the space `plane_id`, confirmed by `confirm`, under `env`.
fn remove(
    dir: &Path,
    volume: &Path,
    plane_id: &str,
    confirm: &str,
    env: &[(&str, &str)],
) -> Output {
    Command::new(env!("CARGO_BIN_EXE_permguard"))
        .arg("-w")
        .arg(dir)
        .args(["-o", "json", "host", "spaces", "remove", "--volume"])
        .arg(volume)
        .args(["--space", plane_id, "--confirm", confirm])
        .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
        .env("NO_COLOR", "1")
        .envs(env.iter().copied())
        .output()
        .expect("the binary runs")
}

/// D-038: a layout goes with the last space laid out under it, so the next start finds none of a
/// Plane the Host runs no more; while another space of the kind is there, it stays.
#[test]
fn a_layout_goes_with_the_last_space_that_uses_it() {
    let root = scratch("layout");
    let volume = root.join("volume");
    permguard_host::spaces::testing::registered(&volume, CONTROL).expect("registered");
    let (first, _) =
        permguard_host::spaces::testing::registered(&volume, AUTHORITY).expect("registered");
    let (second, _) =
        permguard_host::spaces::testing::registered(&volume, ANOTHER).expect("registered");
    permguard_host_core::storage::layout::Layout::open(&claimed(&volume), "authority")
        .and_then(|layout| layout.declare(3, 7))
        .expect("declared");
    let served = || {
        permguard_host_core::storage::layout::check_servable(
            &claimed(&volume),
            &permguard_host::keys::home::layouts(),
        )
        .map_err(|error| error.to_string())
    };
    for (space, left) in [(first, true), (second, false)] {
        let removed = remove(
            &root,
            &volume,
            &space.plane_id().to_string(),
            &space.identifier().to_string(),
            &[],
        );
        assert!(removed.status.success(), "{}", stderr(&removed));
        assert_eq!(
            volume.join("host/layout/authority/MANIFEST").exists(),
            left,
            "{}",
            space.identifier()
        );
    }
    assert_eq!(served(), Ok(()), "a Control Plane alone starts on it");
    assert_eq!(named(&volume), [CONTROL]);
}

/// A layout this build does not know stops the removal before anything of it, as it stops a start:
/// whose it is is not known.
#[test]
fn a_layout_no_plane_of_this_build_lays_out_stops_the_removal() {
    let root = scratch("unknown-layout");
    let volume = root.join("volume");
    let (data, data_dir) =
        permguard_host::spaces::testing::registered(&volume, DATA).expect("registered");
    permguard_host_core::storage::layout::Layout::open(&claimed(&volume), "notes")
        .and_then(|layout| layout.declare(1, 7))
        .expect("declared");
    let refused = remove(&root, &volume, &data.plane_id().to_string(), DATA, &[]);
    assert_eq!(refused.status.code(), Some(64), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("the volume lays out notes, which this build does not know"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(named(&volume), [DATA]);
    assert!(data_dir.exists());
}

/// D-039: a removal cut at any of its steps is finished by the same command, and the Host takes the
/// next mutation: a space the registry named still is removed whole, one it named no more loses
/// what was left of it, its keys with it.
#[cfg(all(unix, feature = "crash-points"))]
#[test]
fn a_removal_cut_half_way_is_finished_by_the_same_command() {
    use std::os::unix::process::ExitStatusExt as _;

    for (point, names) in [
        ("mutation.numbered", true),
        ("spaces.unlaid", true),
        ("spaces.unnamed", false),
        ("mutation.applied", false),
    ] {
        let root = scratch(&format!("cut-{}", point.replace('.', "-")));
        let volume = root.join("volume");
        let (control, _) =
            permguard_host::spaces::testing::registered(&volume, CONTROL).expect("registered");
        let (authority, authority_dir) =
            permguard_host::spaces::testing::registered(&volume, AUTHORITY).expect("registered");
        permguard_host_core::storage::layout::Layout::open(&claimed(&volume), "authority")
            .and_then(|layout| layout.declare(3, 7))
            .expect("declared");
        let plane_id = authority.plane_id().to_string();
        let space = authority_dir.parent().expect("the space's directory");
        let cut = remove(
            &root,
            &volume,
            &plane_id,
            AUTHORITY,
            &[(permguard_host_core::storage::crash::CRASH_AT, point)],
        );
        assert_eq!(cut.status.signal(), Some(6), "{point}: {}", stderr(&cut));
        assert_eq!(
            named(&volume).contains(&AUTHORITY.to_owned()),
            names,
            "{point}"
        );
        assert_eq!(space.exists(), point != "mutation.applied", "{point}");

        let again = remove(&root, &volume, &plane_id, AUTHORITY, &[]);
        assert!(again.status.success(), "{point}: {}", stderr(&again));
        let answer: serde_json::Value = serde_json::from_slice(&again.stdout).expect("JSON");
        let identifier = if names {
            serde_json::json!(AUTHORITY)
        } else {
            serde_json::Value::Null
        };
        assert_eq!(answer["plane_id"], plane_id.as_str(), "{point}: {answer}");
        assert_eq!(answer["identifier"], identifier, "{point}: {answer}");
        assert_eq!(named(&volume), [CONTROL], "{point}");
        assert!(!space.exists(), "{point}: nothing is left of the space");
        assert!(!volume.join("host/layout/authority").exists(), "{point}");

        let next = remove(
            &root,
            &volume,
            &control.plane_id().to_string(),
            CONTROL,
            &[],
        );
        assert!(next.status.success(), "{point}: {}", stderr(&next));
    }
}

#[cfg(all(unix, feature = "crash-points"))]
fn copied(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("a directory");
    for entry in std::fs::read_dir(from).expect("read") {
        let entry = entry.expect("an entry");
        let to = to.join(entry.file_name());
        if entry.file_type().expect("its type").is_dir() {
            copied(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).expect("copied");
        }
    }
}

/// Gives the space `plane_id` of `volume` the first key of its `tokens` ring; answers the epoch.
#[cfg(all(unix, feature = "crash-points"))]
fn first_key(volume: &Path, plane_id: &str) -> u64 {
    use std::time::Duration;

    let ring = permguard_host::keys::ring::Ring::open(
        &claimed(volume),
        permguard_host_core::rings::in_space(
            permguard_host_core::ids::PlaneId::parse(plane_id).expect("a plane id"),
            permguard_host_core::rings::AUTHORITY_TOKENS,
        ),
        permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
        permguard_host::keys::ring::Policy {
            publish_ahead: Duration::from_secs(1),
            rotate_every: Duration::from_secs(10),
            retain: Duration::from_secs(1000),
        },
        std::sync::Arc::new(permguard_host::time::TimeGuard::system(
            Duration::from_secs(5),
        )),
    )
    .expect("the ring opens");
    ring.maintain_now().expect("its first key");
    ring.epoch()
}

/// A removal v0.4.4 left open with its space named still, and the command that finishes it cut in
/// its turn, at each of its writes: the same command finishes it. What a start does with what
/// v0.4.4 left is `removal_left_by_v0_4_4.rs`'s, of the all-in-one.
#[cfg(all(unix, feature = "crash-points"))]
#[test]
fn a_removal_v0_4_4_left_open_is_finished_after_a_second_cut() {
    use permguard_host_core::storage::crash::{CRASH_AT, CRASH_HIT};
    use std::os::unix::process::ExitStatusExt as _;

    let left = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../permguard-all-in-one/tests/fixtures/legacy/v0.4.4-space-removal");
    let plane_id = std::fs::read_to_string(left.join("named.plane_id")).expect("the space");
    let plane_id = plane_id.trim();
    let mut named_still = 0;
    for point in ["view.temp_written", "mutation.committed"] {
        for hit in 1.. {
            let root = scratch(&format!("v0-4-4-{}-{hit}", point.replace('.', "-")));
            let volume = root.join("volume");
            copied(&left.join("named"), &volume);
            // What v0.4.4 had not reached: the journal of a ring, which says what it published.
            assert_eq!(first_key(&volume, plane_id), 1);
            let cut = remove(
                &root,
                &volume,
                plane_id,
                AUTHORITY,
                &[(CRASH_AT, point), (CRASH_HIT, &hit.to_string())],
            );
            if cut.status.success() {
                break;
            }
            assert_eq!(cut.status.signal(), Some(6), "{}", stderr(&cut));
            named_still += usize::from(named(&volume) == [AUTHORITY]);
            let again = remove(&root, &volume, plane_id, AUTHORITY, &[]);
            let gone = again.status.code() == Some(64) && stderr(&again).contains("holds no space");
            assert!(
                again.status.success() || gone,
                "{point} {hit}: {}",
                stderr(&again)
            );
            assert!(named(&volume).is_empty(), "{point} {hit}");
            assert!(!volume.join("spaces").join(plane_id).exists());
            let registry = permguard_host::spaces::VolumeSpaces::new(&claimed(&volume))
                .load()
                .expect("read")
                .expect("a registry");
            assert_eq!(
                registry
                    .floors()
                    .of(permguard_host_core::rings::AUTHORITY_TOKENS),
                1,
                "{point} {hit}"
            );
            let engine = permguard_host::operations::mutation::Mutations::open_offline(
                &claimed(&volume),
                permguard_host::membership::registry(),
                "test",
            )
            .expect("the journal opens");
            assert!(engine.open_intents().is_empty(), "{point} {hit}");
        }
    }
    assert!(named_still > 0, "one cut came before the registry");
}
