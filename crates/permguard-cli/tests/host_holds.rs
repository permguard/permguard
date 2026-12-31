// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard host holds` (WP-7.3c, owner decisions of 2026-10-21): offline, on the volume of a
//! stopped server, a hold is added, listed and released through the Host's mutation transaction.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// An id no catalog holds.
const UNKNOWN: &str = "01a00000-0000-7000-8000-00000000000c";

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "permguard-cli-holds-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    dir
}

fn run(workdir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_permguard"))
        .arg("-w")
        .arg(workdir)
        .args(args)
        .env("PERMGUARD_CONFIG", workdir.join("cli-config.yml"))
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary runs")
}

fn json(output: &Output) -> serde_json::Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("the JSON output parses")
}

/// A volume as a server's first start leaves it, the server stopped.
fn volume(dir: &Path) -> PathBuf {
    let volume = dir.join("volume");
    drop(
        permguard_host_core::storage::volume::Volume::claim(
            &volume,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("a volume"),
    );
    volume
}

/// The Control Plane's data on `volume`, in the space the Host's registry holds for it, registered
/// as a first start registers it: where its catalog and ledgers are.
fn control_data(volume: &Path) -> PathBuf {
    let held = permguard_host_core::storage::volume::hold(volume).expect("the volume is held");
    let control = permguard_core::identifier::PermguardId::parse(
        "permguard://cluster.local/global/local-region/platform/control-plane/test",
    )
    .expect("an identifier");
    let opened = permguard_host::spaces::open(
        &permguard_host::spaces::VolumeSpaces::new(&held),
        std::slice::from_ref(&control),
        1_797_096_425_000,
    )
    .expect("the spaces open");
    permguard_host::spaces::state_dir(volume, opened.spaces.of(&control).expect("its space"))
        .expect("its data")
        .path()
        .to_path_buf()
}

/// A zone of the volume's catalog and a ledger of it, by ids, where the server keeps them.
fn catalogued(volume: &Path, zone: &str) -> (String, String) {
    use permguard_control_plane::catalog::Catalog as _;

    let catalog = permguard_control_plane::catalog::files::FileCatalog::new(control_data(volume));
    let zone = catalog
        .create_zone(zone, permguard_core::identifier::Tenant::Platform)
        .expect("a zone");
    let ledger = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &permguard_core::catalog::Selector::Id(zone.id),
            "policies",
        )
        .expect("a ledger");
    (zone.id.to_string(), ledger.id.to_string())
}

/// WP-7.3c, owner decision of 2026-10-21: `add` writes the hold, `list` shows where it stands,
/// `release` removes it; a hold that names a name, or both deadlines, is a usage error.
#[test]
fn the_cli_adds_lists_and_releases_a_hold_offline() {
    let dir = scratch("lifecycle");
    let volume = volume(&dir);
    let (zone, ledger) = catalogued(&volume, "delivery");
    let volume = volume.to_str().expect("a path");
    let resource =
        format!("plane/control/tenant/platform/profile/native/zone/{zone}/ledger/{ledger}");

    let added = json(&run(
        &dir,
        &[
            "-o",
            "json",
            "host",
            "holds",
            "add",
            "--volume",
            volume,
            "--resource",
            &resource,
            "--owner",
            "legal@acme",
            "--reason",
            "litigation 2026-17",
            "--review-at",
            "2099-01-01T00:00:00Z",
        ],
    ));
    assert_eq!(added["action"], "added");
    assert_eq!(added["resource"], resource.as_str());
    assert_eq!(added["status"], "active");
    assert_eq!(added["review_at"], "2099-01-01T00:00:00Z");
    assert!(added.get("expires_at").is_none());
    let id = added["id"].as_str().expect("an id").to_owned();
    assert!(
        Path::new(volume)
            .join("host")
            .join("holds")
            .join(format!("{id}.json"))
            .is_file()
    );

    let listed = json(&run(
        &dir,
        &["-o", "json", "host", "holds", "list", "--volume", volume],
    ));
    assert_eq!(listed["holds"][0]["id"], id.as_str());
    assert_eq!(listed["holds"][0]["owner"], "legal@acme");
    // The same listing as text and as YAML.
    let text = run(&dir, &["host", "holds", "list", "--volume", volume]);
    let text = String::from_utf8_lossy(&text.stdout).into_owned();
    assert!(
        text.contains(&id) && text.contains("status:   active"),
        "{text}"
    );
    assert!(text.contains("1 hold(s)."), "{text}");
    let yaml = run(
        &dir,
        &["-o", "yaml", "host", "holds", "list", "--volume", volume],
    );
    let yaml = String::from_utf8_lossy(&yaml.stdout).into_owned();
    assert!(
        yaml.contains("status: active") && yaml.contains(&id),
        "{yaml}"
    );

    for refused in [
        vec![
            "--resource",
            "plane/control/tenant/platform/profile/native/zone/delivery",
            "--review-at",
            "2099-01-01T00:00:00Z",
        ],
        vec![
            "--resource",
            &resource,
            "--review-at",
            "2099-01-01T00:00:00Z",
            "--expires-at",
            "2099-01-01T00:00:00Z",
        ],
        vec!["--resource", &resource],
        vec![
            "--resource",
            &resource,
            "--expires-at",
            "2001-01-01T00:00:00Z",
        ],
    ] {
        let mut args = vec![
            "host", "holds", "add", "--volume", volume, "--owner", "o", "--reason", "r",
        ];
        args.extend(refused.iter().copied());
        let output = run(&dir, &args);
        assert!(!output.status.success(), "{refused:?}");
        assert_eq!(output.status.code(), Some(64), "{refused:?}: a usage error");
    }

    let released = json(&run(
        &dir,
        &[
            "-o", "json", "host", "holds", "release", "--volume", volume, &id,
        ],
    ));
    assert_eq!(released["action"], "released");
    let listed = json(&run(
        &dir,
        &["-o", "json", "host", "holds", "list", "--volume", volume],
    ));
    assert_eq!(listed["holds"], serde_json::json!([]));
    let again = run(&dir, &["host", "holds", "release", "--volume", volume, &id]);
    assert_eq!(
        again.status.code(),
        Some(64),
        "no hold has that id any more"
    );
}

/// Adds a hold on `resource` to `volume`, answering the command's output.
fn add(dir: &Path, volume: &str, resource: &str) -> Output {
    run(
        dir,
        &[
            "-o",
            "json",
            "host",
            "holds",
            "add",
            "--volume",
            volume,
            "--resource",
            resource,
            "--owner",
            "legal@acme",
            "--reason",
            "litigation 2026-17",
            "--expires-at",
            "2099-01-01T00:00:00Z",
        ],
    )
}

/// BUG-0171: a hold names a zone the catalog holds, and a ledger of that zone. An unknown zone,
/// an unknown ledger, and a real ledger under another real zone are refused, exit 64, naming the
/// id, with no hold file written; a hold on a real zone, and on a real ledger of it, is added.
#[test]
fn a_hold_on_ids_the_catalog_does_not_hold_is_refused() {
    let dir = scratch("catalog");
    let volume = volume(&dir);
    let (zone, ledger) = catalogued(&volume, "delivery");
    let (other_zone, other_ledger) = catalogued(&volume, "billing");
    let holds = volume.join("host").join("holds");
    let volume = volume.to_str().expect("a path");

    for (resource, named) in [
        (
            format!("plane/control/tenant/platform/profile/native/zone/{UNKNOWN}"),
            UNKNOWN,
        ),
        (
            format!("plane/control/tenant/platform/profile/native/zone/{UNKNOWN}/ledger/{ledger}"),
            UNKNOWN,
        ),
        (
            format!("plane/control/tenant/platform/profile/native/zone/{zone}/ledger/{UNKNOWN}"),
            UNKNOWN,
        ),
        (
            format!(
                "plane/control/tenant/platform/profile/native/zone/{zone}/ledger/{other_ledger}"
            ),
            other_ledger.as_str(),
        ),
    ] {
        let output = add(&dir, volume, &resource);
        assert_eq!(output.status.code(), Some(64), "{resource}");
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(said.contains(named), "{resource}: {said}");
        let written = std::fs::read_dir(&holds)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| entry.file_name() != "INDEX.json")
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(written, 0, "{resource}: nothing written");
    }

    json(&add(
        &dir,
        volume,
        &format!("plane/control/tenant/platform/profile/native/zone/{other_zone}"),
    ));
    json(&add(
        &dir,
        volume,
        &format!("plane/control/tenant/platform/profile/native/zone/{zone}/ledger/{ledger}"),
    ));
    let listed = json(&run(
        &dir,
        &["-o", "json", "host", "holds", "list", "--volume", volume],
    ));
    assert_eq!(listed["holds"].as_array().map(Vec::len), Some(2));
}

/// BUG-0172: a hold file removed without a release is named by `list`, exit 65, and by
/// `verify`, exit 2; with the files as the operations left them `verify` passes.
#[test]
fn a_hold_removed_outside_a_release_is_named_by_list_and_verify() {
    let dir = scratch("tampered");
    let volume = volume(&dir);
    let (zone, ledger) = catalogued(&volume, "delivery");
    let holds = volume.join("host").join("holds");
    let volume = volume.to_str().expect("a path");
    let added = json(&add(
        &dir,
        volume,
        &format!("plane/control/tenant/platform/profile/native/zone/{zone}/ledger/{ledger}"),
    ));
    let id = added["id"].as_str().expect("an id").to_owned();

    let verified = json(&run(
        &dir,
        &["-o", "json", "host", "holds", "verify", "--volume", volume],
    ));
    assert_eq!(verified["findings"], serde_json::json!([]));

    std::fs::remove_file(holds.join(format!("{id}.json"))).expect("removed");
    let listed = run(&dir, &["host", "holds", "list", "--volume", volume]);
    assert_eq!(listed.status.code(), Some(65));
    let said = String::from_utf8_lossy(&listed.stderr).into_owned();
    assert!(said.contains(&id) && said.contains("gone"), "{said}");

    let verified = run(
        &dir,
        &["-o", "json", "host", "holds", "verify", "--volume", volume],
    );
    assert_eq!(verified.status.code(), Some(2));
    let report: serde_json::Value =
        serde_json::from_slice(&verified.stdout).expect("the report parses");
    assert!(
        report["findings"]
            .as_array()
            .is_some_and(|findings| findings
                .iter()
                .any(|finding| finding.as_str().is_some_and(|text| text.contains(&id)))),
        "{report}"
    );
}

/// BUG-0365: as the report's Evidence, one hold's file removed with its line of `INDEX.json`,
/// another's expiry moved into the past with its digest rewritten there. `list` names the
/// removed hold, exit 65, and `verify` names both, exit 2: the security trail recorded their adds
/// and no release. A hold released, and one added again, still verify.
#[test]
fn a_hold_lifted_with_its_index_rewritten_is_named_by_list_and_verify() {
    use permguard_host::holds::{Hold, digest_of};

    let dir = scratch("lifted");
    let volume = volume(&dir);
    let (zone, ledger) = catalogued(&volume, "delivery");
    let holds = volume.join("host").join("holds");
    let volume = volume.to_str().expect("a path");
    let id_of = |output: &Output| json(output)["id"].as_str().expect("an id").to_owned();
    let on_ledger =
        format!("plane/control/tenant/platform/profile/native/zone/{zone}/ledger/{ledger}");
    let on_zone = format!("plane/control/tenant/platform/profile/native/zone/{zone}");
    let removed = id_of(&add(&dir, volume, &on_ledger));
    let moved = id_of(&add(&dir, volume, &on_zone));
    // Released, then added again: both agree with the trail.
    let released = id_of(&add(&dir, volume, &on_ledger));
    json(&run(
        &dir,
        &[
            "-o", "json", "host", "holds", "release", "--volume", volume, &released,
        ],
    ));
    id_of(&add(&dir, volume, &on_ledger));
    let verify = || {
        run(
            &dir,
            &["-o", "json", "host", "holds", "verify", "--volume", volume],
        )
    };
    assert_eq!(json(&verify())["findings"], serde_json::json!([]));

    let index_file = holds.join("INDEX.json");
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&index_file).expect("read")).expect("the index");
    std::fs::remove_file(holds.join(format!("{removed}.json"))).expect("removed");
    index["holds"]
        .as_object_mut()
        .expect("the entries")
        .remove(&removed)
        .expect("its entry");
    let file = holds.join(format!("{moved}.json"));
    let mut hold: Hold =
        serde_json::from_slice(&std::fs::read(&file).expect("read")).expect("a hold");
    hold.expires_at = Some(1_764_000_000);
    std::fs::write(&file, serde_json::to_vec_pretty(&hold).expect("json")).expect("edited");
    index["holds"][&moved] = serde_json::Value::String(digest_of(&hold).expect("a digest"));
    std::fs::write(
        &index_file,
        serde_json::to_vec_pretty(&index).expect("json"),
    )
    .expect("rewritten");

    let listed = run(&dir, &["host", "holds", "list", "--volume", volume]);
    assert_eq!(listed.status.code(), Some(65));
    let said = String::from_utf8_lossy(&listed.stderr).into_owned();
    assert!(
        said.contains(&removed) && said.contains("removed without a release"),
        "{said}"
    );

    let verified = verify();
    assert_eq!(verified.status.code(), Some(2));
    let report: serde_json::Value =
        serde_json::from_slice(&verified.stdout).expect("the report parses");
    let findings: Vec<&str> = report["findings"]
        .as_array()
        .expect("the findings")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(findings.len(), 2, "{report}");
    assert!(
        findings
            .iter()
            .any(|finding| finding.contains(&removed) && finding.contains("not held")),
        "{report}"
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.contains(&moved) && finding.contains("changed outside")),
        "{report}"
    );
    let said = String::from_utf8_lossy(&verified.stderr).into_owned();
    assert!(said.contains("holds_unverified"), "{said}");
}
