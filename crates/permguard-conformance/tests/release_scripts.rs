// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The release scripts, run as the release builder runs them, against fixtures and a stand-in `gh`.
//!
//! | Script                       | Proven here                                                                          |
//! | ---------------------------- | ------------------------------------------------------------------------------------ |
//! | `scripts/verify-provenance.sh` | both phases pass on a complete release and name the builder; an empty, malformed or short listing fails; an image is verified once per digest; a slow attestation is retried, a missing one fails |
//! | `scripts/image-digests.sh` | every image and tag of the configuration, both registries, `latest` included, as `<hex>  <image>:<tag>` — the form `actions/attest` reads; a `sha256:` prefix never reaches it |
//! | `scripts/extract-shipped.sh` | the 32 published Linux and Windows archives, or the eight of one target, become the layout the build stages; a stray file, another target's archive and one missing fail |
//! | `scripts/compare-rebuild.sh` | identical builds read `reproducible: yes`; one altered byte, or nothing to compare, reads `reproducible: no` and exits 3 |
//! | `scripts/join-rebuild-verdicts.sh` | the four targets' verdicts make one yes; one missing, empty, of another target or that says no makes a no that names it |
//! | `scripts/release-groups.sh` | a target is whole with every group's binaries and no other file; a group that did not arrive, and a binary missing, empty or not executable, are refused by name |
//! | `scripts/build-cross.sh`, the macOS build | a group builds, stages and counts its own binaries; with no group all eight are built; a build that fails fails the job |
//! | `scripts/evidence-manifest.sh`, `scripts/verify-evidence.sh` | a complete release pins every file and verifies, its build attestation first; a changed, missing or unnamed file and an incomplete gate are refused |
//!
//! Each script runs under `bash`, whichever the machine has: the release runners carry bash 5, a
//! Mac carries 3.2, and the scripts are written for both.

#![cfg(unix)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BINARIES: [&str; 8] = [
    "permguard",
    "permguard-all-in-one",
    "permguard-control-plane",
    "permguard-data-plane",
    "permguard-authority-plane",
    "permguard-platform-plane",
    "permguard-audit-plane",
    "permguard-inventory-plane",
];
const ARCHIVE_IDS: [&str; 8] = [
    "permguard_cli",
    "permguard_all_in_one",
    "permguard_control_plane",
    "permguard_data_plane",
    "permguard_authority_plane",
    "permguard_platform_plane",
    "permguard_audit_plane",
    "permguard_inventory_plane",
];
const IMAGES: [&str; 16] = [
    "ghcr.io/permguard/permguard/cli",
    "ghcr.io/permguard/permguard/all-in-one",
    "ghcr.io/permguard/permguard/control-plane",
    "ghcr.io/permguard/permguard/data-plane",
    "ghcr.io/permguard/permguard/authority-plane",
    "ghcr.io/permguard/permguard/platform-plane",
    "ghcr.io/permguard/permguard/audit-plane",
    "ghcr.io/permguard/permguard/inventory-plane",
    "permguard/cli",
    "permguard/all-in-one",
    "permguard/control-plane",
    "permguard/data-plane",
    "permguard/authority-plane",
    "permguard/platform-plane",
    "permguard/audit-plane",
    "permguard/inventory-plane",
];

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scratch(tag: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "pg-release-scripts-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("the scratch directory is created");

    directory
}

fn write_executable(path: &Path, text: &str) {
    std::fs::write(path, text).expect("the script is written");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .expect("the script is made executable");
}

/// A stand-in `gh`: it logs its arguments, fails its first `failures` calls as a build attestation
/// not yet served would, and then answers what `gh attestation verify --format json` answers.
fn stand_in_gh(root: &Path, failures: u32) -> PathBuf {
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("the bin directory is created");
    write_executable(
        &bin.join("gh"),
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> "{log}"
count=$(cat "{count}" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "{count}"
if [ "$count" -le {failures} ]; then
    echo "no attestations found" >&2
    exit 1
fi
echo '[{{"verificationResult":{{"signature":{{"certificate":{{"buildSignerURI":"https://github.com/permguard/permguard/.github/workflows/release-build.yml@refs/tags/v1.2.3","sourceRepositoryURI":"https://github.com/permguard/permguard","sourceRepositoryRef":"refs/tags/v1.2.3","sourceRepositoryDigest":"0123abcd"}}}}}}}}]'
"#,
            log = root.join("gh.log").display(),
            count = root.join("gh.count").display(),
        ),
    );

    bin
}

fn run(script: &str, arguments: &[&str], path_prefix: Option<&Path>) -> Output {
    let mut command = Command::new("bash");
    command
        .arg(repository().join("scripts").join(script))
        .args(arguments)
        .env("GITHUB_REPOSITORY", "permguard/permguard")
        .env("GITHUB_REF_NAME", "v1.2.3")
        .env("GITHUB_SHA", "0123abcd")
        .env("VERIFY_PAUSE", "0")
        // The stand-in `gh` counts its calls in a file, so one verification at a time keeps the
        // "first two answers are late" fixture exact; the batching is the same code at any width.
        .env("VERIFY_PARALLEL", "1");
    if let Some(prefix) = path_prefix {
        let path = std::env::var("PATH").unwrap_or_default();
        command.env("PATH", format!("{}:{path}", prefix.display()));
    }

    command.output().expect("bash runs the script")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn digest(index: usize) -> String {
    format!("{index:064x}")
}

fn checksums(dist: &Path, files: usize) {
    let listing: String = (0..files)
        .map(|index| format!("{}  archive-{index}.tar.gz\n", digest(index)))
        .collect();
    std::fs::write(dist.join("checksums.txt"), listing).expect("checksums.txt is written");
}

fn digests(dist: &Path, images: &[&str]) {
    // Three tags of one image share its digest, as a release pushes them; the GHCR one carries the
    // `sha256:` prefix GoReleaser may write, the other not.
    let listing: String = images
        .iter()
        .enumerate()
        .flat_map(|(index, image)| {
            ["1.2.3", "1.2", "latest"]
                .into_iter()
                .map(move |tag| format!("sha256:{}  {image}:{tag}\n", digest(index)))
        })
        .collect();
    std::fs::write(dist.join("digests.txt"), listing).expect("digests.txt is written");
}

/// The groups of `scripts/release-groups.sh`, each with the binaries of it.
const GROUPS: [(&str, &[&str]); 3] = [
    ("command-line", &["permguard"]),
    (
        "policy-servers",
        &[
            "permguard-all-in-one",
            "permguard-control-plane",
            "permguard-data-plane",
        ],
    ),
    (
        "other-servers",
        &[
            "permguard-authority-plane",
            "permguard-platform-plane",
            "permguard-audit-plane",
            "permguard-inventory-plane",
        ],
    ),
];

/// A target goes out with every binary of every group, and a group that did not arrive is named.
#[test]
fn a_target_with_a_group_missing_is_refused_by_name() {
    let root = scratch("groups");
    let targets = ["darwin_arm64", "linux_amd64"].map(|target| root.join(target));
    for target in &targets {
        std::fs::create_dir_all(target).expect("the target's directory");
        for binary in BINARIES {
            write_executable(&target.join(binary), "a program");
        }
    }
    let check = |group: &str| {
        let directories = targets.each_ref().map(|path| path.to_str().expect("UTF-8"));
        let output = run(
            "release-groups.sh",
            &["check", group, directories[0], directories[1]],
            None,
        );
        (output.status.code(), text(&output))
    };
    assert_eq!(
        check("all"),
        (
            Some(0),
            "ok: 16 binaries for 2 targets, group all\n".to_owned()
        )
    );

    // A whole group of one target, each in turn.
    for (group, binaries) in GROUPS {
        for binary in binaries {
            std::fs::remove_file(targets[1].join(binary)).expect("removed");
        }
        assert_eq!(
            check("all"),
            (
                Some(1),
                format!(
                    "linux_amd64: the group {group} is missing: {}\n",
                    binaries.join(" ")
                )
            )
        );
        for binary in binaries {
            write_executable(&targets[1].join(binary), "a program");
        }
    }
    // A target of which nothing arrived.
    std::fs::rename(&targets[1], root.join("aside")).expect("moved");
    let (status, said) = check("all");
    assert_eq!(status, Some(1));
    assert_eq!(said.matches("linux_amd64: the group ").count(), 3, "{said}");
    std::fs::rename(root.join("aside"), &targets[1]).expect("moved back");

    // One binary of a group, each way it can be no program.
    let data = targets[0].join("permguard-data-plane");
    let wrongs: [(&str, &dyn Fn()); 3] = [
        ("absent", &|| std::fs::remove_file(&data).expect("removed")),
        ("empty", &|| write_executable(&data, "")),
        ("not executable", &|| {
            std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o644)).expect("set");
        }),
    ];
    for (wrong, make) in wrongs {
        make();
        assert_eq!(
            check("all"),
            (
                Some(1),
                "darwin_arm64: missing, empty or not executable, of the group policy-servers: \
                 permguard-data-plane\n"
                    .to_owned()
            ),
            "{wrong}"
        );
        write_executable(&data, "a program");
    }

    // A group's own count holds no binary of another, and a group or a directory not said is refused.
    let (status, said) = check("command-line");
    assert_eq!(status, Some(1));
    assert!(
        said.contains("linux_amd64: not of the group command-line: permguard-all-in-one"),
        "{said}"
    );
    let (status, said) = check("policy");
    assert_eq!(status, Some(2));
    assert_eq!(
        said,
        "no group `policy`: all, command-line, policy-servers, other-servers\n"
    );
    let none = run("release-groups.sh", &["check", "all"], None);
    assert!(
        !none.status.success() && text(&none).contains("usage:"),
        "{}",
        text(&none)
    );
}

/// Both builds of a release, each as its job runs it and with a stand-in `cargo` that makes the
/// program of the package asked for: a group builds, stages and counts its own binaries alone.
#[test]
fn a_build_of_one_group_makes_the_binaries_of_that_group() {
    let root = scratch("build-groups");
    let tree = root.join("tree");
    std::fs::create_dir_all(tree.join("scripts")).expect("the tree");
    let status = Command::new("git")
        .args(["init", "--quiet"])
        .current_dir(&tree)
        .status()
        .expect("git runs");
    assert!(status.success());
    for script in ["build-cross.sh", "release-groups.sh", "pe-epoch.py"] {
        std::fs::copy(
            repository().join("scripts").join(script),
            tree.join("scripts").join(script),
        )
        .expect("copied");
    }
    // The stand-in builds `--package` for `--target`, and fails for the package it is told to. Its
    // `python3` takes the place of the one that reads a Windows binary.
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("the stand-ins");
    write_executable(
        &bin.join("cargo"),
        r#"#!/usr/bin/env bash
set -euo pipefail
while [ $# -gt 0 ]; do
    case "$1" in
        --target) target="$2"; shift ;;
        --package) package="$2"; shift ;;
    esac
    shift
done
echo "${package}" >> built
[ "${package}" != "${FAILING:-}" ] || exit 101
binary="${package%-server}"
[ "${package}" != permguard-cli ] || binary=permguard
extension=""
case "${target}" in *windows*) extension=.exe ;; esac
mkdir -p "target/${target}/release"
echo "${binary} for ${target}" > "target/${target}/release/${binary}${extension}"
"#,
    );
    write_executable(&bin.join("python3"), "#!/bin/sh\nexit 0\n");

    let workflow: serde_norway::Value = serde_norway::from_str(
        &std::fs::read_to_string(repository().join(".github/workflows/release-build.yml"))
            .expect("the workflow"),
    )
    .expect("YAML");
    let macos = workflow["jobs"]["macos-binaries"]["steps"]
        .as_sequence()
        .expect("steps")
        .iter()
        .find(|step| step["name"].as_str() == Some("Build"))
        .and_then(|step| step["run"].as_str())
        .expect("the macOS build")
        .to_owned();
    let run = |command: &mut Command, failing: &str| {
        for made in ["prebuilt", "target", "built"] {
            let made = tree.join(made);
            let _ = std::fs::remove_dir_all(&made);
            let _ = std::fs::remove_file(&made);
        }
        let path = std::env::var("PATH").unwrap_or_default();
        let output = command
            .current_dir(&tree)
            .env("PATH", format!("{}:{path}", bin.display()))
            .env("GITHUB_REF_NAME", "v1.2.3")
            .env("GITHUB_SHA", "0123abcd")
            .env("FAILING", failing)
            .output()
            .expect("bash runs");
        let built = std::fs::read_to_string(tree.join("built")).unwrap_or_default();
        (output.status.code(), text(&output), built.lines().count())
    };
    let cross = |arguments: &[&str]| {
        let mut command = Command::new("bash");
        command.arg("scripts/build-cross.sh").args(arguments);
        command
    };
    let apple = |staged: &str, group: &str| {
        let mut command = Command::new("bash");
        command
            .args(["-c", &macos])
            .env("TARGET", "aarch64-apple-darwin")
            .env("STAGED", staged)
            .env("GROUP", group);
        command
    };
    let staged = |target: &str| {
        let mut names: Vec<String> = std::fs::read_dir(tree.join("prebuilt").join(target))
            .expect("what is staged")
            .map(|entry| {
                let name = entry.expect("an entry").file_name();
                name.into_string().expect("UTF-8")
            })
            .collect();
        names.sort();
        names
    };
    let sorted = |names: &[&str]| {
        let mut names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        names.sort();
        names
    };

    for (group, binaries) in GROUPS {
        let counted = format!(
            "ok: {} binaries for 1 target, group {group}\n",
            binaries.len()
        );
        for (target, mut command) in [
            ("darwin_arm64", apple("darwin_arm64", group)),
            (
                "linux_amd64",
                cross(&["prebuilt", "x86_64-unknown-linux-musl", group]),
            ),
            (
                "windows_arm64",
                cross(&["prebuilt", "aarch64-pc-windows-gnullvm", group]),
            ),
        ] {
            let (status, said, built) = run(&mut command, "");
            assert_eq!(status, Some(0), "{target}, {group}: {said}");
            assert!(said.ends_with(&counted), "{target}, {group}: {said}");
            assert_eq!(staged(target), sorted(binaries), "{target}, {group}");
            assert_eq!(built, binaries.len(), "{target}, {group}");
        }
    }

    // With no group, the eight: of one target, as the lab asks, and of the four, as a person may.
    let (status, said, built) = run(&mut cross(&["prebuilt", "x86_64-unknown-linux-musl"]), "");
    assert_eq!((status, built), (Some(0), 8), "{said}");
    assert_eq!(staged("linux_amd64"), sorted(&BINARIES));
    let (status, said, built) = run(&mut cross(&["prebuilt"]), "");
    assert_eq!((status, built), (Some(0), 32), "{said}");

    // A build that fails is not passed over, in the middle of a group too.
    for command in [
        &mut apple("darwin_arm64", "policy-servers"),
        &mut cross(&["prebuilt", "x86_64-unknown-linux-musl", "policy-servers"]),
    ] {
        let (status, said, built) = run(command, "permguard-control-plane-server");
        assert_eq!((status, built), (Some(101), 2), "{said}");
    }
    // Nor is a word that is no target, or no group: a second target is not taken for none.
    for (arguments, refused) in [
        (&["prebuilt", "linux_amd64"][..], "no target `linux_amd64`"),
        (
            &[
                "prebuilt",
                "x86_64-unknown-linux-musl",
                "aarch64-unknown-linux-musl",
            ],
            "no group `aarch64-unknown-linux-musl`",
        ),
        (
            &["prebuilt", "x86_64-unknown-linux-musl", "all", "more"],
            "usage:",
        ),
    ] {
        let (status, said, built) = run(&mut cross(arguments), "");
        assert_ne!(status, Some(0), "{said}");
        assert!(said.contains(refused), "{said}");
        assert_eq!(built, 0, "{said}");
    }
}

#[test]
fn test_both_provenance_phases_pass_on_a_complete_release_and_name_the_builder() {
    let root = scratch("complete");
    let bin = stand_in_gh(&root, 0);
    let dist = root.join("dist");
    std::fs::create_dir_all(&dist).expect("dist is created");
    checksums(&dist, 49);
    digests(&dist, &IMAGES);

    let files = run(
        "verify-provenance.sh",
        &["files", dist.to_str().unwrap()],
        Some(&bin),
    );
    assert!(files.status.success(), "{}", text(&files));
    assert!(text(&files).contains("49 files"), "{}", text(&files));
    let images = run(
        "verify-provenance.sh",
        &["images", dist.to_str().unwrap()],
        Some(&bin),
    );
    assert!(images.status.success(), "{}", text(&images));
    assert!(
        text(&images).contains("16 images"),
        "three tags of one image are one artifact: {}",
        text(&images)
    );

    let log = std::fs::read_to_string(root.join("gh.log")).expect("gh was called");
    assert_eq!(log.lines().count(), 65, "49 files and 16 images, each once");
    assert!(
        log.lines().all(|line| line
            .contains("--signer-workflow permguard/permguard/.github/workflows/release-build.yml")
            && line.contains("--source-ref refs/tags/v1.2.3")
            && line.contains("--source-digest 0123abcd")
            && line.contains("--deny-self-hosted-runners")),
        "every verification enforces the whole policy:\n{log}"
    );
    assert!(
        log.contains("oci://ghcr.io/permguard/permguard/cli@sha256:")
            && log.contains("oci://permguard/data-plane@sha256:"),
        "an image is verified by digest, without its tag:\n{log}"
    );
    let evidence =
        std::fs::read_to_string(dist.join("provenance-files.txt")).expect("the evidence is kept");
    assert!(evidence.contains(
        "builder: https://github.com/permguard/permguard/.github/workflows/release-build.yml"
    ));
}

#[test]
fn test_a_release_that_is_empty_malformed_or_short_is_not_verified() {
    let root = scratch("refused");
    let bin = stand_in_gh(&root, 0);
    let dist = root.join("dist");
    std::fs::create_dir_all(&dist).expect("dist is created");
    let dist_arg = dist.to_str().unwrap();

    std::fs::write(dist.join("checksums.txt"), "").expect("an empty listing");
    let empty = run("verify-provenance.sh", &["files", dist_arg], Some(&bin));
    assert!(!empty.status.success(), "an empty listing passed");

    std::fs::write(dist.join("checksums.txt"), "not a checksum line\n").expect("a bad line");
    let malformed = run("verify-provenance.sh", &["files", dist_arg], Some(&bin));
    assert!(!malformed.status.success(), "a malformed line passed");
    assert!(
        text(&malformed).contains("not `<sha256>  <name>`"),
        "{}",
        text(&malformed)
    );

    checksums(&dist, 47);
    let short = run("verify-provenance.sh", &["files", dist_arg], Some(&bin));
    assert!(!short.status.success(), "47 files passed");

    digests(&dist, &IMAGES[..15]);
    let fifteen = run("verify-provenance.sh", &["images", dist_arg], Some(&bin));
    assert!(
        !fifteen.status.success(),
        "fifteen images passed: {}",
        text(&fifteen)
    );

    let unknown = run(
        "verify-provenance.sh",
        &["everything", dist_arg],
        Some(&bin),
    );
    assert!(!unknown.status.success(), "an unknown phase passed");
}

#[test]
fn test_a_build_attestation_not_yet_served_is_retried_and_a_missing_one_fails() {
    let root = scratch("retried");
    let bin = stand_in_gh(&root, 2);
    let dist = root.join("dist");
    std::fs::create_dir_all(&dist).expect("dist is created");
    checksums(&dist, 48);
    let late = run(
        "verify-provenance.sh",
        &["files", dist.to_str().unwrap()],
        Some(&bin),
    );
    assert!(
        late.status.success(),
        "two late answers failed the release: {}",
        text(&late)
    );

    let root = scratch("missing");
    let bin = stand_in_gh(&root, 1_000);
    let dist = root.join("dist");
    std::fs::create_dir_all(&dist).expect("dist is created");
    checksums(&dist, 48);
    let missing = run(
        "verify-provenance.sh",
        &["files", dist.to_str().unwrap()],
        Some(&bin),
    );
    assert!(
        !missing.status.success(),
        "a missing build attestation passed"
    );
    assert!(
        text(&missing).contains("after 3 attempts"),
        "{}",
        text(&missing)
    );
}

/// Builds the 32 Linux and Windows archives a release publishes, each holding one binary, the
/// files GoReleaser adds beside it, and returns the layout the build staged them from.
fn published(root: &Path) -> (PathBuf, PathBuf) {
    let archives = root.join("published");
    let staged = root.join("staged");
    std::fs::create_dir_all(&archives).expect("the archives directory is created");
    for (id, binary) in ARCHIVE_IDS.iter().zip(BINARIES) {
        for (os, os_title) in [("linux", "Linux"), ("windows", "Windows")] {
            for (arch, arch_title) in [("amd64", "x86_64"), ("arm64", "arm64")] {
                let contents = format!("{binary} for {os}_{arch}\n");
                let platform = staged.join(format!("{os}_{arch}"));
                std::fs::create_dir_all(&platform).expect("the platform directory is created");
                std::fs::write(platform.join(binary), &contents).expect("a staged binary");

                let work = root.join("work");
                let _ = std::fs::remove_dir_all(&work);
                std::fs::create_dir_all(&work).expect("the work directory is created");
                let member = if os == "windows" {
                    format!("{binary}.exe")
                } else {
                    binary.to_owned()
                };
                std::fs::write(work.join(&member), &contents).expect("an archived binary");
                std::fs::write(work.join("LICENSE"), "licence\n").expect("a licence");
                let name = format!("{id}_{os_title}_{arch_title}");
                let status = if os == "windows" {
                    Command::new("zip")
                        .current_dir(&work)
                        .args(["-q", archives.join(format!("{name}.zip")).to_str().unwrap()])
                        .args([member.as_str(), "LICENSE"])
                        .status()
                } else {
                    Command::new("tar")
                        .current_dir(&work)
                        .args([
                            "-czf",
                            archives.join(format!("{name}.tar.gz")).to_str().unwrap(),
                        ])
                        .args([member.as_str(), "LICENSE"])
                        .status()
                };
                assert!(status.expect("the archiver runs").success(), "{name}");
            }
        }
    }

    (archives, staged)
}

#[test]
fn test_published_archives_round_trip_into_a_reproducibility_verdict() {
    let root = scratch("round-trip");
    let (archives, staged) = published(&root);
    let shipped = root.join("shipped");

    let extracted = run(
        "extract-shipped.sh",
        &[archives.to_str().unwrap(), shipped.to_str().unwrap()],
        None,
    );
    assert!(extracted.status.success(), "{}", text(&extracted));
    assert_eq!(
        std::fs::read_to_string(shipped.join("windows_arm64/permguard-data-plane"))
            .expect("the Windows binary is staged without its extension"),
        "permguard-data-plane for windows_arm64\n"
    );

    let verdict = root.join("verdict.txt");
    let same = run(
        "compare-rebuild.sh",
        &[
            shipped.to_str().unwrap(),
            staged.to_str().unwrap(),
            verdict.to_str().unwrap(),
        ],
        None,
    );
    assert!(same.status.success(), "{}", text(&same));
    assert!(text(&same).contains("reproducible: yes"), "{}", text(&same));

    std::fs::write(staged.join("linux_arm64/permguard"), "altered\n").expect("one binary differs");
    let different = run(
        "compare-rebuild.sh",
        &[
            shipped.to_str().unwrap(),
            staged.to_str().unwrap(),
            verdict.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(different.status.code(), Some(3), "{}", text(&different));
    assert!(
        text(&different).contains("MISMATCH"),
        "{}",
        text(&different)
    );
    assert!(
        text(&different).contains("reproducible: no"),
        "{}",
        text(&different)
    );

    std::fs::write(archives.join("notes.txt"), "stray\n").expect("a stray file");
    let stray = run(
        "extract-shipped.sh",
        &[
            archives.to_str().unwrap(),
            root.join("again").to_str().unwrap(),
        ],
        None,
    );
    assert!(!stray.status.success(), "a stray file was skipped silently");
}

/// The targets of the independent rebuild, each with what the name of its archives ends with.
const REBUILT: [(&str, &str); 4] = [
    ("linux_amd64", "_Linux_x86_64.tar.gz"),
    ("linux_arm64", "_Linux_arm64.tar.gz"),
    ("windows_amd64", "_Windows_x86_64.zip"),
    ("windows_arm64", "_Windows_arm64.zip"),
];

/// Each target is rebuilt and compared by a job of its own: the release reads reproducible when all
/// four say so about their own binaries, and one that sent nothing is a no and is named.
#[test]
fn a_rebuild_by_target_is_reproducible_only_when_every_target_says_so() {
    let root = scratch("by-target");
    let (archives, staged) = published(&root);
    let verdicts = root.join("verdicts");
    std::fs::create_dir_all(&verdicts).expect("the verdicts directory");
    let path = |path: &Path| path.to_str().expect("a path of this test").to_owned();
    let script = |name: &str, arguments: &[String]| {
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        run(name, &arguments, None)
    };

    // As the workflow runs it: the archives of one target, extracted and compared alone.
    for (target, ends) in REBUILT {
        let job = root.join(target);
        let own = job.join("published");
        std::fs::create_dir_all(&own).expect("the job's archives");
        for archive in std::fs::read_dir(&archives).expect("the archives") {
            let archive = archive.expect("an archive");
            let name = archive.file_name().into_string().expect("UTF-8");
            if name.ends_with(ends) {
                std::fs::copy(archive.path(), own.join(name)).expect("downloaded");
            }
        }
        let extract = |from: &Path, out: &str| {
            script(
                "extract-shipped.sh",
                &[path(from), path(&job.join(out)), target.to_owned()],
            )
        };
        let extracted = extract(&own, "shipped");
        assert!(extracted.status.success(), "{}", text(&extracted));
        let of_others = extract(&archives, "of-others");
        assert!(!of_others.status.success(), "{}", text(&of_others));
        std::fs::create_dir_all(job.join("rebuilt")).expect("the job's rebuild");
        std::fs::rename(staged.join(target), job.join("rebuilt").join(target)).expect("rebuilt");
        let compared = script(
            "compare-rebuild.sh",
            &[
                path(&job.join("shipped")),
                path(&job.join("rebuilt")),
                path(&verdicts.join(format!("{target}.txt"))),
            ],
        );
        assert!(compared.status.success(), "{}", text(&compared));

        let first = std::fs::read_dir(&own).expect("the archives").next();
        std::fs::remove_file(first.expect("one").expect("an archive").path()).expect("removed");
        let short = extract(&own, "short");
        assert!(
            text(&short).contains("extracted 7 binaries"),
            "{}",
            text(&short)
        );
        assert!(!short.status.success());
    }

    let join = || {
        let joined = script(
            "join-rebuild-verdicts.sh",
            &[path(&verdicts), path(&root.join("reproducibility.txt"))],
        );
        let verdict = std::fs::read_to_string(root.join("reproducibility.txt")).expect("a verdict");
        (joined.status.code(), verdict)
    };
    let claims = |verdict: &str| {
        verdict
            .lines()
            .filter(|line| line.starts_with("reproducible: "))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let refused = "reproducible: no — this release does not claim to be reproducible";

    let (status, verdict) = join();
    assert_eq!(status, Some(0), "{verdict}");
    assert_eq!(claims(&verdict), ["reproducible: yes"]);
    for (target, _) in REBUILT {
        for binary in BINARIES {
            assert!(
                verdict.lines().any(|line| {
                    line.starts_with("match ") && line.ends_with(&format!("  {target}/{binary}"))
                }),
                "{target}/{binary} is not in {verdict}"
            );
        }
    }

    // One target, each way it can prove nothing, the other three saying yes.
    let (target, other) = ("windows_arm64", "linux_amd64");
    let sent = verdicts.join(format!("{target}.txt"));
    let good = std::fs::read_to_string(&sent).expect("its verdict");
    let of_another = std::fs::read_to_string(verdicts.join(format!("{other}.txt"))).expect("one");
    let did_not_run = format!("the comparison did not run: rebuild failure\n{refused}\n");
    for (how, left, said) in [
        ("its job died", None, "MISSING   no comparison"),
        (
            "it sent nothing",
            Some(String::new()),
            "MISSING   no comparison",
        ),
        (
            "it is another's",
            Some(of_another),
            "MISSING   the comparison that arrived",
        ),
        (
            "it did not run",
            Some(did_not_run),
            "the comparison did not run: rebuild failure",
        ),
        (
            "one differs",
            Some(
                good.replacen("match    ", "MISMATCH ", 1)
                    .replace("reproducible: yes", refused),
            ),
            "MISMATCH ",
        ),
        (
            "it is cut",
            Some(good.replace("reproducible: yes\n", "")),
            target,
        ),
    ] {
        match left {
            Some(text) => std::fs::write(&sent, text).expect("left"),
            None => std::fs::remove_file(&sent).expect("removed"),
        }
        let (status, verdict) = join();
        assert_eq!(status, Some(3), "{how}: {verdict}");
        assert_eq!(claims(&verdict), [refused], "{how}");
        let about = verdict.split(&format!("\n{target}\n")).nth(1);
        assert!(about.expect("its part").contains(said), "{how}: {verdict}");
    }

    // A job whose two folders are empty compared nothing.
    let empty = root.join("empty");
    std::fs::create_dir_all(&empty).expect("an empty directory");
    let nothing = script(
        "compare-rebuild.sh",
        &[path(&empty), path(&empty), path(&root.join("nothing.txt"))],
    );
    assert_eq!(nothing.status.code(), Some(3), "{}", text(&nothing));
}

/// A release directory holding every piece of evidence the exit gate requires, each passing.
/// The commit a test release is built from: a full commit id, as `GITHUB_SHA` is.
const COMMIT: &str = "0123abcd0123abcd0123abcd0123abcd0123abcd";

/// A stand-in `gh` whose build attestation was made from `commit` only: it logs its arguments and
/// answers as `gh attestation verify` does, refusing a `--source-digest` naming any other commit.
fn attesting_gh(root: &Path, commit: &str) -> PathBuf {
    let bin = root.join("attesting-bin");
    std::fs::create_dir_all(&bin).expect("the bin directory is created");
    write_executable(
        &bin.join("gh"),
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> "{log}"
digest=""
while [ "$#" -gt 0 ]; do
    if [ "$1" = "--source-digest" ]; then digest="$2"; fi
    shift
done
if [ "$digest" != "{commit}" ]; then
    echo "no attestations matched the source digest" >&2
    exit 1
fi
echo '[]'
"#,
            log = root.join("gh.log").display(),
        ),
    );
    bin
}

fn complete_evidence(directory: &Path) {
    std::fs::create_dir_all(directory).expect("the release directory");
    for name in ["permguard-benchmark.json", "traceability.json"] {
        std::fs::write(directory.join(name), r#"{"report": true}"#).expect("written");
    }
    std::fs::write(directory.join("permguard-gate.json"), r#"{"passed": true}"#).expect("written");
    for name in [
        "drill-split-brain.json",
        "drill-restore.json",
        "fuzz-release.json",
    ] {
        std::fs::write(directory.join(name), r#"{"result": "passed"}"#).expect("written");
    }
    std::fs::write(
        directory.join("reproducibility.txt"),
        "permguard 0123 0123\nreproducible: yes\n",
    )
    .expect("written");
    for name in [
        "checksums.txt",
        "provenance-files.json",
        "provenance-images.json",
        "permguard_cli_Linux_x86_64.tar.gz.sbom.json",
        "permguard_cli_Linux_x86_64.tar.gz",
    ] {
        std::fs::write(directory.join(name), name).expect("written");
    }
}

/// WP-7.13: the evidence manifest pins every file of the release to the commit and is complete only
/// when every piece of evidence is there and passed; the verifier recomputes every digest and fails
/// closed on a changed, missing or unnamed file and on an incomplete gate.
#[test]
fn the_evidence_manifest_pins_the_release_and_its_verification_fails_closed() {
    let root = scratch("evidence");
    let release = root.join("release");
    complete_evidence(&release);
    let made = run(
        "evidence-manifest.sh",
        &[release.to_str().expect("utf-8"), "v1.2.3", COMMIT],
        None,
    );
    assert!(made.status.success(), "{}", text(&made));
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(release.join("evidence-manifest.json")).expect("the manifest"),
    )
    .expect("JSON");
    assert_eq!(manifest["schema"], "permguard.evidence-manifest.v1");
    assert_eq!(manifest["commit"], COMMIT);
    assert_eq!(manifest["complete"], true, "{manifest}");
    assert_eq!(
        manifest["artifacts"].as_array().expect("artifacts").len(),
        12
    );

    // The build attestation of the manifest is checked first when a repository is named.
    let gh = stand_in_gh(&root, 0);
    let verified = run(
        "verify-evidence.sh",
        &[
            release.to_str().expect("utf-8"),
            "permguard/permguard",
            "v1.2.3",
        ],
        Some(&gh),
    );
    assert!(verified.status.success(), "{}", text(&verified));
    assert!(
        text(&verified).contains("\"verified\": true"),
        "{}",
        text(&verified)
    );
    let called = std::fs::read_to_string(root.join("gh.log")).expect("gh was called");
    assert!(
        called.contains("attestation verify")
            && called.contains(
                "--signer-workflow permguard/permguard/.github/workflows/release-pipeline.yml"
            )
            && called.contains("--source-ref refs/tags/v1.2.3")
            && called.contains(&format!("--source-digest {COMMIT}"))
            && called.contains("--deny-self-hosted-runners"),
        "the manifest is the release pipeline's own: {called}"
    );
    // A build attestation that does not verify refuses the evidence before any digest is read.
    std::fs::remove_file(root.join("gh.count")).expect("reset");
    let unattested_manifest = run(
        "verify-evidence.sh",
        &[
            release.to_str().expect("utf-8"),
            "permguard/permguard",
            "v1.2.3",
        ],
        Some(&stand_in_gh(&root, 1)),
    );
    assert!(!unattested_manifest.status.success());
    assert!(
        text(&unattested_manifest).contains("attestation does not verify"),
        "{}",
        text(&unattested_manifest)
    );

    let verify = || {
        run(
            "verify-evidence.sh",
            &[
                release.to_str().expect("utf-8"),
                "permguard/permguard",
                "v1.2.3",
            ],
            Some(&gh),
        )
    };
    // Another release's tag: the manifest is not the one asked about.
    let other = run(
        "verify-evidence.sh",
        &[
            release.to_str().expect("utf-8"),
            "permguard/permguard",
            "v9.9.9",
        ],
        Some(&gh),
    );
    assert!(!other.status.success());
    assert!(
        text(&other).contains("is not a permguard.evidence-manifest.v1 of v9.9.9"),
        "{}",
        text(&other)
    );
    // The repository and the tag are required: nothing verifies an unattested manifest.
    let unnamed = run(
        "verify-evidence.sh",
        &[release.to_str().expect("utf-8")],
        Some(&gh),
    );
    assert!(!unnamed.status.success());
    // A manifest of another shape fails closed rather than reading as empty.
    let held = std::fs::read(release.join("evidence-manifest.json")).expect("the manifest");
    let shape: serde_json::Value = serde_json::from_slice(&held).expect("JSON");
    for (what, edit) in [
        (
            "only its schema",
            serde_json::json!({"schema": "permguard.evidence-manifest.v1", "tag": "v1.2.3"}),
        ),
        ("incomplete null", {
            let mut edited = shape.clone();
            edited["incomplete"] = serde_json::Value::Null;
            edited
        }),
        ("artifacts null", {
            let mut edited = shape.clone();
            edited["artifacts"] = serde_json::Value::Null;
            edited
        }),
        ("complete false", {
            let mut edited = shape.clone();
            edited["complete"] = serde_json::json!(false);
            edited
        }),
        ("a name outside the directory", {
            let mut edited = shape.clone();
            edited["artifacts"][0]["name"] = serde_json::json!("../checksums.txt");
            edited
        }),
    ] {
        std::fs::write(
            release.join("evidence-manifest.json"),
            serde_json::to_vec(&edit).expect("JSON"),
        )
        .expect("written");
        let refused = verify();
        assert!(!refused.status.success(), "{what}: {}", text(&refused));
        assert!(
            text(&refused).contains("is not a permguard.evidence-manifest.v1"),
            "{what}: {}",
            text(&refused)
        );
    }
    std::fs::write(release.join("evidence-manifest.json"), &held).expect("restored");
    assert!(verify().status.success());
    // One byte changed in a shipped file.
    let archive = release.join("permguard_cli_Linux_x86_64.tar.gz");
    std::fs::write(&archive, "altered").expect("altered");
    let refused = verify();
    assert!(!refused.status.success());
    assert!(
        text(&refused).contains("its digest changed"),
        "{}",
        text(&refused)
    );
    std::fs::write(&archive, "permguard_cli_Linux_x86_64.tar.gz").expect("restored");
    assert!(verify().status.success());

    // A file the manifest does not name.
    std::fs::write(release.join("added-later.bin"), "x").expect("written");
    let refused = verify();
    assert!(!refused.status.success());
    assert!(
        text(&refused).contains("not named by the manifest"),
        "{}",
        text(&refused)
    );
    std::fs::remove_file(release.join("added-later.bin")).expect("removed");

    // A file the manifest names, gone.
    std::fs::remove_file(release.join("checksums.txt")).expect("removed");
    let refused = verify();
    assert!(!refused.status.success());
    assert!(
        text(&refused).contains("checksums.txt: missing"),
        "{}",
        text(&refused)
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// BUG-0201: the manifest's `commit` is bound to the release. Its writer refuses anything but a
/// full commit id; the verifier refuses a manifest whose `commit` is not one, and one naming a
/// commit the build attestation was not made from, so the commit it prints is the one attested.
#[test]
fn the_evidence_manifest_is_bound_to_the_commit_it_names() {
    let root = scratch("evidence-commit");
    let release = root.join("release");
    complete_evidence(&release);
    for short in [
        "0123abcd",
        "not-a-commit",
        "0123ABCD0123ABCD0123ABCD0123ABCD0123ABCD",
        "",
    ] {
        let refused = run(
            "evidence-manifest.sh",
            &[release.to_str().expect("utf-8"), "v1.2.3", short],
            None,
        );
        assert!(!refused.status.success(), "{short:?}: {}", text(&refused));
    }
    let made = run(
        "evidence-manifest.sh",
        &[release.to_str().expect("utf-8"), "v1.2.3", COMMIT],
        None,
    );
    assert!(made.status.success(), "{}", text(&made));
    let gh = attesting_gh(&root, COMMIT);
    let verify = || {
        run(
            "verify-evidence.sh",
            &[
                release.to_str().expect("utf-8"),
                "permguard/permguard",
                "v1.2.3",
            ],
            Some(&gh),
        )
    };
    let verified = verify();
    assert!(verified.status.success(), "{}", text(&verified));
    assert!(text(&verified).contains(COMMIT), "{}", text(&verified));

    let held = std::fs::read(release.join("evidence-manifest.json")).expect("the manifest");
    let shape: serde_json::Value = serde_json::from_slice(&held).expect("JSON");
    // Not a full commit id: refused by its shape, before any build attestation is asked.
    for commit in [
        "adf008fc0000000000000000000000000000000",
        "not-a-commit",
        "49885b5d",
    ] {
        let mut edited = shape.clone();
        edited["commit"] = serde_json::json!(commit);
        std::fs::write(
            release.join("evidence-manifest.json"),
            serde_json::to_vec(&edited).expect("JSON"),
        )
        .expect("written");
        let refused = verify();
        assert!(!refused.status.success(), "{commit}: {}", text(&refused));
        assert!(
            text(&refused).contains("is not a permguard.evidence-manifest.v1"),
            "{commit}: {}",
            text(&refused)
        );
    }
    // A full commit id the build attestation was not made from.
    let other = "49885b5d49885b5d49885b5d49885b5d49885b5d";
    let mut edited = shape.clone();
    edited["commit"] = serde_json::json!(other);
    std::fs::write(
        release.join("evidence-manifest.json"),
        serde_json::to_vec(&edited).expect("JSON"),
    )
    .expect("written");
    let refused = verify();
    assert!(!refused.status.success(), "{}", text(&refused));
    assert!(
        text(&refused).contains(&format!(
            "does not verify for permguard/permguard at v1.2.3 from commit {other}"
        )),
        "{}",
        text(&refused)
    );
    assert!(
        !text(&refused).contains("ok: the evidence"),
        "{}",
        text(&refused)
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// WP-7.13: a piece of evidence missing, replaced by its note, or not passed leaves the gate
/// incomplete; the manifest says which, and the verifier refuses it.
#[test]
fn an_incomplete_gate_is_named_in_the_manifest_and_refused_by_the_verifier() {
    let root = scratch("evidence-incomplete");
    let release = root.join("release");
    complete_evidence(&release);
    std::fs::remove_file(release.join("drill-restore.json")).expect("removed");
    std::fs::write(
        release.join("drill-restore.txt"),
        "the drill did not complete",
    )
    .expect("note");
    std::fs::write(release.join("fuzz-release.json"), r#"{"result": "failed"}"#).expect("failed");
    std::fs::write(release.join("permguard-gate.json"), r#"{"passed": false}"#).expect("failed");
    std::fs::remove_file(release.join("traceability.json")).expect("removed");
    std::fs::remove_file(release.join("permguard_cli_Linux_x86_64.tar.gz.sbom.json"))
        .expect("removed");
    std::fs::write(
        release.join("reproducibility.txt"),
        "reproducible: no — this release does not claim to be reproducible\n",
    )
    .expect("not reproducible");
    let made = run(
        "evidence-manifest.sh",
        &[release.to_str().expect("utf-8"), "v1.2.3", COMMIT],
        None,
    );
    assert!(
        made.status.success(),
        "the manifest is still written: {}",
        text(&made)
    );
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(release.join("evidence-manifest.json")).expect("the manifest"),
    )
    .expect("JSON");
    assert_eq!(manifest["complete"], false);
    let incomplete = manifest["incomplete"].to_string();
    for expected in [
        "drill-restore.json: not produced; drill-restore.txt says why",
        "fuzz-release.json: result is \\\"failed\\\"",
        "the serving gate did not pass",
        "traceability.json: missing",
        "no SBOM",
        "the independent rebuild did not reproduce the release",
    ] {
        assert!(incomplete.contains(expected), "{expected} in {incomplete}");
    }
    let refused = run(
        "verify-evidence.sh",
        &[
            release.to_str().expect("utf-8"),
            "permguard/permguard",
            "v1.2.3",
        ],
        Some(&stand_in_gh(&root, 0)),
    );
    assert!(!refused.status.success());
    assert!(
        text(&refused).contains("the gate is incomplete"),
        "{}",
        text(&refused)
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// `scripts/image-digests.sh` writes the file `actions/attest` reads as `subject-checksums`: the
/// `sha256sum` form, a hex digest and the image reference, with no `sha256:` prefix — to the
/// build attestation the prefix is an invalid digest, and it failed a release at its last step. Every
/// image and tag of `.goreleaser.yaml`, in both registries, `latest` included.
#[test]
fn test_the_image_digests_are_written_the_way_the_build_attestation_reads_them() {
    if Command::new("yq").arg("--version").output().is_err() {
        eprintln!("skipped: the script reads the configuration with yq, which this machine lacks");
        return;
    }
    let root = scratch("image-digests");
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("the bin directory is created");
    // A stand-in `docker buildx imagetools inspect <ref> --format ...`: the registry answers the
    // manifest's digest, prefixed the way a registry prefixes it, one per reference.
    write_executable(
        &bin.join("docker"),
        r#"#!/bin/sh
printf '{"digest":"sha256:%s"}\n' "$(printf '%s' "$4" | shasum -a 256 | cut -d' ' -f1)"
"#,
    );
    let out = root.join("digests.txt");
    let configuration = repository().join(".goreleaser.yaml");
    let output = run(
        "image-digests.sh",
        &[
            "v1.2.3",
            out.to_str().expect("a path"),
            configuration.to_str().expect("a path"),
        ],
        Some(&bin),
    );
    assert!(output.status.success(), "{}", text(&output));

    let listing = std::fs::read_to_string(&out).expect("digests.txt is written");
    let lines: Vec<&str> = listing.lines().collect();
    for line in &lines {
        let (digest, reference) = line
            .split_once("  ")
            .expect("a line is `<sha256>  <image>:<tag>`");
        assert!(
            digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()),
            "hex only, no `sha256:` prefix: {line}"
        );
        assert!(!reference.contains(' '), "{line}");
    }
    // Eight images in two registries, three tags each.
    assert_eq!(lines.len(), 48, "{listing}");
    for image in IMAGES {
        for tag in ["1.2.3", "1.2", "latest"] {
            assert!(
                lines
                    .iter()
                    .any(|line| line.ends_with(&format!("  {image}:{tag}"))),
                "{image}:{tag} in:\n{listing}"
            );
        }
    }
}

/// A minimal PE32+ image: one section holding a debug directory of two entries, every timestamp
/// set to `stamp`, and a recognisable byte everywhere else that must survive.
fn pe_image(stamp: u32) -> Vec<u8> {
    let mut image = vec![0xA5_u8; 0x400];
    image[..2].copy_from_slice(b"MZ");
    let pe = 0x80_usize;
    image[0x3C..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
    image[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    image[coff + 2..coff + 4].copy_from_slice(&1_u16.to_le_bytes()); // one section
    image[coff + 4..coff + 8].copy_from_slice(&stamp.to_le_bytes());
    image[coff + 16..coff + 18].copy_from_slice(&240_u16.to_le_bytes()); // optional header size
    let optional = coff + 20;
    image[optional..optional + 2].copy_from_slice(&0x20B_u16.to_le_bytes()); // PE32+
    // Data directory 6, the debug directory: two entries at RVA 0x1000.
    let debug = optional + 112 + 8 * 6;
    image[debug..debug + 4].copy_from_slice(&0x1000_u32.to_le_bytes());
    image[debug + 4..debug + 8].copy_from_slice(&56_u32.to_le_bytes());
    // The section: virtual 0x1000 for 0x100 bytes, raw at 0x200.
    let section = optional + 240;
    image[section + 8..section + 12].copy_from_slice(&0x100_u32.to_le_bytes());
    image[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    image[section + 16..section + 20].copy_from_slice(&0x100_u32.to_le_bytes());
    image[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    for entry in 0..2 {
        let at = 0x200 + 28 * entry + 4;
        image[at..at + 4].copy_from_slice(&stamp.to_le_bytes());
    }
    image
}

/// v0.1.10: the Windows linker stamps the build time into the COFF header and the debug directory,
/// so no rebuild reproduced a Windows binary. `pe-epoch.py` zeroes exactly those fields, so two
/// builds a second apart become the same bytes, and refuses a file that is not a PE image.
#[test]
fn the_build_timestamps_of_a_windows_binary_are_zeroed_and_nothing_else() {
    let root = scratch("pe-epoch");
    let first = root.join("first.exe");
    let second = root.join("second.exe");
    std::fs::write(&first, pe_image(1_793_228_865)).expect("written");
    std::fs::write(&second, pe_image(1_793_228_866)).expect("written");
    let zeroed = Command::new("python3")
        .arg(repository().join("scripts/pe-epoch.py"))
        .args([&first, &second])
        .output()
        .expect("the script runs");
    assert!(zeroed.status.success(), "{}", text(&zeroed));
    assert!(
        text(&zeroed).contains("3 timestamps zeroed"),
        "{}",
        text(&zeroed)
    );
    let (first, second) = (
        std::fs::read(&first).expect("read"),
        std::fs::read(&second).expect("read"),
    );
    assert_eq!(first, second, "a second apart, the same bytes");
    assert_eq!(first, pe_image(0), "only the timestamps changed");

    let other = root.join("not-pe.exe");
    std::fs::write(&other, b"#!/bin/sh\n").expect("written");
    let refused = Command::new("python3")
        .arg(repository().join("scripts/pe-epoch.py"))
        .arg(&other)
        .output()
        .expect("the script runs");
    assert!(!refused.status.success(), "{}", text(&refused));
    assert_eq!(
        std::fs::read(&other).expect("read"),
        b"#!/bin/sh\n",
        "a refused file is left as it was"
    );
    let _ = std::fs::remove_dir_all(&root);
}
