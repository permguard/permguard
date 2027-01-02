// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A `permguard host spaces remove` that v0.4.4 was stopped in, and the volume upgraded
//! (`req1-iam-community.md` Configuration and runtime state): v0.4.4 removed the space's data first
//! and wrote the registry after, and neither its start nor its command ever finished it.
//! `fixtures/legacy/v0.4.4-space-removal` holds what its own command left, killed at three of its steps.
//!
//! | Killed                                           | A start                    | The same command  |
//! | ------------------------------------------------ | -------------------------- | ----------------- |
//! | `unrecorded`: before the record                  | refused, names the command | removes the space |
//! | `named`: the data gone, the registry not written | refused, names the command | finishes it       |
//! | `unnamed`: the registry written, no commit       | finishes it, and serves    | finishes it       |

#![allow(clippy::expect_used)]
#![cfg(unix)]

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Output;

use permguard_core::assurance::AssuranceProfile;
use permguard_host::spaces::{SpaceStore as _, VolumeSpaces};
use permguard_host_core::storage::volume::Volume;
use support::hosts::{self, AUTHORITY, Scratch};

/// The test an offline command line runs in ([`hosts::offline_entry`]).
#[test]
fn offline_line() {
    hosts::offline_entry();
}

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

/// A Host on the volume v0.4.4's command left, killed at `step`, and the space it was removing.
struct Left {
    _scratch: Scratch,
    dir: PathBuf,
    plane_id: String,
    ports: [u16; 3],
}

impl Left {
    fn at(step: &str, tag: &str) -> Self {
        let scratch = Scratch::new(&format!("left-{tag}"));
        let dir = scratch.volume("volume");
        let data = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/legacy/v0.4.4-space-removal");
        copied(&data.join(step), &dir);
        let plane_id = std::fs::read_to_string(data.join(format!("{step}.plane_id")))
            .expect("the space it was removing")
            .trim()
            .to_owned();
        let left = Self {
            _scratch: scratch,
            dir,
            plane_id,
            ports: [(); 3].map(|()| hosts::free_port()),
        };
        left.configure(true);
        left
    }

    /// The Platform and the Control Plane, and the Authority Plane beside them or not.
    fn configure(&self, with_authority: bool) {
        let [platform, authority, control] = self.ports;
        let (planes, section) = if with_authority {
            (
                "[platform, authority, control]",
                format!(
                    "authorityPlane:\n  public:\n    {}\n",
                    hosts::public(authority, "authority-plane", "none", "    ")
                ),
            )
        } else {
            ("[platform, control]", String::new())
        };
        let text = format!(
            "{}{section}controlPlane:\n  public:\n    {}\n",
            hosts::host_config(
                hosts::free_port(),
                None,
                planes,
                &support::platform(
                    platform,
                    &format!("https://localhost:{authority}"),
                    &support::SHARED
                ),
            ),
            hosts::public(control, "control-plane", "none", "    "),
        );
        std::fs::write(self.dir.join("config.yml"), text).expect("written");
    }

    /// The plane id of each space the registry names, by its Plane's identifier.
    fn spaces(&self) -> BTreeMap<String, String> {
        let volume = Volume::claim(&self.dir, AssuranceProfile::Development).expect("stopped");
        VolumeSpaces::new(&volume)
            .load()
            .expect("read")
            .unwrap_or_default()
            .iter()
            .map(|space| (space.identifier().to_string(), space.plane_id().to_string()))
            .collect()
    }

    fn directory(&self) -> PathBuf {
        self.dir.join("spaces").join(&self.plane_id)
    }

    /// `host spaces remove` of the space `plane_id`, running `identifier`.
    fn remove(&self, plane_id: &str, identifier: &str) -> Output {
        hosts::offline_output(
            "offline_line",
            &self.dir,
            &serde_json::json!([
                "permguard",
                "host",
                "spaces",
                "remove",
                "--volume",
                self.dir,
                "--space",
                plane_id,
                "--confirm",
                identifier
            ]),
        )
    }

    /// The command that finishes the removal, as the refusals name it.
    fn way_on(&self) -> String {
        format!(
            "permguard host spaces remove --volume {} --space {} --confirm {AUTHORITY}",
            self.dir.display(),
            self.plane_id
        )
    }

    /// The start refused, the command it names, and the volume untouched.
    fn refused_start(&self) {
        let refused = hosts::binary()
            .arg(self.dir.join("config.yml"))
            .env("PERMGUARD_WORKING_DIR", &self.dir)
            .output()
            .expect("the runtime ends");
        assert!(!refused.status.success());
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&refused.stderr),
            String::from_utf8_lossy(&refused.stdout)
        );
        assert!(said.contains(&self.way_on()), "{said}");
        assert_eq!(self.spaces().get(AUTHORITY), Some(&self.plane_id));
    }

    /// The server starts, and the Host takes its next mutation: the removal of the space of
    /// `identifier`.
    fn served(&self, identifier: &str) {
        hosts::start(&self.dir).stop();
        let plane_id = self.spaces()[identifier].clone();
        let removed = self.remove(&plane_id, identifier);
        assert!(removed.status.success(), "{}", stderr(&removed));
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn control(left: &Left) -> (String, String) {
    left.spaces()
        .into_iter()
        .find(|(identifier, _)| identifier.contains("/control-plane"))
        .expect("the start refused had added it")
}

/// The registry names the space still: what is left of it is not known, so no start serves it, nor
/// removes it; the command does, asked for it again, and for no other space before it.
#[test]
fn a_space_v0_4_4_left_named_is_removed_by_the_command_a_start_names() {
    for step in ["unrecorded", "named"] {
        let left = Left::at(step, step);
        let held = left.directory().join("data/held");
        assert_eq!(held.exists(), step == "unrecorded", "what v0.4.4 left");
        // v0.4.4 may have been stopped with a part of it removed.
        std::fs::create_dir_all(held.parent().expect("its directory")).expect("a directory");
        std::fs::write(&held, b"what the space held").expect("written");
        left.refused_start();
        assert!(held.exists(), "{step}: a start removes nothing");

        let (identifier, plane_id) = control(&left);
        let another = left.remove(&plane_id, &identifier);
        assert_eq!(another.status.code(), Some(69), "{}", stderr(&another));
        assert!(
            stderr(&another).contains(&left.way_on()),
            "{}",
            stderr(&another)
        );
        let unconfirmed = left.remove(&left.plane_id, &identifier);
        assert_eq!(
            unconfirmed.status.code(),
            Some(64),
            "{}",
            stderr(&unconfirmed)
        );
        assert_eq!(left.spaces().get(&identifier), Some(&plane_id), "{step}");
        assert!(held.exists(), "{step}");

        let removed = left.remove(&left.plane_id, AUTHORITY);
        assert!(removed.status.success(), "{step}: {}", stderr(&removed));
        assert!(!left.directory().exists(), "{step}");
        assert!(!left.spaces().contains_key(AUTHORITY), "{step}");

        left.configure(false);
        left.served(&identifier);
    }
}

/// The registry names the space no more: all of it had gone, and the next start finishes the
/// removal and serves, whether its configuration names the Plane again or not.
#[test]
fn a_removal_v0_4_4_left_without_its_commit_is_finished_by_the_start() {
    for again in [true, false] {
        let left = Left::at("unnamed", &format!("unnamed-{again}"));
        assert!(!left.directory().exists() && left.spaces().is_empty());
        left.configure(again);
        hosts::start(&left.dir).stop();
        let spaces = left.spaces();
        assert_eq!(spaces.contains_key(AUTHORITY), again);
        assert!(!spaces.values().any(|plane_id| *plane_id == left.plane_id));
        let (identifier, _) = control(&left);
        left.served(&identifier);
    }
}

/// And by the same command, with no start before it.
#[test]
fn a_removal_v0_4_4_left_without_its_commit_is_finished_by_the_command() {
    let left = Left::at("unnamed", "unnamed-command");
    let finished = left.remove(&left.plane_id, AUTHORITY);
    assert!(finished.status.success(), "{}", stderr(&finished));
    let none = left.remove(&left.plane_id, AUTHORITY);
    assert_eq!(none.status.code(), Some(64), "{}", stderr(&none));
}
