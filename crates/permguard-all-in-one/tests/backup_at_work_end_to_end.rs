// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A backup taken while the members of the server are at work, end to end (SEC-042): one of a
//! Control Plane's server verifies as consistent, on a volume and on `postgresql-s3`, and one of the
//! member's own server finds no difference of its space.

#![cfg(unix)]
#![allow(clippy::expect_used)]

mod clusters;
mod support;

use std::path::Path;

use clusters::followed::Followed;
use clusters::kept::{Kept, OnAVolume, followed_in_tables};
use clusters::{BILLING, BILLING_DP, developer_toward};
use support::hosts::{self, ADMINISTRATOR, Cli, PREFIX, Scratch};

/// The test an offline command line runs in ([`hosts::offline_entry`]).
const OFFLINE: &str = "an_offline_command_line_in_a_process_of_its_own";

#[test]
fn an_offline_command_line_in_a_process_of_its_own() {
    hosts::offline_entry();
}

/// A backup prepared on a running server, and what its verification says once the server is killed.
struct AtWork {
    dir: std::path::PathBuf,
    manifest: String,
    bundle: String,
    pin: String,
    /// What `backup verify` names the storage by.
    at: [String; 2],
}

impl AtWork {
    /// Raises the barrier on the server of the volume `dir`, whose Operations API is at `operations`.
    fn prepare(cli: &Cli, operations: u16, dir: &Path, at: [String; 2]) -> Self {
        let file = |name: &str| dir.join(name).display().to_string();
        let (token, bundle, manifest) = (
            file("backup.token"),
            file("bundle.json"),
            file("manifest.txt"),
        );
        cli.attach(
            ADMINISTRATOR,
            &format!("{PREFIX}/host/"),
            &["operator@host"],
        );
        let (identifier, _) = hosts::host_of(dir);
        let host = |args: &[&str]| {
            let line = [&["host", "--host", &identifier], args].concat();
            let answered = cli.host(operations, &line);
            assert_eq!(answered.status, 0, "{args:?}: {}", answered.said);
            answered.report
        };
        let prepared = host(&["backup", "prepare", "--token-out", &token]);
        std::fs::write(
            &manifest,
            prepared["manifest"].as_str().expect("a manifest"),
        )
        .expect("written");
        host(&[
            "keys",
            "bundle",
            "export",
            "--resource",
            "host",
            "--out",
            &bundle,
        ]);
        Self {
            dir: dir.to_owned(),
            manifest,
            bundle,
            pin: hosts::identity_of(dir),
            at,
        }
    }

    fn verify(&self) -> serde_json::Value {
        let [flag, at] = &self.at;
        hosts::offline_report(
            OFFLINE,
            &self.dir,
            &[
                "backup",
                "verify",
                flag,
                at,
                "--manifest",
                &self.manifest,
                "--bundle",
                &self.bundle,
                "--pin",
                &self.pin,
            ],
        )
    }

    /// What it says, which is that the backup is consistent.
    fn consistent(&self, what: &str) -> serde_json::Value {
        let told = self.verify();
        assert_eq!(
            told["consistency"], "application_consistent",
            "{what}: {told:#}"
        );
        told
    }

    /// It says one difference.
    fn differs(&self, what: &str) {
        let told = self.verify();
        assert_eq!(told["consistency"], "crash_consistent", "{what}: {told:#}");
        assert_eq!(
            told["differences"].as_array().expect("a list").len(),
            1,
            "{what}: {told:#}"
        );
    }
}

/// The paths `told` lists under `named`.
fn listed<'a>(told: &'a serde_json::Value, named: &str) -> Vec<&'a str> {
    let paths = told[named].as_array().expect("a list").iter();
    paths.filter_map(serde_json::Value::as_str).collect()
}

/// A backup of the server `followed` while the Data Plane that follows it is at work: once the barrier
/// holds, the member goes on exchanging tasks, mirrors and ships a decision the server receives. The
/// server is killed there, inside the barrier, which leaves what a storage snapshot would hold, and
/// `backup verify` says the backup is consistent, naming what the member changed (D-055, D-056).
///
/// What is kept is then changed to what no member at work leaves, one change at a time: each is a
/// difference, and with it undone there is none.
fn a_backup_of_a_coordinator_at_work_is_consistent<K: Kept>(
    scratch: &Scratch,
    followed: Followed,
    kept: &K,
) {
    let second = followed.second(scratch, "second");
    let (operations, data_port) = (hosts::free_port(), hosts::free_port());
    let logs = [followed.first.as_path(), second.as_path()];
    std::fs::write(
        second.join("config.yml"),
        format!(
            "{}dataPlane:\n{}",
            hosts::host_config(
                operations,
                None,
                "[data]",
                &hosts::platform_reader(followed.platform)
            ),
            hosts::data_plane("billing-dp-01", data_port, followed.peer, BILLING),
        ),
    )
    .expect("written");
    let _member = hosts::start(&second);
    let token = developer_toward(&followed.first, followed.authority, BILLING_DP);
    let shipped = |what: &str| {
        let mut decided = None;
        hosts::wait_until(&logs, what, || {
            decided = followed.decide(data_port, &token).ok();
            decided.is_some()
        });
        let id = decided.expect("decided");
        hosts::wait_until(&logs, "it at the Control Plane it follows", || {
            followed.arrived(&id)
        });
    };
    shipped("a decision of the space");

    let backup = AtWork::prepare(
        &followed.cli,
        followed.operations,
        &followed.first,
        kept.snapshot(),
    );
    let (slots, round) = (kept.slots(), kept.round().expect("a round before"));
    shipped("a decision inside the barrier");
    hosts::wait_until(&logs, "the member answered inside the barrier", || {
        let now = kept.slots();
        now.iter()
            .filter(|(name, slot)| slots.get(*name) != Some(*slot))
            .count()
            >= 5
            && kept.round().is_some_and(|now| now["at"] != round["at"])
    });
    drop(followed.running);

    let consistent = |what: &str| backup.consistent(what);
    let differs = |what: &str| backup.differs(what);
    let told = consistent("as the member left it");
    let refreshed = listed(&told, "refreshed");
    for (named, least) in K::NAMED.into_iter().zip([5, 1, 1]) {
        let many = refreshed.iter().filter(|path| path.contains(named)).count();
        assert!(many >= least, "{many} of `{named}`: {told:#}");
    }
    let round = kept.round().expect("its round");
    let [host_id, replica] = ["host_id", "plane_id"].map(|name| round[name].as_str().expect("one"));
    let with = |change: &[(&str, serde_json::Value)]| {
        let mut record = round.clone();
        for (name, value) in change {
            record[*name] = value.clone();
        }
        record.to_string()
    };
    let other = "11111111-1111-4111-8111-111111111111";
    for (what, record) in [
        ("a round run before the prepare", with(&[("at", 1.into())])),
        ("another Host's round", with(&[("host_id", other.into())])),
        (
            "another replica's round",
            with(&[("plane_id", other.into())]),
        ),
        ("a round that does not read", "{}".to_owned()),
    ] {
        kept.keep_round(host_id, replica, Some(&record));
        differs(what);
    }
    kept.keep_round(host_id, replica, None);
    differs("no round where the manifest has one");
    kept.keep_round(host_id, replica, Some(&round.to_string()));
    let joined = with(&[("plane_id", other.into())]);
    kept.keep_round(host_id, other, Some(&joined));
    consistent("the first round of a replica");
    let joined = with(&[("plane_id", other.into()), ("at", 1.into())]);
    kept.keep_round(host_id, other, Some(&joined));
    differs("a new round run before the prepare");
    kept.keep_round(host_id, other, None);

    let run = kept.run();
    for name in ["STATE", "signers.cbor"] {
        let bytes = kept.view(&run, name).expect("a view of the run");
        kept.keep_view(&run, name, Some(b"no view"));
        differs(&format!("a {name} that does not decode"));
        kept.keep_view(&run, name, None);
        differs(&format!("no {name}"));
        kept.keep_view(&run, name, Some(&bytes));
    }
    for name in ["START", "ANCHOR"] {
        assert_eq!(kept.view(&run, name), None, "{name}");
        let state = kept.view(&run, "STATE").expect("its state");
        kept.keep_view(&run, name, Some(&state));
        differs(&format!("a {name} since"));
        kept.keep_view(&run, name, None);
    }
    consistent("each change undone");
}

/// D-055 and D-056 on a volume (SEC-042).
#[test]
fn sec_042_a_backup_taken_while_a_member_is_at_work_is_consistent() {
    let scratch = Scratch::new("backup-at-work");
    let followed = Followed::start(&scratch);
    let kept = OnAVolume(followed.first.clone());
    a_backup_of_a_coordinator_at_work_is_consistent(&scratch, followed, &kept);
}

/// D-055 and D-056 on `postgresql-s3` (SEC-042).
#[test]
fn sec_042_a_backup_taken_while_a_member_is_at_work_is_consistent_on_postgresql_and_s3() {
    let scratch = Scratch::new("backup-at-work-shared");
    let test =
        "sec_042_a_backup_taken_while_a_member_is_at_work_is_consistent_on_postgresql_and_s3";
    let Some((followed, kept, _schema)) = followed_in_tables(&scratch, test) else {
        return;
    };
    a_backup_of_a_coordinator_at_work_is_consistent(&scratch, followed, &kept);
}

/// A backup of the server of a Data Plane at work (D-058, SEC-042): once the barrier holds, the Data
/// Plane goes on deciding, seals what it recorded and ships it to the Control Plane it follows, which
/// acknowledges it. The server is killed there, and `backup verify` says no difference of its space,
/// naming what the spool changed.
///
/// The spool is then changed to what no Data Plane at work leaves, one change at a time: each is a
/// difference, and with it undone there is none.
#[test]
fn sec_042_a_data_plane_at_work_while_a_backup_is_taken_is_no_difference() {
    let scratch = Scratch::new("backup-data-plane");
    let followed = Followed::start(&scratch);
    let second = followed.second(&scratch, "second");
    let (operations, data_port) = (hosts::free_port(), hosts::free_port());
    let logs = [followed.first.as_path(), second.as_path()];
    std::fs::write(
        second.join("config.yml"),
        format!(
            "{}dataPlane:\n{}",
            hosts::host_config(
                operations,
                None,
                "[data]",
                &hosts::platform_reader(followed.platform)
            ),
            hosts::data_plane("billing-dp-01", data_port, followed.peer, BILLING),
        ),
    )
    .expect("written");
    let member = hosts::start(&second);
    let token = developer_toward(&followed.first, followed.authority, BILLING_DP);
    let acknowledged = || -> u64 {
        let held = followed.acknowledged(operations);
        held.iter().map(|(_, acked)| acked).sum()
    };
    let shipped = |what: &str| {
        let mut decided = None;
        hosts::wait_until(&logs, what, || {
            decided = followed.decide(data_port, &token).ok();
            decided.is_some()
        });
        let id = decided.expect("decided");
        hosts::wait_until(&logs, "it at the Control Plane it follows", || {
            followed.arrived(&id)
        });
    };
    shipped("a decision of the space");
    hosts::wait_until(&logs, "it acknowledged", || acknowledged() >= 1);
    let before = acknowledged();

    let volume = ["--volume".to_owned(), second.display().to_string()];
    let backup = AtWork::prepare(&followed.cli, operations, &second, volume);
    shipped("a decision inside the barrier");
    hosts::wait_until(&logs, "it acknowledged", || acknowledged() > before);
    drop(member);

    // What the Host holds of the Authority Plane, written again when that publishes anew, names whom
    // it trusts: a difference, and none of the space's.
    let of_the_space = |told: &serde_json::Value| -> Vec<String> {
        let differences = listed(told, "differences").into_iter();
        differences
            .filter(|path| !path.starts_with("host/authority/keys.json:"))
            .map(str::to_owned)
            .collect()
    };
    let told = backup.verify();
    assert_eq!(of_the_space(&told), Vec::<String>::new(), "{told:#}");
    let refreshed = listed(&told, "refreshed");
    for named in ["/STATE", "/subscriptions/"] {
        let spooled = |path: &&&str| path.contains("/producer/") && path.contains(named);
        assert!(
            refreshed.iter().any(|path| spooled(&path)),
            "{named}: {told:#}"
        );
    }
    let sealed = |path: &&str| path.contains("/producer/") && path.ends_with(".jws");
    let started = listed(&told, "started");
    let batch = started.into_iter().find(sealed).expect("a batch sealed");

    let batch = second.join(batch);
    let run = batch.parent().expect("its run");
    let spool = run.ancestors().nth(2).expect("its stream");
    let subscription = std::fs::read_dir(spool.join("subscriptions"))
        .expect("the subscriptions")
        .flatten()
        .next()
        .expect("one")
        .path();
    let state = spool.join("STATE");
    for (what, at, bytes) in [
        ("a STATE that does not decode", &state, Some("no view")),
        ("no STATE", &state, None),
        ("a subscription that does not", &subscription, Some("no")),
        ("no subscription", &subscription, None),
        ("a collection since", &run.join("PRUNED"), Some("through")),
        ("a carry since", &spool.join("CARRY"), Some("a run")),
    ] {
        let held = std::fs::read(at).ok();
        let changed = |bytes: Option<&[u8]>| match bytes {
            Some(bytes) => std::fs::write(at, bytes).expect("written"),
            None => std::fs::remove_file(at).expect("removed"),
        };
        changed(bytes.map(str::as_bytes));
        let told = backup.verify();
        assert_eq!(of_the_space(&told).len(), 1, "{what}: {told:#}");
        changed(held.as_deref());
    }
    let told = backup.verify();
    assert_eq!(
        of_the_space(&told),
        Vec::<String>::new(),
        "each change undone: {told:#}"
    );
}
