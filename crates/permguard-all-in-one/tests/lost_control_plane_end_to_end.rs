// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A replica of a Control Plane lost past its last backup, end to end (SEC-038): it went on mirroring
//! from the lost one, and is not excluded as `expired` from the one restored in its place while it
//! still decides, on a volume and on `postgresql-s3`.

#![cfg(unix)]
#![allow(clippy::expect_used)]

mod clusters;
mod support;

use clusters::followed::Followed;
use clusters::kept::{Kept, OnAVolume, followed_in_tables};
use clusters::{BILLING, BILLING_DP, decided, developer_toward};
use support::hosts::{self, Scratch};

/// The test an offline command line runs in ([`hosts::offline_entry`]).
const OFFLINE: &str = "an_offline_command_line_in_a_process_of_its_own";

#[test]
fn an_offline_command_line_in_a_process_of_its_own() {
    hosts::offline_entry();
}

/// A replica is excluded as `expired` only once what the lost Control Plane was told of it has passed
/// too (D-058): the server `followed` is restored from a snapshot an hour old while the Data Plane that
/// follows it, which went on mirroring from it past the snapshot, cannot reach the restored one. Its
/// round of the snapshot is long past its `expire_after`, and it still decides: the barrier counts
/// from when the restored Control Plane was let serve, on every start since.
fn a_replica_of_a_lost_control_plane_is_not_excluded_while_it_may_serve<K: Kept>(
    scratch: &Scratch,
    followed: Followed,
    kept: &K,
) {
    const EXPIRE_AFTER: u64 = 600;
    let second = followed.second(scratch, "second");
    let Followed {
        running,
        cli,
        first,
        platform,
        authority,
        billing,
        peer,
        zone,
        ledger,
        ..
    } = followed;
    let data_port = hosts::free_port();
    let logs = [first.as_path(), second.as_path()];
    std::fs::write(
        second.join("config.yml"),
        format!(
            "{}dataPlane:\n{}",
            hosts::host_config(
                hosts::free_port(),
                None,
                "[data]",
                &hosts::platform_reader(platform)
            ),
            hosts::data_plane("billing-dp-01", data_port, peer, BILLING)
                .replace("interval: 1s", "interval: 1s, expire_after: 10m"),
        ),
    )
    .expect("written");
    let _replica = hosts::start(&second);
    // With a token of its own each time: a restore revokes every key of the tokens before it.
    let decides = || {
        let token = developer_toward(&first, authority, BILLING_DP);
        hosts::wait_until(&logs, "a decision of the replica", || {
            decided(&first, data_port, &token, &zone, &ledger).is_ok()
        });
    };
    decides();
    hosts::wait_until(&logs, "a round kept", || kept.round().is_some());

    running.stop();
    let snapshot = kept.take();
    let at = kept.round().expect("its round")["at"].clone();
    let lost = hosts::start(&first);
    hosts::wait_until(&logs, "a round past the snapshot", || {
        kept.round().is_some_and(|round| round["at"] != at)
    });
    lost.stop();

    kept.put_back(snapshot);
    let mut round = kept.round().expect("the round of the snapshot");
    assert_eq!(round["expire_after"], EXPIRE_AFTER);
    round["at"] = (round["at"].as_u64().expect("a time") - 3600).into();
    let [host_id, replica] = ["host_id", "plane_id"].map(|name| round[name].as_str().expect("one"));
    kept.keep_round(host_id, replica, Some(&round.to_string()));
    // The restored server answers at another address, where the replica does not look.
    let config = std::fs::read_to_string(first.join("config.yml")).expect("its configuration");
    let moved = config.replace(
        &format!("peer:\n  addr: 127.0.0.1:{peer}"),
        &format!("peer:\n  addr: 127.0.0.1:{}", hosts::free_port()),
    );
    assert_ne!(moved, config);
    std::fs::write(first.join("config.yml"), moved).expect("written");
    let plan = first.join("restore.plan").display().to_string();
    let offline = |args: &[&str]| {
        let [flag, at] = kept.snapshot();
        let config = first.join("config.yml").display().to_string();
        let mut line = args.to_vec();
        line.extend([flag.as_str(), at.as_str()]);
        if flag != "--server-config" {
            line.extend(["--server-config", &config]);
        }
        hosts::offline_report(OFFLINE, &first, &line)
    };
    offline(&[
        "restore",
        "plan",
        "--mode",
        "dr",
        "--reason",
        "the server is lost",
        "--out",
        &plan,
    ]);
    offline(&["restore", "run", "--mode", "dr", "--confirm-file", &plan]);
    let before = permguard_core::time::unix_now();
    offline(&[
        "restore",
        "reconcile",
        "--accept-risk",
        "no Audit Plane in this test",
        "--operator",
        "mario",
    ]);
    let after = permguard_core::time::unix_now();

    let exclude = || {
        let answered = cli.toward(
            BILLING,
            billing,
            &[
                "tenants",
                "fence",
                "exclude",
                "platform",
                "--data-plane",
                BILLING_DP,
                "--barrier",
                "expired",
            ],
        );
        decides();
        assert_ne!(answered.status, 0, "excluded while it decides");
        assert_eq!(answered.code, "barrier_unmet", "{}", answered.said);
        answered.said
    };
    let restored = hosts::start(&first);
    hosts::wait_until(&logs, "the tenant fenced", || {
        let line = ["tenants", "fence", "platform", "--state", "deleting"];
        cli.toward(BILLING, billing, &line).status == 0
    });
    let said = exclude();
    let holds_from = said
        .rsplit("only after ")
        .next()
        .and_then(|rest| rest.split_once('Z'))
        .map(|(at, _)| format!("{at}Z"))
        .expect("when it holds");
    // `time.max_clock_skew` is 30 seconds unset.
    assert!(
        (before..=after).any(|settled| {
            let at = i64::try_from(settled + EXPIRE_AFTER + 30).expect("a time");
            permguard_core::time::to_rfc3339(at) == holds_from
        }),
        "{said}"
    );
    restored.stop();

    // A later start moves nothing.
    let _again = hosts::start(&first);
    hosts::wait_until(&logs, "the Control Plane again", || {
        let line = ["tenants", "fence", "status", "platform"];
        cli.toward(BILLING, billing, &line).status == 0
    });
    assert!(exclude().contains(&holds_from), "{holds_from}");
}

/// D-058 on a volume (SEC-038).
#[test]
fn sec_038_a_replica_of_a_lost_control_plane_is_not_excluded_while_it_may_serve() {
    let scratch = Scratch::new("restored-rounds");
    let followed = Followed::start(&scratch);
    let kept = OnAVolume(followed.first.clone());
    a_replica_of_a_lost_control_plane_is_not_excluded_while_it_may_serve(&scratch, followed, &kept);
}

/// D-058 on `postgresql-s3` (SEC-038).
#[test]
fn sec_038_a_replica_of_a_lost_control_plane_is_not_excluded_on_postgresql_and_s3() {
    let scratch = Scratch::new("restored-rounds-shared");
    let test = "sec_038_a_replica_of_a_lost_control_plane_is_not_excluded_on_postgresql_and_s3";
    let Some((followed, kept, _schema)) = followed_in_tables(&scratch, test) else {
        return;
    };
    a_replica_of_a_lost_control_plane_is_not_excluded_while_it_may_serve(&scratch, followed, &kept);
}
