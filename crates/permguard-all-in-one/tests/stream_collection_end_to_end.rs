// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a collection of a Data Plane's stream leaves, end to end, on a Host of its own Control Plane
//! and a Data Plane that follows another: what an ended membership left outlives a collection, and
//! reaches the Control Plane the Data Plane follows.

#![cfg(unix)]
#![allow(clippy::expect_used)]

mod clusters;
mod support;

use clusters::followed::{Followed, LOCAL};
use clusters::{BILLING, BILLING_DP, PAYMENTS, developer_toward, keeping_decisions};
use support::hosts::{self, Scratch};

/// A Host running a Control Plane of its own and a Data Plane that follows another: every record
/// is offered to both, and the one on the same Host, which holds no such ledger, is done with it
/// first. The membership it ships under is revoked with decisions its Control Plane never had, and
/// none can take its place yet. The Host restarts, and its collection deletes none of them, nor
/// those recorded since: once a membership is given again, each reaches the Control Plane the
/// space follows.
#[test]
fn a_collection_keeps_what_an_ended_membership_left_on_a_host_of_both_planes() {
    let scratch = Scratch::new("both-planes-carry");
    let followed = Followed::start(&scratch);
    let both = followed.second(&scratch, "both");
    hosts::issue_credential(&followed.first, &both, "payments", PAYMENTS);
    let (both_operations, data_port) = (hosts::free_port(), hosts::free_port());
    let (cli, operations) = (&followed.cli, followed.operations);
    let logs = [followed.first.as_path(), both.as_path()];
    std::fs::write(
        both.join("config.yml"),
        format!(
            "{}controlPlane:\n{}dataPlane:\n{}",
            hosts::host_config(
                both_operations,
                None,
                "[control, data]",
                &hosts::platform_reader(followed.platform)
            ),
            keeping_decisions("payments", hosts::free_port()),
            hosts::data_plane("billing-dp-01", data_port, followed.peer, BILLING),
        ),
    )
    .expect("written");
    let running = hosts::start(&both);

    let token = developer_toward(&followed.first, followed.authority, BILLING_DP);
    let decide = || followed.decide(data_port, &token);
    let arrived = |id: &str| followed.arrived(id);
    let acknowledged = || followed.acknowledged(both_operations);
    let mut shipped = None;
    hosts::wait_until(&logs, "a decision of the space", || {
        shipped = decide().ok();
        shipped.is_some()
    });
    let shipped = shipped.expect("decided");
    hosts::wait_until(&logs, "the decision at both Control Planes", || {
        arrived(&shipped)
            && acknowledged()
                .iter()
                .filter(|(_, acked)| *acked > 0)
                .count()
                == 2
    });
    let left = acknowledged()
        .into_iter()
        .map(|(membership, _)| membership)
        .find(|membership| membership != LOCAL)
        .expect("the membership it ships under");

    // No other membership until the grants are given back, then the revocation, deciding all along.
    let members = |args: &[&str]| {
        let mut line = vec!["host", "members", "--space", BILLING];
        line.extend_from_slice(args);
        let answered = cli.host(operations, &line);
        assert_eq!(answered.status, 0, "{args:?}: {}", answered.said);
        answered.report
    };
    let turn = |step: &str| {
        for grant in &followed.grants {
            let view = members(&["grants", "get", grant]);
            let revision = view["grant"]["revision"]
                .as_u64()
                .or_else(|| view["revision"].as_u64())
                .expect("its revision")
                .to_string();
            members(&["grants", step, grant, "--expected-revision", &revision]);
        }
    };
    turn("suspend");
    let plan = scratch.0.join("revoke.json");
    let plan = plan.to_str().expect("UTF-8");
    members(&["revoke", "plan", &left, "--reason", "ended", "--out", plan]);
    let ended = std::sync::atomic::AtomicBool::new(false);
    let answered = std::thread::scope(|scope| {
        let deciding = scope.spawn(|| {
            let mut answered = Vec::new();
            while !ended.load(std::sync::atomic::Ordering::SeqCst) {
                answered.extend(decide().ok());
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
            answered
        });
        members(&["revoke", "run", &left, "--confirm-file", plan]);
        hosts::wait_until(&logs, "the end of the membership on the member", || {
            acknowledged()
                .iter()
                .all(|(membership, _)| membership == LOCAL)
        });
        ended.store(true, std::sync::atomic::Ordering::SeqCst);
        deciding.join().expect("decided")
    });
    let last = answered.last().expect("decided before the revocation");
    assert!(!arrived(last), "recorded, and never shipped");
    let recorded = 1 + answered.len() as u64;
    hosts::wait_until(&logs, "the local task done with every one", || {
        acknowledged().iter().map(|(_, acked)| acked).sum::<u64>() >= recorded
    });

    // A start collects at once: what both had goes, what one alone never had stays.
    running.stop();
    let _running = hosts::start(&both);
    hosts::wait_until(&logs, "a collection", || {
        hosts::logged(&both).contains("host.stream.pruned")
    });
    turn("resume");
    for id in answered.iter().rev() {
        hosts::wait_until(
            &logs,
            "each decision at the Control Plane it follows",
            || arrived(id),
        );
    }
    assert!(
        !hosts::logged(&both).contains("host.stream.run_unshipped"),
        "nothing was lost"
    );
}

/// A Data Plane server that comes to run a Control Plane too, its stream already without the first
/// records: the Control Plane it follows had acknowledged them, and a start deleted them. The task
/// toward its own Control Plane reads the stream from what is left and goes on with it, in place of
/// asking for the first record for ever, and every decision still reaches the Control Plane the
/// space follows.
#[test]
fn a_data_plane_server_that_gains_a_control_plane_reads_its_stream_from_what_is_left() {
    let scratch = Scratch::new("gains-control");
    let followed = Followed::start(&scratch);
    let second = followed.second(&scratch, "second");
    hosts::issue_credential(&followed.first, &second, "payments", PAYMENTS);
    let (operations, data_port) = (hosts::free_port(), hosts::free_port());
    let logs = [followed.first.as_path(), second.as_path()];
    let config = |control: bool| {
        format!(
            "{}{}dataPlane:\n{}",
            hosts::host_config(
                operations,
                None,
                if control { "[control, data]" } else { "[data]" },
                &hosts::platform_reader(followed.platform)
            ),
            if control {
                format!(
                    "controlPlane:\n{}",
                    keeping_decisions("payments", hosts::free_port())
                )
            } else {
                String::new()
            },
            hosts::data_plane("billing-dp-01", data_port, followed.peer, BILLING),
        )
    };
    std::fs::write(second.join("config.yml"), config(false)).expect("written");
    let running = hosts::start(&second);

    let token = developer_toward(&followed.first, followed.authority, BILLING_DP);
    let decide = |what: &str| {
        let mut decided = None;
        hosts::wait_until(&logs, what, || {
            decided = followed.decide(data_port, &token).ok();
            decided.is_some()
        });
        decided.expect("decided")
    };
    let acknowledged = |local: bool| -> u64 {
        followed
            .acknowledged(operations)
            .iter()
            .filter(|(membership, _)| (membership == LOCAL) == local)
            .map(|(_, acked)| acked)
            .sum()
    };
    for _ in 0..3 {
        let id = decide("a decision of the space");
        hosts::wait_until(&logs, "it at the Control Plane it follows", || {
            followed.arrived(&id)
        });
    }
    hosts::wait_until(&logs, "the three acknowledged", || acknowledged(false) >= 3);

    // A start collects at once what the one membership of the stream has.
    running.stop();
    let running = hosts::start(&second);
    hosts::wait_until(&logs, "a collection", || {
        hosts::logged(&second).contains("host.stream.pruned")
    });
    let kept = decide("a decision after the collection");
    running.stop();

    std::fs::write(second.join("config.yml"), config(true)).expect("written");
    let _running = hosts::start(&second);
    let later = decide("a decision beside its own Control Plane");
    for id in [&kept, &later] {
        hosts::wait_until(&logs, "each at the Control Plane it follows", || {
            followed.arrived(id)
        });
    }
    hosts::wait_until(&logs, "the local task done with every record", || {
        let theirs = acknowledged(false);
        theirs >= 2 && acknowledged(true) >= theirs
    });
    let logged = hosts::logged(&second);
    assert!(
        logged.contains("host.stream.run_started_late"),
        "it started past what was deleted"
    );
    assert!(
        !logged.contains("host.stream.run_unshipped"),
        "nothing was lost"
    );
}
