// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Attempts on a database that does not answer leave nothing behind, however many they are. The
//! one test of its binary: it counts what the process holds.

#![cfg(unix)]
#![allow(clippy::expect_used, clippy::panic)]

use std::time::Duration;

use permguard_postgres::testing::unanswering::{Answers, Server, within};
use permguard_postgres::{Database, Tls};

const ATTEMPTS: usize = 60;
const WAIT: Duration = Duration::from_millis(50);

/// The descriptors this process holds, sockets among them.
fn descriptors() -> usize {
    std::fs::read_dir("/dev/fd")
        .expect("the descriptors")
        .count()
}

/// The threads of this process.
fn threads() -> usize {
    if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
        return tasks.count();
    }
    let listed = std::process::Command::new("/bin/ps")
        .args(["-M", "-p", &std::process::id().to_string()])
        .output()
        .expect("the threads");
    String::from_utf8_lossy(&listed.stdout).lines().count() - 1
}

#[test]
fn attempts_on_a_database_that_does_not_answer_leave_no_thread_and_no_socket() {
    let server = Server::new(&[Answers::Nothing]);
    let attempt = |config| {
        let (refused, _) = within(Duration::from_secs(10), move || Database::connect(config));
        refused.expect_err("nothing answers");
    };
    // The first one, for what a process opens once.
    attempt(server.config(Tls::Disabled, WAIT));
    assert_eq!(server.left_open(), 0);
    let before = (threads(), descriptors());
    for _ in 0..ATTEMPTS {
        attempt(server.config(Tls::Disabled, WAIT));
    }
    assert_eq!((server.accepted(), server.left_open()), (ATTEMPTS + 1, 0));
    let after = (threads(), descriptors());
    assert!(
        after.0 <= before.0 + 2 && after.1 <= before.1 + 2,
        "{ATTEMPTS} attempts left threads and descriptors: {before:?} before, {after:?} after"
    );
}
