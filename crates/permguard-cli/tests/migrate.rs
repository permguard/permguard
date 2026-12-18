// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard migrate` in a first setup (`req1-iam-community.md` A structural change, S-001):
//! nothing of before is read and no layout is converted, so the format migrations are no
//! commands; `migrate import`, which moves a volume into the `postgresql-s3` backend, is the one
//! that stays (its runs are `tests/restore.rs` and the lab's import variant).

#![allow(clippy::expect_used)]

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    let dir = std::env::temp_dir().join(format!(
        "permguard-cli-migrate-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let output = Command::new(env!("CARGO_BIN_EXE_permguard"))
        .arg("-w")
        .arg(&dir)
        .args(args)
        .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary runs");
    let _ = std::fs::remove_dir_all(&dir);
    output
}

/// S-001: `migrate plan`, `run`, `status`, `rollback`, and the server binary's lifecycle words
/// `recover` and `finalize`, are commands this build does not have: a usage error, exit 64, the
/// volume never opened; `migrate --help` lists `import` alone.
#[test]
fn s_001_the_format_migrations_are_no_command() {
    for what in ["plan", "run", "status", "rollback", "recover", "finalize"] {
        let refused = run(&["migrate", what, "--volume", "/nonexistent/volume"]);
        let said = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(64), "{what}: {said}");
        assert!(
            said.contains(&format!("unrecognized subcommand '{what}'")),
            "{what}: {said}"
        );
    }
    let help = run(&["migrate", "--help"]);
    assert!(help.status.success());
    let help = String::from_utf8_lossy(&help.stdout);
    let commands: Vec<&str> = help
        .lines()
        .skip_while(|line| !line.starts_with("Commands:"))
        .skip(1)
        .take_while(|line| line.starts_with("  "))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert_eq!(commands, ["import", "help"], "{help}");
}
