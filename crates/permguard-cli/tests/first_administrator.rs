// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The first administrator comes from `authority bootstrap`, offline, with a certificate, and a
//! lost one the same way (`req1-iam-community.md` Configure, Manage identities and permissions;
//! SEC-061): Permguard keeps no secret of any identity, so no command makes, recovers or prints a
//! credential, and no setting or variable names an access key (D33, D-289, D-328).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::process::{Command, Output};

fn permguard(args: &[&str], environment: &[(&str, &str)]) -> Output {
    let dir = std::env::temp_dir().join(format!(
        "permguard-cli-first-admin-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory");
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    let output = command
        .arg("-w")
        .arg(&dir)
        .args(args)
        .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
        .env("NO_COLOR", "1")
        .envs(environment.iter().copied())
        .output()
        .expect("the binary runs");
    let _ = std::fs::remove_dir_all(&dir);
    output
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// No command makes or recovers a credential: `authority admin-key` and `authority keys` are no
/// commands, refused before anything is read, and `bootstrap` is the way back.
#[test]
fn no_command_makes_or_recovers_a_credential() {
    for args in [
        &["authority", "admin-key", "--secret-out", "admin.key"][..],
        &[
            "authority",
            "keys",
            "list",
            "billing",
            "--tenant",
            "application",
        ][..],
    ] {
        let refused = permguard(args, &[]);
        assert!(!refused.status.success(), "{args:?}");
        assert!(
            stderr(&refused).contains("unrecognized subcommand"),
            "{args:?}: {}",
            stderr(&refused)
        );
    }
}

/// No flag, setting or variable names an access key or a secret key file: the flags are unknown,
/// and the settings are no keys of the configuration.
#[test]
fn no_flag_or_setting_names_an_access_key() {
    for flag in ["--access-key", "--secret-key-file"] {
        let refused = permguard(&[flag, "x", "config", "list"], &[]);
        assert!(!refused.status.success(), "{flag}");
        assert!(
            stderr(&refused).contains("unexpected argument"),
            "{flag}: {}",
            stderr(&refused)
        );
    }
    for key in ["auth.client.access_key", "auth.client.secret_file"] {
        let refused = permguard(&["config", "get", key], &[]);
        assert!(!refused.status.success(), "{key}");
    }
}

/// The management of before is no command (`req1-iam-community.md` CLI, D7, D33): the first
/// administrator is `authority bootstrap --file`, the Identity Sources `authority
/// identity-sources`, the identities and their permissions `authority identities`, the catalogue
/// `authority permissions`; each removed form is refused before anything is read.
#[test]
fn no_command_of_the_management_of_before_remains() {
    for args in [
        &[
            "authority",
            "rights",
            "bootstrap",
            "--volume",
            "volume",
            "--identifier",
            "x",
        ][..],
        &["authority", "rights", "set", "x", "--resource", "y"],
        &["authority", "attestations", "list"],
        &["authority", "service-accounts", "list"],
        &["authority", "roles", "list"],
    ] {
        let refused = permguard(args, &[]);
        assert_eq!(refused.status.code(), Some(64), "{args:?}");
        assert!(
            stderr(&refused).contains("unrecognized subcommand"),
            "{args:?}: {}",
            stderr(&refused)
        );
    }
}
