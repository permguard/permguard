// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard migrate plan|run|status|rollback` (TC-3) on a stopped server's volume in a first
//! setup (`req1-iam-community.md` A structural change, S-001): no subsystem has a migration, since
//! nothing of before is read, so a plan for any of them is refused, saying why, before anything is
//! signed; `status` reads the layouts the server declared, and a forensic volume is never written.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const KEK: &str = "0123456789abcdef0123456789abcdef";
/// The backups' recovery key (TS-5).
const RECOVERY_KEY: &[u8] = b"the right recovery key";

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "permguard-cli-migrate-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    dir
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json(output: &Output) -> serde_json::Value {
    assert!(output.status.success(), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).expect("the JSON output parses")
}

/// Runs `claim` until the volume's lock is not reported held, for at most five seconds.
///
/// A child process another test thread spawns holds a copy of every descriptor of this process
/// between its fork and its exec — the volume's `LOCK` among them, close-on-exec or not — so a lock
/// this thread has just released can read as held by another process for that instant. Waited
/// out, and bounded: a lock really held elsewhere is still refused.
fn waiting_out_a_spawn<T>(
    mut claim: impl FnMut() -> Result<T, permguard_host::storage::StorageError>,
) -> Result<T, permguard_host::storage::StorageError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match claim() {
            Err(permguard_host::storage::StorageError::Held(_))
                if std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            claimed => return claimed,
        }
    }
}

/// A provisioned volume under a `file` custody, its rings given their first keys.
struct Volume {
    dir: PathBuf,
    volume: PathBuf,
    config: PathBuf,
}

impl Volume {
    fn new(name: &str, assurance: &str) -> Self {
        let dir = scratch(name);
        let volume = dir.join("volume");
        let secrets = dir.join("secrets");
        std::fs::create_dir_all(&secrets).expect("the secrets directory");
        std::fs::write(secrets.join("host-kek"), KEK).expect("the key-encryption key");
        // From `production` every restore resolves the backups' recovery key (TS-5).
        std::fs::write(secrets.join("recovery"), RECOVERY_KEY).expect("the recovery key");
        let config = dir.join("server.yml");
        std::fs::write(
            &config,
            format!(
                "public:\n  http: 0.0.0.0:5556\n{assurance}operations:\n  secrets:\n    \
                 provider: directory\n    directory: {}\n  keys:\n    custody: file\n    \
                 kek_ref: host-kek\n  backup:\n    recovery_key: recovery\n",
                secrets.display()
            ),
        )
        .expect("the configuration writes");
        let held = Self {
            dir,
            volume,
            config,
        };
        json(&held.run(&["host", "identity", "provision"]));
        held.first_start();
        held
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_permguard"))
            .arg("-w")
            .arg(&self.dir)
            .arg("-o")
            .arg("json")
            .args(args)
            .arg("--volume")
            .arg(&self.volume)
            .arg("--server-config")
            .arg(&self.config)
            .env("PERMGUARD_CONFIG", self.dir.join("cli-config.yml"))
            .env("NO_COLOR", "1")
            .output()
            .expect("the binary runs")
    }

    fn plan(&self, subsystem: &str, out: &Path) -> Output {
        self.run(&[
            "migrate",
            "plan",
            "--subsystem",
            subsystem,
            "--backup",
            "snap-2026-10-25",
            "--out",
            out.to_str().expect("utf-8"),
        ])
    }

    fn status(&self) -> Vec<String> {
        json(&self.run(&["migrate", "status"]))["lines"]
            .as_array()
            .expect("lines")
            .iter()
            .map(|line| line.as_str().expect("a line").to_owned())
            .collect()
    }

    /// What the server's first start does to every ring: its first key signs at once.
    fn first_start(&self) {
        use permguard_server::offline;
        let config =
            offline::config(env!("CARGO_PKG_VERSION"), Some(&self.config)).expect("the config");
        let held = waiting_out_a_spawn(|| {
            permguard_host::storage::volume::Volume::claim(
                &self.volume,
                permguard_core::assurance::AssuranceProfile::Development,
            )
        })
        .expect("the volume");
        let custodian = offline::custodian(&config, &held).expect("the custody");
        let host_id = permguard_host::identity::host_id_of(&held)
            .expect("read")
            .expect("provisioned");
        let time = std::sync::Arc::new(permguard_host::time::TimeGuard::system(
            config.time_max_clock_skew(),
        ));
        for ring in offline::rings(&config, &held, host_id, None, &custodian, time).expect("rings")
        {
            ring.maintain_now().expect("maintained");
        }
    }
}

impl Drop for Volume {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `req1-iam-community.md` A structural change (S-001): every subsystem a plan may name held a
/// store of before, the key rings, the JSON-lines audit chain, the Data Plane's decision spool and
/// its event journals, which a first setup does not read; a plan for any of them is refused, exit
/// 64, saying it has nothing to migrate, and no plan is written.
#[test]
fn s_001_every_subsystem_is_refused_at_plan() {
    let volume = Volume::new("gone", "");
    let plan = volume.dir.join("migrate.plan");
    for subsystem in ["keys", "audit", "decisions", "events"] {
        let refused = volume.plan(subsystem, &plan);
        assert_eq!(
            refused.status.code(),
            Some(64),
            "{subsystem}: {}",
            stderr(&refused)
        );
        assert!(
            stderr(&refused).contains("nothing to migrate")
                && stderr(&refused).contains("first setup"),
            "{subsystem}: {}",
            stderr(&refused)
        );
        assert!(!plan.exists(), "{subsystem}");
    }
    // Nothing of before is read: `--legacy` named where its data was, and is no flag any more.
    let refused = volume.run(&[
        "migrate",
        "plan",
        "--subsystem",
        "audit",
        "--backup",
        "snap-1",
        "--legacy",
        "operations/audit",
        "--out",
        plan.to_str().expect("utf-8"),
    ]);
    assert_eq!(refused.status.code(), Some(64), "{}", stderr(&refused));
    assert!(!plan.exists());
    // The layout the server declared at its first start is the target's own, read as it is.
    let status = volume.status();
    assert!(
        status
            .iter()
            .any(|line| line.starts_with("keys-host-operations: version 2")),
        "{status:?}"
    );
    assert!(
        !status.iter().any(|line| line.starts_with("audit-legacy")),
        "{status:?}"
    );
}

/// TC-3, after the review: a volume restored for forensics is never written: no migration is
/// rolled back on it.
#[test]
fn a_forensic_volume_is_never_migrated() {
    let volume = Volume::new("forensic", "");
    waiting_out_a_spawn(|| permguard_host::storage::volume::set_claim(&volume.volume, 9))
        .expect("claimed");
    let restore = volume.dir.join("restore.plan");
    json(&volume.run(&[
        "restore",
        "plan",
        "--mode",
        "forensic",
        "--reason",
        "an inquiry",
        "--out",
        restore.to_str().expect("utf-8"),
    ]));
    json(&volume.run(&[
        "restore",
        "run",
        "--mode",
        "forensic",
        "--confirm-file",
        restore.to_str().expect("utf-8"),
    ]));
    let refused = volume.run(&["migrate", "rollback", "--subsystem", "keys-host-operations"]);
    assert_eq!(refused.status.code(), Some(64), "{}", stderr(&refused));
    // A read still works.
    volume.status();
}
