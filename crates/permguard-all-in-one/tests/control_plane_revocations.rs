// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Control Plane reads the Authority Plane's revocations under the development configuration
//! with no step of its own, and fails closed once it cannot (`req1-iam-community.md` Revocation:
//! `revocation.refresh`, `revocation.max_staleness`, "Past it, the Plane runs in degraded mode";
//! Identities and permissions: `…/platform/control-plane/`, every Control Plane of the platform, the
//! development configuration's `default` among them, toward `…/authority-plane`, `key-reporter@plane/authority`;
//! SEC-003, SEC-008; D-WP24a-6, D-WP88-1).
//!
//! The all-in-one runs the Platform, Authority, Control and Data Planes on a development volume,
//! reading the revocations every two seconds and degrading past forty, longer than a status list
//! the Authority Plane signs stands before it is signed again (its `ttl`, thirty). The development
//! Authority Plane gives every Control Plane its read at its first start:
//!
//! 1. past `revocation.max_staleness`, the Control Plane's pass has read every time;
//! 2. once an administrator takes that right away, the reads fail, and past
//!    `revocation.max_staleness` the Control Plane is degraded: its Host admits no enrollment and
//!    no lease of the memberships it coordinates.

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";
/// The identity of every Control Plane of the platform, the prefix `…/control-plane/` (D-019): the
/// one the development Authority Plane gives the read to, which applies to `…/control-plane/default`
/// the development configuration runs.
const CONTROL_PLANES: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/";
/// How often the revocations are read, and how long a coordinator may go without.
const REFRESH: Duration = Duration::from_secs(2);
const MAX_STALENESS: Duration = Duration::from_secs(40);

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-all-in-one"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
}

fn free_port() -> u16 {
    support::ports::free_port()
}

/// The scratch directory, the volume, removed at the end.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The runtime running on a scratch directory, stopped when dropped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A development configuration: the Planes a Control Plane reads its revocations through, the
/// Operations API its Host serves its memberships on, and the bounds of this test. Answers the
/// Platform Plane's port.
fn configure(dir: &Path) -> u16 {
    let (platform, authority) = (free_port(), free_port());
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{host}\n\
             admin:\n  addr: 127.0.0.1:{admin}\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
             runtime:\n  planes: [platform, authority, control, data]\n\
             {platform_sections}\
             revocation:\n  refresh: {refresh}s\n  max_staleness: {max_staleness}s\n\
             authorityPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{authority}, public_url: \"https://localhost:{authority}\", tls: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }} }}\n\
             controlPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{control} }}\n\
             dataPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{data} }}\n",
            host = free_port(),
            admin = free_port(),
            platform_sections =
                support::platform(platform, &format!("https://localhost:{authority}"), &support::SHARED),
            refresh = REFRESH.as_secs(),
            max_staleness = MAX_STALENESS.as_secs(),
            control = free_port(),
            data = free_port(),
        ),
    )
    .expect("the config writes");
    platform
}

/// Starts the runtime on `dir`, configured already, and waits until it serves.
fn start(dir: &Path) -> Running {
    let mut child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::fs::File::create(dir.join("stderr.log")).expect("a log"))
        .spawn()
        .expect("the runtime starts");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut seen = String::new();
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut buffer = [0u8; 4096];
    while Instant::now() < deadline && !seen.contains("server.started") {
        match stdout.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => seen.push_str(&String::from_utf8_lossy(&buffer[..read])),
        }
    }
    let running = Running(child);
    assert!(
        seen.contains("server.started"),
        "{seen}\n{}",
        std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default()
    );
    let log = dir.join("stdout.log");
    std::thread::spawn(move || {
        if let Ok(mut file) = std::fs::File::create(log) {
            let _ = std::io::copy(&mut stdout, &mut file);
        }
    });
    running
}

/// What the process logged.
fn logged(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("stdout.log")).unwrap_or_default()
}

/// The lines the Control Plane's pass logged with `event`.
fn control_plane_logged(dir: &Path, event: &str) -> usize {
    logged(dir)
        .lines()
        .filter(|line| line.contains(&format!("\"{event}\"")) && line.contains("\"control-plane\""))
        .count()
}

/// Runs the CLI with `args` as the development administrator, finding the Authority Plane through
/// the Platform Plane; a refusal fails the test.
fn cli(dir: &Path, platform: u16, args: &[&str]) -> serde_json::Value {
    let tls = dir.join("tls");
    let path = |name: &str| tls.join(name).display().to_string();
    let platform = format!("https://localhost:{platform}");
    let config = dir.join("cli/config.yml").display().to_string();
    let mut line: Vec<String> = [
        "permguard",
        "--config",
        &config,
        "-o",
        "json",
        "--tls-ca-file",
        &path("ca.pem"),
        "--credential-cert",
        &path("administrator.pem"),
        "--credential-key",
        &path("administrator.key"),
        "--platform-endpoint",
        &platform,
        "--platform-anchor",
        &path("ca.pem"),
        "--platform",
        support::PLATFORM_PLANE,
    ]
    .iter()
    .map(|arg| (*arg).to_owned())
    .collect();
    line.extend(args.iter().map(|arg| (*arg).to_owned()));
    let captured = permguard_cli::shell::run_captured(line, false);
    assert_eq!(
        captured.status,
        0,
        "{args:?}: {}",
        String::from_utf8_lossy(&captured.stderr)
    );
    serde_json::from_slice(&captured.stdout).unwrap_or(serde_json::Value::Null)
}

#[cfg(unix)]
#[test]
fn sec_008_a_control_plane_reads_its_revocations_under_the_development_configuration() {
    let dir = std::env::temp_dir().join(format!("permguard-cp-revocations-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    let platform = configure(&dir);
    let _running = start(&dir);

    // 1. Past `revocation.max_staleness`: every read went through, so the coordinator of the
    //    Control Plane's memberships never ran degraded.
    std::thread::sleep(MAX_STALENESS + REFRESH * 2);
    assert_eq!(
        control_plane_logged(&dir, "revocations.unread")
            + control_plane_logged(&dir, "revocations.degraded"),
        0,
        "the development Authority Plane gives the Control Plane its read:\n{}",
        logged(&dir)
    );

    // 2. The read taken away: the Control Plane's token toward the Authority Plane is revoked
    //    with it, and no new one is issued, so past `revocation.max_staleness` it fails closed.
    support::identities::detach(
        &|args| cli(&dir, platform, args),
        CONTROL_PLANES,
        AUTHORITY_PLANE,
        &[],
    );
    let deadline = Instant::now() + MAX_STALENESS * 2;
    while control_plane_logged(&dir, "revocations.degraded") == 0 {
        assert!(
            Instant::now() < deadline,
            "the Control Plane never degraded once it could not read:\n{}",
            logged(&dir)
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    assert!(
        control_plane_logged(&dir, "revocations.unread") > 0,
        "a failed read is retried before the bound:\n{}",
        logged(&dir)
    );
}
