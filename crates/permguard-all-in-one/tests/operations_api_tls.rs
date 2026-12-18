// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's Operations API on plain TLS, and the streams of each space, end to end on a
//! development Host (`req1-iam-community.md` Configuration and runtime state, Bootstrap and
//! recovery; Who can use mTLS; Host Space Capabilities, Streams; Files on the volume).
//!
//! The all-in-one runs the Platform, Authority, Control and Data Planes, its Operations API on
//! plain TLS, which asks a client certificate without requiring one (D-615), and its key sets on,
//! so the Host composes its stream engine. The development administrator's certificate is
//! committed offline as the Host's recovery principal (`host grants bootstrap`), the server
//! stopped, as an operator does. Then:
//!
//! 1. the recovery principal reads the Host's streams through the CLI with its certificate, over
//!    REST and over gRPC, and a caller showing no certificate or another certificate is refused
//!    the same read, an access key before anything is sent;
//! 2. each space keeps its own streams: the Data Plane's decision log and event journal are
//!    produced in its space alone and shipped by its own tasks; each Plane's consumers are in its
//!    own space; nothing of a stream is at the Host's root or in another space.

#![allow(clippy::expect_used)]

mod support;

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use permguard_core::identifier::Kind;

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
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .expect("its address")
        .port()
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

impl Running {
    /// Asked to stop as an orchestrator asks, SIGTERM, then waited for: the volume is released.
    #[cfg(unix)]
    fn stop(mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            if let Ok(Some(_)) = self.0.try_wait() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The ports the test reaches.
#[derive(Clone, Copy)]
struct Ports {
    platform: u16,
    authority: u16,
    operations: u16,
}

/// The Platform, Authority, Control and Data Planes, the key sets on, and the Operations API on
/// plain TLS: no `client_auth`, so a client certificate is asked, never required.
fn configure(dir: &Path) -> Ports {
    let ports = Ports {
        platform: free_port(),
        authority: free_port(),
        operations: free_port(),
    };
    let public = |port: u16, cert: &str, client_auth: &str| {
        let tls = format!(
            "tls: {{ cert: tls/{cert}.pem, key: tls/{cert}.key, client_auth: {client_auth} }}"
        );
        format!(
            "http: {{ enabled: true, addr: 127.0.0.1:{port}, \
             public_url: \"https://localhost:{port}\", {tls} }}\n    \
             grpc: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}"
        )
    };
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{host}\n\
             admin:\n  addr: 127.0.0.1:{operations}\n  \
             tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
             public:\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
             runtime:\n  planes: [platform, authority, control, data]\n\
             {platform}\
             authorityPlane:\n  public:\n    {authority}\n\
             operations:\n\
             \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
             \x20 secrets: {{ provider: directory }}\n\
             \x20 audit: {{ pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"v1\" }} }}\n\
             controlPlane:\n  public:\n    {control}\n\
             dataPlane:\n  public:\n    {data}\n",
            host = free_port(),
            operations = ports.operations,
            platform = support::platform(
                ports.platform,
                &format!("https://localhost:{}", ports.authority), &support::SHARED
            ),
            authority = public(ports.authority, "authority-plane", "none"),
            control = public(free_port(), "server", "attestation"),
            data = public(free_port(), "server", "attestation"),
        ),
    )
    .expect("the config writes");
    ports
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
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut buffer = [0u8; 4096];
    while std::time::Instant::now() < deadline && !seen.contains("server.started") {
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
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    running
}

/// The SHA-256 of the certificate in the PEM file `pem`, in DER, as lower-case hex.
fn fingerprint(pem: &Path) -> String {
    use base64::Engine as _;
    let text = std::fs::read_to_string(pem).expect("the certificate reads");
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .expect("PEM is base64");
    ring::digest::digest(&ring::digest::SHA256, &der)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The test the offline command line runs in, when this test binary is started for it.
const OFFLINE_CLI: &str = "an_offline_command_line_in_a_process_of_its_own";
/// The command line it runs, as a JSON array.
const OFFLINE_LINE: &str = "OPERATIONS_API_TLS_OFFLINE_LINE";

/// Runs the command line `OFFLINE_LINE` names and exits with its status; nothing when it names
/// none.
#[test]
fn an_offline_command_line_in_a_process_of_its_own() {
    let Ok(line) = std::env::var(OFFLINE_LINE) else {
        return;
    };
    let line: Vec<String> = serde_json::from_str(&line).expect("a command line");
    let captured = permguard_cli::shell::run_captured(line, false);
    eprint!("{}", String::from_utf8_lossy(&captured.stderr));
    std::process::exit(i32::from(captured.status));
}

/// The development volume at `dir`, provisioned by a first start and stopped as an orchestrator
/// stops it, the administrator's certificate committed offline as the Host's recovery principal: in
/// a process of its own, since an offline command claims the volume and its claim ends with its
/// process. Answers the runtime started again.
#[cfg(unix)]
fn deployed(dir: &Path) -> (Ports, Running) {
    let ports = configure(dir);
    start(dir).stop();
    let bootstrapped = Command::new(std::env::current_exe().expect("this test binary"))
        .args([OFFLINE_CLI, "--exact", "--nocapture"])
        .env(
            OFFLINE_LINE,
            serde_json::json!([
                "permguard",
                "host",
                "grants",
                "bootstrap",
                "--volume",
                dir.display().to_string(),
                "--fingerprint",
                fingerprint(&dir.join("tls/administrator.pem")),
            ])
            .to_string(),
        )
        .output()
        .expect("the offline command runs");
    assert!(
        bootstrapped.status.success(),
        "{}",
        String::from_utf8_lossy(&bootstrapped.stderr)
    );
    (ports, start(dir))
}

/// Who calls the Operations API.
enum Caller {
    /// The holder of the development certificate `tls/<stem>.pem`, its key proved.
    Certificate(&'static str),
    /// The Authority Plane's built-in `admin` access key, as its first start wrote it.
    AccessKey,
    /// Nobody shows a credential.
    Nobody,
}

/// What one command line answered.
struct Answered {
    status: u8,
    report: serde_json::Value,
    code: String,
    said: String,
}

/// Runs the CLI with `args` as `caller`, finding the Authority Plane through the Platform Plane,
/// under `-o json`.
fn cli(dir: &Path, ports: Ports, caller: &Caller, args: &[&str]) -> Answered {
    let tls = dir.join("tls");
    let path = |name: &str| tls.join(name).display().to_string();
    let platform = format!("https://localhost:{}", ports.platform);
    let config = dir.join("cli/config.yml").display().to_string();
    let mut line: Vec<String> = [
        "permguard",
        "--config",
        &config,
        "-o",
        "json",
        "--tls-ca-file",
        &path("ca.pem"),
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
    match caller {
        Caller::Certificate(stem) => line.extend([
            "--tls-cert-file".to_owned(),
            path(&format!("{stem}.pem")),
            "--tls-key-file".to_owned(),
            path(&format!("{stem}.key")),
        ]),
        Caller::AccessKey => line.extend([
            "--secret-key-file".to_owned(),
            permguard_host::spaces::state_at(dir, Kind::AuthorityPlane)
                .expect("the space registry")
                .expect("the Authority Plane's space")
                .join("admin.key")
                .display()
                .to_string(),
        ]),
        Caller::Nobody => {}
    }
    line.extend(args.iter().map(|arg| (*arg).to_owned()));
    let captured = permguard_cli::shell::run_captured(line, false);
    let said = String::from_utf8_lossy(&captured.stderr).into_owned();
    Answered {
        status: captured.status,
        report: serde_json::from_slice(&captured.stdout).unwrap_or(serde_json::Value::Null),
        code: serde_json::from_str::<serde_json::Value>(&said)
            .ok()
            .and_then(|refusal| refusal["code"].as_str().map(str::to_owned))
            .unwrap_or_default(),
        said,
    }
}

/// The Host's streams, `host streams list` through the Operations API at `scheme`, as `caller`.
fn streams(dir: &Path, ports: Ports, scheme: &str, caller: &Caller) -> Answered {
    let host = format!("{scheme}://localhost:{}", ports.operations);
    cli(
        dir,
        ports,
        caller,
        &["--host-endpoint", &host, "host", "streams", "list"],
    )
}

/// A fresh scratch directory named after `tag`.
fn scratch(tag: &str) -> Scratch {
    let dir = std::env::temp_dir().join(format!("permguard-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    Scratch(dir)
}

/// The recovery principal `host grants bootstrap` commits acts on an Operations API that runs
/// plain TLS, proving its certificate's key in the handshake (`req1-iam-community.md`
/// Configuration and runtime state, Bootstrap and recovery; Who can use mTLS; D-615), over REST
/// and over gRPC; a caller with no certificate, or with a certificate no commitment names, is refused
/// what the principal may do; an access key, which shows no certificate and whose token is asked for
/// a destination the read does not name, is refused before anything is sent.
#[cfg(unix)]
#[test]
fn the_recovery_principal_acts_over_plain_tls_with_its_certificate_and_no_other_caller_does() {
    let scratch = scratch("operations-tls-recovery");
    let dir = scratch.0.as_path();
    let (ports, _running) = deployed(dir);
    for scheme in ["https", "grpcs"] {
        let read = streams(dir, ports, scheme, &Caller::Certificate("administrator"));
        assert_eq!(read.status, 0, "{scheme}: {}", read.said);
        assert!(
            read.report["streams"]
                .as_array()
                .is_some_and(|listed| !listed.is_empty()),
            "{scheme}: the Host's streams: {}",
            read.report
        );
        for (who, caller, code) in [
            ("no certificate", Caller::Nobody, "unauthenticated"),
            (
                "a certificate no commitment names",
                Caller::Certificate("developer"),
                "unauthenticated",
            ),
            // An access key asks its token for a destination, and this read names none: refused
            // before anything is sent, no token of another destination reaching the Host (G-5).
            ("an access key", Caller::AccessKey, "usage"),
        ] {
            let refused = streams(dir, ports, scheme, &caller);
            assert_ne!(refused.status, 0, "{scheme}: {who}: {}", refused.report);
            assert_eq!(refused.code, code, "{scheme}: {who}: {}", refused.said);
            assert!(
                refused.report.is_null(),
                "{scheme}: {who}: nothing read: {}",
                refused.report
            );
        }
    }
}

/// Each space keeps its own streams (`req1-iam-community.md` Host Space Capabilities, Streams;
/// Files on the volume; Tenants on the volume, In flight): on a Host running a Control Plane beside
/// a Data Plane the stream engine produces the decision log and the event journal in the Data
/// Plane's space alone, shipped by its own tasks, and keeps each Plane's consumers in that Plane's
/// own space; nothing of a stream is at the Host's
/// root, and the Operations API reports the same, read by the recovery principal.
#[cfg(unix)]
#[test]
fn sec_018_each_space_keeps_its_own_streams_on_a_host_running_a_control_plane_beside_a_data_plane()
{
    let scratch = scratch("operations-tls-streams");
    let dir = scratch.0.as_path();
    let (ports, _running) = deployed(dir);
    let space = |kind| {
        permguard_host::spaces::space_at(dir, kind)
            .expect("the space registry reads")
            .unwrap_or_else(|| panic!("a space of kind {kind:?}"))
    };
    let (control, data) = (space(Kind::ControlPlane), space(Kind::DataPlane));
    let streams_of =
        |space: &permguard_host::spaces::Space| dir.join(space.directory()).join("streams");
    for stream in ["decisions/1", "events/1"] {
        // Produced in the Data Plane's space alone.
        assert!(
            streams_of(&data).join(stream).join("producer").is_dir(),
            "{stream}: the Data Plane's spool, in its space"
        );
        assert!(
            !streams_of(&control).join(stream).join("producer").exists(),
            "{stream}: no spool in the Control Plane's space"
        );
        // Each Plane's consumers in its own space: the runs the Control Plane receives, the
        // history the Data Plane imports.
        for consuming in [&control, &data] {
            assert!(
                streams_of(consuming).join(stream).join("consumer").is_dir(),
                "{stream}: {}'s consumer, in its own space",
                consuming.identifier()
            );
        }
    }
    // Nothing of a stream at the Host's root, nor in a space that neither produces nor consumes.
    let mut stray: Vec<PathBuf> = walk(&dir.join("host"))
        .into_iter()
        .filter(|path| path.file_name().is_some_and(|name| name == "streams"))
        .collect();
    for kind in [Kind::AuthorityPlane, Kind::PlatformPlane] {
        if let Ok(Some(other)) = permguard_host::spaces::space_at(dir, kind) {
            stray.extend(
                walk(&dir.join(other.directory()))
                    .into_iter()
                    .filter(|path| path.file_name().is_some_and(|name| name == "streams")),
            );
        }
    }
    assert!(stray.is_empty(), "streams outside their spaces: {stray:?}");

    // The Operations API, read by the recovery principal: one producer of each stream, shipped by
    // its own task, and one consumer of each in each consuming space.
    let read = streams(dir, ports, "https", &Caller::Certificate("administrator"));
    assert_eq!(read.status, 0, "{}", read.said);
    let listed = read.report["streams"].as_array().expect("the streams");
    let of = |role: &str| -> BTreeSet<(String, String)> {
        listed
            .iter()
            .filter(|stream| stream["role"] == role)
            .map(|stream| {
                (
                    stream["stream_type"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    stream["task"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    };
    let shipped = BTreeSet::from([
        ("decisions".to_owned(), "decisions.ship".to_owned()),
        ("events".to_owned(), "events.ship".to_owned()),
    ]);
    assert_eq!(of("producer"), shipped);
    assert_eq!(of("consumer"), shipped);
    let count = |role: &str| {
        listed
            .iter()
            .filter(|stream| stream["role"] == role)
            .count()
    };
    assert_eq!(
        (count("producer"), count("consumer")),
        (2, 4),
        "one producer of each stream, one consumer of each in each consuming space: {}",
        read.report
    );
}

/// Every path under `root`, depth first.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return found;
    };
    for entry in entries {
        let path = entry.expect("an entry").path();
        found.push(path.clone());
        if path.is_dir() {
            found.extend(walk(&path));
        }
    }
    found
}
