// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Host whose Audit and Inventory Plane run in another process works with them on their Peer
//! API, and goes on while the Platform Plane is stopped (`req1-iam-community.md` Audit Plane,
//! Heartbeat; Inventory Plane, Endpoints, Heartbeat; Platform Plane, Unreachable; SEC-047,
//! ARCH-009).
//!
//! Three processes on one development authority: the Platform Plane alone; the shared Planes,
//! the Authority, Audit and Inventory Plane, their Peer API on a port of the test's own, which the
//! Platform Plane's document names as their `peer`; and a Host running a Control Plane, which
//! names only the Platform Plane. With the permissions of the specification's table attached, and nothing
//! done on the Control Plane's Host:
//!
//! 1. it enrolls at the Audit and Inventory Plane the record names, on their Peer API, and
//!    registers its own space and its Control Plane's at the Audit Plane;
//! 2. it ships its trails there and, with nothing new, sends heartbeats: the Audit Plane's last
//!    contact of it rises;
//! 3. it reports to the Inventory Plane: its `peer` and its Control Plane's `endpoint` are the
//!    `public_url`s they are configured with, the Operations API never named, and the reports
//!    and heartbeats of one boot rise in sequence;
//! 4. the Platform Plane stopped, it goes on shipping, sending heartbeats and reporting, its
//!    report saying the Platform Plane unreachable; restarted, it works again with the record it
//!    holds.

#![allow(clippy::expect_used)]

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use permguard_audit_plane::store::Store as _;
use permguard_core::identifier::Kind;
use permguard_inventory_plane::hosts::HostStore as _;

#[path = "support/identities.rs"]
mod identities;
#[path = "support/ports.rs"]
mod ports;

const PREFIX: &str = "permguard://cluster.local/global/local-region/platform";
const PLATFORM_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/platform-plane";
const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";
const AUDIT_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/audit-plane/default";
const INVENTORY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/inventory-plane/default";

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
    ports::free_port()
}

/// The scratch directory of the three volumes, removed at the end.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A process on a volume, stopped when dropped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The ports the three processes listen on.
#[derive(Clone, Copy)]
struct Ports {
    platform: u16,
    authority: u16,
    audit: u16,
    inventory: u16,
    shared_peer: u16,
    control: u16,
    control_peer: u16,
    control_admin: u16,
}

/// What every Host's configuration starts with: the Platform Plane it reads, every two seconds.
fn common(ports: Ports) -> String {
    format!(
        "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
         log:\n  level: info\n  format: json\n\
         platform:\n  url: https://localhost:{platform}\n  identifier: {PLATFORM_PLANE}\n  \
         anchor: tls/ca.pem\n  refresh: 2s\n\
         audit:\n  ship_interval: 2s\n\
         inventory:\n  report_interval: 2s\n\
         revocation:\n  refresh: 2s\n\
         operations:\n\
         \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
         \x20 secrets: {{ provider: directory }}\n",
        platform = ports.platform,
    )
}

fn write(dir: &Path, text: &str) {
    std::fs::create_dir_all(dir).expect("the volume");
    std::fs::write(dir.join("config.yml"), text).expect("the config writes");
}

/// The Platform Plane alone, naming the shared Planes at their Peer API.
fn configure_platform(dir: &Path, ports: Ports) {
    write(
        dir,
        &format!(
            "{common}host:\n  addr: 127.0.0.1:{host}\n\
             runtime:\n  planes: [platform]\n\
             platformPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{platform} }}\n  \
             authority:\n    identifier: {AUTHORITY_PLANE}\n    url: https://localhost:{authority}\n  \
             audit:\n    identifier: {AUDIT_PLANE}\n    peer: https://audit-plane.localhost:{peer}\n    \
             url: https://audit-plane.localhost:{audit}\n    history: []\n  \
             inventory:\n    identifier: {INVENTORY_PLANE}\n    peer: https://inventory-plane.localhost:{peer}\n    \
             url: https://localhost:{inventory}\n    history: []\n",
            common = common(ports),
            host = free_port(),
            platform = ports.platform,
            authority = ports.authority,
            audit = ports.audit,
            inventory = ports.inventory,
            peer = ports.shared_peer,
        ),
    );
}

/// The Authority, Audit and Inventory Plane, their Peer API on `shared_peer`.
fn configure_shared(dir: &Path, ports: Ports) {
    write(
        dir,
        &format!(
            "{common}host:\n  addr: 127.0.0.1:{host}\n\
             peer:\n  addr: 127.0.0.1:{peer}\n\
             runtime:\n  planes: [authority, audit, inventory]\n\
             authorityPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{authority}, public_url: \"https://localhost:{authority}\", tls: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }} }}\n\
             auditPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{audit}, tls: {{ cert: tls/audit-plane.pem, key: tls/audit-plane.key }} }}\n\
             inventoryPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{inventory} }}\n",
            common = common(ports),
            host = free_port(),
            peer = ports.shared_peer,
            authority = ports.authority,
            audit = ports.audit,
            inventory = ports.inventory,
        ),
    );
}

/// A Host running a Control Plane, its public listener and Peer API each with a `public_url`,
/// its configuration ending with `extra`.
fn configure_control(dir: &Path, ports: Ports, extra: &str) {
    write(
        dir,
        &format!(
            "{common}{extra}host:\n  addr: 127.0.0.1:{admin}\n\
             peer:\n  addr: 127.0.0.1:{peer}\n  public_url: https://cp-host.example:{peer}\n\
             runtime:\n  planes: [control]\n\
             controlPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{control}, public_url: \"https://cp.example:{control}\" }}\n",
            common = common(ports),
            admin = ports.control_admin,
            peer = ports.control_peer,
            control = ports.control,
        ),
    );
}

/// Starts the process on `dir`, configured already, and waits until it serves, and its Peer API
/// listens when `peer`.
fn start(dir: &Path, peer: bool) -> Running {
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
    let started = |seen: &str| {
        seen.contains("server.started") && (!peer || seen.contains("peer_api.listening"))
    };
    while Instant::now() < deadline && !started(&seen) {
        match stdout.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => seen.push_str(&String::from_utf8_lossy(&buffer[..read])),
        }
    }
    let running = Running(child);
    assert!(
        started(&seen),
        "{seen}\n{}",
        std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default()
    );
    let log = dir.join("stdout.log");
    std::thread::spawn(move || {
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
        {
            let _ = std::io::copy(&mut stdout, &mut file);
        }
    });
    running
}

/// Every process signs under one development authority: the first one's, copied to the others
/// before they first start.
fn share_authority(from: &Path, to: &Path) {
    std::fs::create_dir_all(to.join("tls")).expect("tls");
    for name in ["ca.pem", "ca.key", "ca.crl", "server.pem", "server.key"] {
        let source = from.join("tls").join(name);
        if source.exists() {
            std::fs::copy(&source, to.join("tls").join(name)).expect("copied");
        }
    }
}

fn logged(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("stdout.log")).unwrap_or_default()
}

/// The CLI as the development administrator, through the Platform Plane; a refusal fails the test.
fn cli(dir: &Path, ports: Ports, args: &[&str]) -> serde_json::Value {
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
        "--credential-cert",
        &path("administrator.pem"),
        "--credential-key",
        &path("administrator.key"),
        "--platform-endpoint",
        &platform,
        "--platform-anchor",
        &path("ca.pem"),
        "--platform",
        PLATFORM_PLANE,
    ]
    .iter()
    .map(|arg| (*arg).to_owned())
    .collect();
    line.extend(args.iter().map(|arg| (*arg).to_owned()));
    let captured = permguard_cli::shell::run_captured(line, false);
    assert_eq!(
        captured.status,
        0,
        "{args:?}: {}\n{}",
        String::from_utf8_lossy(&captured.stderr),
        logged(dir)
    );
    serde_json::from_slice(&captured.stdout).unwrap_or(serde_json::Value::Null)
}

/// The permissions of the specification's table the test needs.
fn attach_permissions(dir: &Path, ports: Ports) {
    let host_prefix = format!("{PREFIX}/host/");
    // Every Control Plane, each named, below the one prefix the bootstrap bundle records (D-019).
    let control_prefix = format!("{PREFIX}/control-plane/");
    for (identifier, resource, scope) in [
        (
            host_prefix.as_str(),
            AUDIT_PLANE,
            "host-member@plane/audit/*",
        ),
        (
            host_prefix.as_str(),
            INVENTORY_PLANE,
            "host-member@plane/inventory/*",
        ),
        (
            control_prefix.as_str(),
            AUDIT_PLANE,
            "audit-member@plane/audit/*",
        ),
        (
            control_prefix.as_str(),
            AUTHORITY_PLANE,
            "key-reporter@plane/authority",
        ),
        (AUTHORITY_PLANE, AUDIT_PLANE, "audit-member@plane/audit/*"),
        (INVENTORY_PLANE, AUDIT_PLANE, "audit-member@plane/audit/*"),
        (AUDIT_PLANE, AUTHORITY_PLANE, "key-reporter@plane/authority"),
        (
            INVENTORY_PLANE,
            AUTHORITY_PLANE,
            "key-reporter@plane/authority",
        ),
    ] {
        identities::attach(
            &|args| cli(dir, ports, args),
            identifier,
            resource,
            &[scope],
        );
    }
}

/// What the Inventory Plane on `dir` keeps of `host_id`, as JSON.
fn kept_report(dir: &Path, host_id: &str) -> Option<serde_json::Value> {
    let space = permguard_host::spaces::space_at(dir, Kind::InventoryPlane).ok()??;
    let data = permguard_host::spaces::state_dir(dir, &space).ok()?;
    let hosts = permguard_inventory_plane::hosts::files::FileHosts::new(&data).ok()?;
    let kept = hosts.get(host_id).ok()??;
    serde_json::to_value(kept).ok()
}

/// The Audit Plane on `dir`: the last contact of `host_id`, and whether it keeps a trail of it.
fn audit_contact(dir: &Path, host_id: &[u8; 16]) -> Option<(u64, bool)> {
    let space = permguard_host::spaces::space_at(dir, Kind::AuditPlane).ok()??;
    let data = permguard_host::spaces::state_dir(dir, &space).ok()?;
    let store = permguard_audit_plane::store::files::FileStore::open(
        data,
        permguard_host::storage::journal::Options::default(),
    )
    .ok()?;
    let contact = store.contact_of(host_id).ok()??;
    let trails = store
        .host_trails(host_id)
        .map(|trails| !trails.is_empty())
        .unwrap_or(false);
    Some((contact, trails))
}

/// Waits until `done` answers something, at most two minutes, failing with `what` and the logs.
fn wait_for<T>(dirs: &[&Path], what: &str, mut done: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(found) = done() {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "{what}, never seen:\n{}",
            dirs.iter()
                .map(|dir| logged(dir))
                .collect::<Vec<_>>()
                .join("\n----\n")
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(unix)]
#[test]
fn arch_009_sec_047_a_host_ships_and_reports_to_its_shared_planes_elsewhere_with_the_platform_plane_stopped()
 {
    let root = std::env::temp_dir().join(format!(
        "permguard-shared-planes-elsewhere-{}",
        std::process::id()
    ));
    let _scratch = Scratch(root.clone());
    let (platform_dir, shared_dir, control_dir) = (
        root.join("platform"),
        root.join("shared"),
        root.join("control"),
    );
    let ports = Ports {
        platform: free_port(),
        authority: free_port(),
        audit: free_port(),
        inventory: free_port(),
        shared_peer: free_port(),
        control: free_port(),
        control_peer: free_port(),
        control_admin: free_port(),
    };
    configure_platform(&platform_dir, ports);
    let platform = start(&platform_dir, false);
    share_authority(&platform_dir, &shared_dir);
    share_authority(&platform_dir, &control_dir);
    configure_shared(&shared_dir, ports);
    let _shared = start(&shared_dir, true);
    attach_permissions(&shared_dir, ports);
    configure_control(&control_dir, ports, "");
    let control = start(&control_dir, true);

    let host = permguard_host::credential::identifier_of(&control_dir.join("tls/host.pem"))
        .expect("the Host's credential");
    let host_id_text = host.name().expect("a Host's name").as_str().to_owned();
    let host_id = permguard_host::secrets::parse_uuid(&host_id_text).expect("a host_id");
    let dirs = [&platform_dir as &Path, &shared_dir, &control_dir];

    // 1 to 3: registered, shipped, heard and reported, on the shared Planes' Peer API.
    let first = wait_for(&dirs, "the Host's report at the Inventory Plane", || {
        kept_report(&shared_dir, &host_id_text)
    });
    let report = &first["report"];
    assert_eq!(report["host"], host.to_string(), "{first}");
    assert_eq!(
        report["peer"],
        format!("https://cp-host.example:{}", ports.control_peer),
        "{first}"
    );
    let spaces = report["spaces"].as_array().expect("its spaces");
    let control_space = spaces
        .iter()
        .find(|space| {
            space["identifier"].as_str().is_some_and(|id| {
                permguard_core::identifier::PermguardId::parse(id)
                    .is_ok_and(|id| id.kind() == Kind::ControlPlane)
            })
        })
        .expect("the Control Plane's space");
    assert_eq!(
        control_space["endpoint"],
        format!("https://cp.example:{}", ports.control),
        "{first}"
    );
    assert!(
        !first.to_string().contains(&ports.control_admin.to_string()),
        "the Operations API is never reported: {first}"
    );
    let (contact, trails) = wait_for(&dirs, "the Host's trails at the Audit Plane", || {
        audit_contact(&shared_dir, &host_id).filter(|(_, trails)| *trails)
    });
    assert!(trails);
    // Heartbeats and reports go on, one boot's sequence rising.
    let later = wait_for(&dirs, "a later contact at the Audit Plane", || {
        audit_contact(&shared_dir, &host_id).filter(|(at, _)| *at > contact + 2)
    });
    let sequence = first["sequence"].as_u64().expect("a sequence");
    let boot = first["boot_id"].clone();
    wait_for(&dirs, "a later report or heartbeat", || {
        kept_report(&shared_dir, &host_id_text).filter(|kept| {
            kept["sequence"].as_u64() > Some(sequence + 1) && kept["boot_id"] == boot
        })
    });

    // 4: the Platform Plane stopped, the Host goes on with the record it holds.
    drop(platform);
    let unreachable = wait_for(
        &dirs,
        "the report saying the Platform Plane unreachable",
        || {
            kept_report(&shared_dir, &host_id_text)
                .filter(|kept| !kept["report"]["platform"]["unreachable"].is_null())
        },
    );
    let at = later.0;
    wait_for(
        &dirs,
        "a contact at the Audit Plane with the Platform Plane stopped",
        || audit_contact(&shared_dir, &host_id).filter(|(contact, _)| *contact > at + 2),
    );
    let sequence = unreachable["sequence"].as_u64().expect("a sequence");
    wait_for(&dirs, "a report with the Platform Plane stopped", || {
        kept_report(&shared_dir, &host_id_text)
            .filter(|kept| kept["sequence"].as_u64() > Some(sequence))
    });
    // Restarted, it starts with the record it holds and works again: a new boot reports.
    drop(control);
    let _control = start(&control_dir, true);
    wait_for(&dirs, "a report of the restarted Host", || {
        kept_report(&shared_dir, &host_id_text).filter(|kept| kept["boot_id"] != boot)
    });
}

/// Whether the Host whose Operations API listens on `port` answers `/readyz` with 200.
fn ready(port: u16) -> Option<bool> {
    use std::io::Write as _;
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    Some(answer.starts_with("HTTP/1.1 200"))
}

/// Sends `signal` to the process `pid`.
fn signal(signal: &str, pid: u32) {
    let sent = Command::new("kill")
        .args([signal, &pid.to_string()])
        .status()
        .expect("kill runs");
    assert!(sent.success(), "kill {signal} {pid}");
}

/// req5 P2: a graceful stop with an Audit Plane that never answers. The Host is ready and ships
/// to the shared Planes; that process is then frozen, so the Audit Plane accepts a connection and
/// never answers. Asked to stop, the Host is not ready at once, while its close still waits on
/// the Audit Plane; the close is cut at the time the drain does not use, said in the log, and the
/// process is gone within `shutdown.timeout` of the stop.
#[cfg(unix)]
#[test]
fn a_stop_is_not_held_by_an_audit_plane_that_never_answers() {
    let root = std::env::temp_dir().join(format!(
        "permguard-shared-planes-frozen-{}",
        std::process::id()
    ));
    let _scratch = Scratch(root.clone());
    let (platform_dir, shared_dir, control_dir) = (
        root.join("platform"),
        root.join("shared"),
        root.join("control"),
    );
    let ports = Ports {
        platform: free_port(),
        authority: free_port(),
        audit: free_port(),
        inventory: free_port(),
        shared_peer: free_port(),
        control: free_port(),
        control_peer: free_port(),
        control_admin: free_port(),
    };
    configure_platform(&platform_dir, ports);
    let _platform = start(&platform_dir, false);
    share_authority(&platform_dir, &shared_dir);
    share_authority(&platform_dir, &control_dir);
    configure_shared(&shared_dir, ports);
    let shared = start(&shared_dir, true);
    attach_permissions(&shared_dir, ports);
    // A budget of 8 s, the drain 4 s of it: the close gets the 4 s left, the drain then up to 3 s
    // so the release keeps its second, and the call the close gave up on, bounded at 10 s, must
    // not hold the exit past the budget.
    configure_control(
        &control_dir,
        ports,
        "shutdown:\n  timeout: 8s\n  drain_timeout: 4s\n",
    );
    let mut control = start(&control_dir, true);
    let host = permguard_host::credential::identifier_of(&control_dir.join("tls/host.pem"))
        .expect("the Host's credential");
    let host_id = permguard_host::secrets::parse_uuid(host.name().expect("a Host's name").as_str())
        .expect("a host_id");
    let dirs = [&platform_dir as &Path, &shared_dir, &control_dir];
    wait_for(&dirs, "the Host's trails at the Audit Plane", || {
        audit_contact(&shared_dir, &host_id).filter(|(_, trails)| *trails)
    });
    wait_for(&dirs, "the Host ready", || {
        ready(ports.control_admin).filter(|ready| *ready)
    });

    // The Audit Plane's process frozen: its listener accepts, nothing answers.
    signal("-STOP", shared.0.id());
    let asked = Instant::now();
    signal("-TERM", control.0.id());
    let not_ready = loop {
        if ready(ports.control_admin) == Some(false) {
            break asked.elapsed();
        }
        assert!(
            control.0.try_wait().expect("waits").is_none(),
            "the Host exited before it was seen not ready:\n{}",
            logged(&control_dir)
        );
        assert!(
            asked.elapsed() < Duration::from_secs(3),
            "the Host still ready past the stop:\n{}",
            logged(&control_dir)
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let exited = loop {
        if control.0.try_wait().expect("waits").is_some() {
            break asked.elapsed();
        }
        assert!(
            asked.elapsed() < Duration::from_secs(12),
            "the Host still runs past its shutdown budget:\n{}",
            logged(&control_dir)
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    println!("not ready {not_ready:?} after the stop, gone after {exited:?}");
    // The log's last lines are copied by a thread of the test: give it a moment.
    std::thread::sleep(Duration::from_millis(500));
    let log = logged(&control_dir);
    assert!(
        log.contains("server.closing_cut"),
        "the close to the Audit Plane was cut and said so (not ready after {not_ready:?}, gone \
         after {exited:?}):\n{log}"
    );
    assert!(
        exited >= Duration::from_secs(4) && exited < Duration::from_secs(9),
        "gone past the close's 4 s and within `shutdown.timeout`, 8 s, and a second to exit: \
         {exited:?}"
    );
    signal("-CONT", shared.0.id());
    drop(control);
}
