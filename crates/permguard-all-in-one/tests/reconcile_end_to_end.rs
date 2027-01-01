// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Control Plane restored `dr` is reconciled from the Audit Plane its Host shipped to, end to
//! end, and stays not ready when that Audit Plane is lost (`req1-iam-community.md` Restore and
//! clone: `restore reconcile`, the case table, the states; Audit Plane, `audit.ship`; SEC-010,
//! SEC-027).
//!
//! Three processes on one development authority: the Platform Plane alone; a Host running the
//! Authority, Audit and Inventory Plane, its Peer API named as their `peer`; and a Host running a
//! Control Plane, which ships its trails to that Audit Plane. The Control Plane's Host:
//!
//! 1. makes a zone, a security mutation, shipped and sealed at the Audit Plane;
//! 2. is backed up while it runs, through its Operations API, the volume copied inside the
//!    barrier;
//! 3. past the snapshot, takes the zone away, makes another and fences a tenant, each shipped and
//!    sealed;
//! 4. is stopped, its volume replaced by the snapshot, the claim raised, restored `dr`.
//!
//! Then `restore reconcile` reads the Host's trails at the Audit Plane, verified by their seals,
//! and replays the mutations past the snapshot: the space settles `reconciled` at the last number
//! shipped, a second run changes nothing, and the Control Plane, started again, serves the state
//! after them: the deleted zone not brought back. With the Audit Plane lost, nothing is proved:
//! `recovery_uncertain`, the Control Plane serves nothing, and only the operator's confirmation
//! settles it, `risk_accepted`, never `reconciled`.
//!
//! Through a handover (D-1089): between the snapshot and the changes past it, the partition changes
//! its Audit Plane. A fourth process runs its successor, the Platform Plane is deployed again
//! naming it with the first one in its `history`, and the Authority Plane records the succession;
//! past the cutover barrier the Host hands each trail over to the successor and ships there what
//! it spooled. Reconcile then reads each trail before its handover at the old Audit Plane and after
//! it at the new one.
//!
//! From a cold backup, the volume copied once the Host has stopped: what it wrote as it stopped is
//! in the backup alone, and ships once the restored Host starts.
//!
//! Both Hosts stopped and started again, as a release installed again on its volumes, the Audit
//! Plane's first: the other could not end its sessions there, so its next boot is refused as a clone
//! until they expire, and registers then by itself.
//!
//! From a backup taken after a risk was accepted: what was given up is still at the Audit Plane, at
//! numbers that backup went past, and is never taken for its own.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use permguard_audit_plane::store::Store as _;
use permguard_core::identifier::{HostId, Kind};
use permguard_core::security::SecuritySeq;
use permguard_host::restore::RestoreStore as _;
use permguard_host::restore::reconcile::Finding;
use permguard_host_core::ids::PlaneId;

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
/// The Audit Plane that succeeds `AUDIT_PLANE`, a name under its kind (Platform Plane).
const SUCCESSOR: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/2027";
const ADMINISTRATOR: &str = "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/administrator";
/// A tenant other than `platform`, an Account ID, fenced past the snapshot.
const FENCED: &str = "1048293746102007";

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-all-in-one"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
}

/// A loopback port nothing listens on now, kept out of the ephemeral range (`support/ports.rs`).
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

impl Running {
    /// Asked to stop as an orchestrator asks, SIGTERM, then waited for: its volume released.
    #[cfg(unix)]
    fn stop(mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let deadline = Instant::now() + Duration::from_secs(150);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.0.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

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
    /// The successor Audit Plane's public listener and its Host's Peer API.
    successor_audit: u16,
    successor_peer: u16,
}

impl Ports {
    fn free() -> Self {
        Self {
            platform: free_port(),
            authority: free_port(),
            audit: free_port(),
            inventory: free_port(),
            shared_peer: free_port(),
            control: free_port(),
            control_peer: free_port(),
            control_admin: free_port(),
            successor_audit: free_port(),
            successor_peer: free_port(),
        }
    }
}

/// What every Host's configuration starts with: the Platform Plane it reads, its trails sealed and
/// shipped every two seconds, and a stop with the time to end its sessions on a loaded machine: cut
/// short, the next start is held as a clone until they expire (`registration_clone`), another
/// test's subject.
fn common(ports: Ports) -> String {
    sealing_every(ports, "2s")
}

/// [`common`], its trails sealed every `checkpoint_interval`.
fn sealing_every(ports: Ports, checkpoint_interval: &str) -> String {
    format!(
        "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
         log:\n  level: info\n  format: json\n\
         platform:\n  url: https://localhost:{platform}\n  identifier: {PLATFORM_PLANE}\n  \
         anchor: tls/ca.pem\n  refresh: 2s\n\
         audit:\n  ship_interval: 2s\n  checkpoint_interval: {checkpoint_interval}\n\
         inventory:\n  report_interval: 2s\n\
         revocation:\n  refresh: 2s\n\
         shutdown:\n  timeout: 120s\n  drain_timeout: 25s\n\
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

/// The Platform Plane alone, naming the shared Planes at their Peer API: the first Audit Plane, or
/// once `succeeded` its successor, the first one at the head of its `history`.
fn configure_platform(dir: &Path, ports: Ports, succeeded: bool) {
    let audit = if succeeded {
        format!(
            "  audit:\n    identifier: {SUCCESSOR}\n    peer: https://audit-plane.localhost:{peer}\n    \
             url: https://audit-plane.localhost:{public}\n    history:\n      \
             - {{ identifier: \"{AUDIT_PLANE}\", url: \"https://audit-plane.localhost:{before}\" }}\n",
            peer = ports.successor_peer,
            public = ports.successor_audit,
            before = ports.audit,
        )
    } else {
        format!(
            "  audit:\n    identifier: {AUDIT_PLANE}\n    peer: https://audit-plane.localhost:{peer}\n    \
             url: https://audit-plane.localhost:{public}\n    history: []\n",
            peer = ports.shared_peer,
            public = ports.audit,
        )
    };
    write(
        dir,
        &format!(
            "{common}host:\n  addr: 127.0.0.1:{host}\n\
             runtime:\n  planes: [platform]\n\
             platformPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{platform} }}\n  \
             authority:\n    identifier: {AUTHORITY_PLANE}\n    url: https://localhost:{authority}\n\
             {audit}  \
             inventory:\n    identifier: {INVENTORY_PLANE}\n    peer: https://inventory-plane.localhost:{peer}\n    \
             url: https://localhost:{inventory}\n    history: []\n",
            common = common(ports),
            host = free_port(),
            platform = ports.platform,
            authority = ports.authority,
            inventory = ports.inventory,
            peer = ports.shared_peer,
        ),
    );
}

/// A Host running the successor Audit Plane alone, on its own Peer API and public listener, its
/// credential the successor's identifier.
fn configure_successor(dir: &Path, ports: Ports) {
    write(
        dir,
        &format!(
            "{common}host:\n  addr: 127.0.0.1:{host}\n\
             peer:\n  addr: 127.0.0.1:{peer}\n\
             runtime:\n  planes: [audit]\n\
             auditPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{audit}, public_url: \"https://audit-plane.localhost:{audit}\", tls: {{ cert: tls/audit-plane.pem, key: tls/audit-plane.key }} }}\n",
            common = common(ports),
            host = free_port(),
            peer = ports.successor_peer,
            audit = ports.successor_audit,
        ),
    );
}

/// Issues the credential of `identifier` under the local authority the volume `dir` holds, to
/// `tls/<stem>.pem` and `.key`, for client and server use, under the DNS name `name`: what the
/// operator's CA gives a Plane whose development identifier is not the one it runs as.
fn attest(dir: &Path, stem: &str, identifier: &str, name: &str) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    issue_for_key(dir, stem, identifier, name, &key, None);
}

/// [`attest`] for `key`, ending at `ends`, in seconds of the epoch, when one is given: no token
/// obtained with the credential outlives it.
fn issue_for_key(
    dir: &Path,
    stem: &str,
    identifier: &str,
    name: &str,
    key: &rcgen::KeyPair,
    ends: Option<u64>,
) {
    let tls = dir.join("tls");
    let authority_key = rcgen::KeyPair::from_pem(
        &std::fs::read_to_string(tls.join("ca.key")).expect("the local authority's key"),
    )
    .expect("parses");
    let mut authority = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    authority.distinguished_name.push(
        rcgen::DnType::CommonName,
        "permguard local development authority",
    );
    let issuer = rcgen::Issuer::new(authority, authority_key);
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).expect("parameters");
    params.subject_alt_names.push(rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(identifier).expect("a URI"),
    ));
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, stem);
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    ];
    if let Some(ends) = ends {
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(ends);
    }
    let certificate = params.signed_by(key, &issuer).expect("signed");
    std::fs::write(tls.join(format!("{stem}.pem")), certificate.pem()).expect("written");
    let key_path = tls.join(format!("{stem}.key"));
    std::fs::write(&key_path, key.serialize_pem()).expect("written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only");
    }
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
             auditPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{audit}, public_url: \"https://audit-plane.localhost:{audit}\", tls: {{ cert: tls/audit-plane.pem, key: tls/audit-plane.key }} }}\n\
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

/// A Host running a Control Plane, its public listener and its Operations API asking for a
/// credential, its trails sealed every `checkpoint_interval`.
fn configure_control(dir: &Path, ports: Ports, checkpoint_interval: &str) {
    write(
        dir,
        &format!(
            "{common}host:\n  addr: 127.0.0.1:{host}\n\
             admin:\n  addr: 127.0.0.1:{admin}\n  \
             tls: {{ cert: tls/server.pem, key: tls/server.key, client_auth: credential }}\n\
             peer:\n  addr: 127.0.0.1:{peer}\n\
             runtime:\n  planes: [control]\n\
             controlPlane:\n  name: default\n  public:\n    http: {{ enabled: true, addr: 127.0.0.1:{control}, \
             public_url: \"https://localhost:{control}\", \
             tls: {{ cert: tls/control-plane.pem, key: tls/control-plane.key, client_auth: credential }} }}\n",
            common = sealing_every(ports, checkpoint_interval),
            host = free_port(),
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

/// The CLI's credential: the development administrator's certificate, which the Authority Plane's
/// Host wrote, through the Platform Plane under its anchor.
fn credential(shared: &Path, ports: Ports) -> Vec<String> {
    let tls = shared.join("tls");
    let path = |name: &str| tls.join(name).display().to_string();
    [
        "--config".to_owned(),
        shared.join("cli/config.yml").display().to_string(),
        "--tls-ca-file".to_owned(),
        path("ca.pem"),
        "--credential-cert".to_owned(),
        path("administrator.pem"),
        "--credential-key".to_owned(),
        path("administrator.key"),
        "--platform-endpoint".to_owned(),
        format!("https://localhost:{}", ports.platform),
        "--platform-anchor".to_owned(),
        path("ca.pem"),
        "--platform".to_owned(),
        PLATFORM_PLANE.to_owned(),
    ]
    .to_vec()
}

/// What one command line answered: its status, its report on stdout as JSON when it is one, and
/// its refusal's code on stderr.
struct Answered {
    status: u8,
    report: serde_json::Value,
    code: String,
    said: String,
}

/// Runs the CLI with `args` after the administrator's credential, under `-o json`.
fn cli(shared: &Path, ports: Ports, args: &[&str]) -> Answered {
    let mut line = vec!["permguard".to_owned()];
    line.extend(credential(shared, ports));
    line.extend(["-o".to_owned(), "json".to_owned()]);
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

/// A command line that succeeds, and its report; the first call after a change of permissions may
/// meet the token it revoked, dropped, and the next asks a new one.
fn ok(shared: &Path, ports: Ports, args: &[&str]) -> serde_json::Value {
    let mut answered = cli(shared, ports, args);
    if answered.status != 0 && answered.code == "unauthenticated" {
        answered = cli(shared, ports, args);
    }
    assert_eq!(answered.status, 0, "{args:?}: {}", answered.said);
    answered.report
}

/// The prefix of every identifier of `kind`, each named below it, as the bootstrap bundle records
/// one for all of them (D-019).
fn every(kind: &str) -> String {
    format!("{PREFIX}/{kind}/")
}

/// The permissions of the specification's table toward the shared Planes: every Host's, every Control
/// Plane's and the shared Planes' own.
fn attach_shared_planes(shared: &Path, ports: Ports) {
    let (hosts, control_planes) = (every("host"), every("control-plane"));
    for (identifier, resource, scope) in [
        (hosts.as_str(), AUDIT_PLANE, "host-member@plane/audit/*"),
        (
            hosts.as_str(),
            INVENTORY_PLANE,
            "host-member@plane/inventory/*",
        ),
        (
            control_planes.as_str(),
            AUDIT_PLANE,
            "audit-member@plane/audit/*",
        ),
        (
            control_planes.as_str(),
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
            &|args| ok(shared, ports, args),
            identifier,
            resource,
            &[scope],
        );
    }
}

/// The test the offline command line runs in, when this test binary is started for it.
const OFFLINE_CLI: &str = "an_offline_command_line_in_a_process_of_its_own";
/// The command line it runs, as a JSON array.
const OFFLINE_LINE: &str = "RECONCILE_END_TO_END_OFFLINE_LINE";

/// Runs the command line `OFFLINE_LINE` names and exits with its status; nothing when it names
/// none.
#[test]
fn an_offline_command_line_in_a_process_of_its_own() {
    let Ok(line) = std::env::var(OFFLINE_LINE) else {
        return;
    };
    let line: Vec<String> = serde_json::from_str(&line).expect("a command line");
    let captured = permguard_cli::shell::run_captured(line, false);
    print!("{}", String::from_utf8_lossy(&captured.stdout));
    eprint!("{}", String::from_utf8_lossy(&captured.stderr));
    std::process::exit(i32::from(captured.status));
}

/// Runs the offline command `line` on the volume `dir` in a process of its own, as an operator
/// does with every instance stopped: its claim on the volume ends with its process.
fn offline_answer(dir: &Path, line: &[String]) -> std::process::Output {
    Command::new(std::env::current_exe().expect("this test binary"))
        .args([OFFLINE_CLI, "--exact", "--nocapture"])
        .env(OFFLINE_LINE, serde_json::to_string(line).expect("JSON"))
        .env("PERMGUARD_WORKING_DIR", dir)
        .output()
        .expect("the offline command runs")
}

fn offline(dir: &Path, line: &[String]) -> std::process::Output {
    let ran = offline_answer(dir, line);
    assert!(
        ran.status.success(),
        "{line:?}: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    ran
}

/// Copies the tree `from` to `to`, files and directories, `to` created.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("the copy's directory");
    for entry in std::fs::read_dir(from).expect("the tree lists") {
        let entry = entry.expect("an entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("its type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target)
                .unwrap_or_else(|error| panic!("{} copies: {error}", entry.path().display()));
        }
    }
}

/// Copies the tree `from` to `to` as it is found while another process writes it: `None` when a
/// file goes away under the copy. A temporary, `.tmp-…`, is a write under way, renamed or removed
/// by its writer and swept at the next open: no part of what a volume holds, and left out as a
/// snapshot's inventory leaves it out.
fn copy_tree_as_found(from: &Path, to: &Path) -> Option<()> {
    std::fs::create_dir_all(to).ok()?;
    for entry in std::fs::read_dir(from).ok()? {
        let entry = entry.ok()?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(permguard_host_core::storage::dir::TEMP_PREFIX)
        {
            continue;
        }
        let target = to.join(entry.file_name());
        if entry.file_type().ok()?.is_dir() {
            copy_tree_as_found(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target).ok()?;
        }
    }
    Some(())
}

/// Copies the `entries` of the running volume `volume` to `snapshot` inside a backup's barrier,
/// as a storage snapshot is taken: at once. The barrier holds the mutations, not the writers
/// outside the transaction, the audit trail and the stream engine among them, so a file one of
/// them renames or removes under the copy tears it: the copy is then taken again, whole.
fn snapshot_inside_barrier(volume: &Path, entries: &[String], snapshot: &Path) {
    let copied = (0..20).any(|attempt| {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(100));
        }
        entries.iter().all(|name| {
            let (from, to) = (volume.join(name), snapshot.join(name));
            if from.is_dir() {
                let _ = std::fs::remove_dir_all(&to);
                copy_tree_as_found(&from, &to).is_some()
            } else {
                std::fs::create_dir_all(snapshot).is_ok() && std::fs::copy(&from, &to).is_ok()
            }
        })
    });
    assert!(copied, "the volume copies whole inside the barrier");
}

/// What a restore brings back of a volume: everything but the configuration, the certificates the
/// test's clients hold, the runtime's logs, the plans and the snapshot itself.
fn volume_entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .expect("the volume lists")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| {
            !matches!(
                name.as_str(),
                "snapshot" | "cli" | "tls" | "config.yml" | "stderr.log" | "stdout.log"
            ) && !name.ends_with(".plan")
                && !name.ends_with(".token")
        })
        .collect()
}

/// What the Audit Plane on `shared` keeps of the space `plane_id` of the Host `host_id`: the last
/// `security_seq` number it holds, once every trail holding a security record is sealed past its
/// last one, so reconcile counts it.
fn sealed_number(shared: &Path, host_id: &HostId, plane_id: &[u8; 16]) -> Option<u64> {
    let store = audit_store(shared)?;
    let mut highest = None;
    for trail in store.host_trails(host_id).ok()? {
        if trail.key.plane_id.as_ref() != Some(plane_id) {
            continue;
        }
        let digest = trail.digest();
        let records = store.records(&digest, trail.first_seq, 10_000).ok()?;
        let Some((last_seq, number)) = records
            .iter()
            .filter_map(|record| record.security_seq.map(|(_, number)| (record.seq, number)))
            .max_by_key(|(_, number)| *number)
        else {
            continue;
        };
        let sealed = store.seals(&digest).ok()?.last().map(|seal| seal.last_seq);
        if sealed.is_none_or(|sealed| sealed < last_seq) {
            return None;
        }
        highest = highest.max(Some(number));
    }
    highest
}

/// The trails of the space `plane_id` of the Host `host_id` the Audit Plane on `shared` keeps, once
/// each is sealed through its last record.
fn sealed_trails(shared: &Path, host_id: &HostId, plane_id: &[u8; 16]) -> Option<Vec<String>> {
    let store = audit_store(shared)?;
    let mut trails = store.host_trails(host_id).ok()?;
    trails.retain(|trail| trail.key.plane_id.as_ref() == Some(plane_id));
    trails
        .into_iter()
        .map(|trail| {
            let seals = store.seals(&trail.digest()).ok()?;
            let sealed = seals.last()?.last_seq >= trail.last_seq;
            sealed.then_some(trail.key.name)
        })
        .collect()
}

/// Where the Audit Plane on `shared` keeps its data.
fn audit_data(shared: &Path) -> Option<PathBuf> {
    let space = permguard_host::spaces::space_at(shared, Kind::AuditPlane).ok()??;
    let data = permguard_host::spaces::state_dir(shared, &space).ok()?;
    Some(data.path().to_path_buf())
}

/// The store of the Audit Plane on `shared`, read from a copy of its directory: opening it removes a
/// batch its trail does not name yet, which the running Audit Plane may be about to name. `None` when
/// a write under way tore the copy: the next look copies again.
fn audit_store(shared: &Path) -> Option<permguard_audit_plane::store::files::FileStore> {
    let copy = shared
        .parent()
        .expect("the scratch directory")
        .join("audit-copy");
    let _ = std::fs::remove_dir_all(&copy);
    copy_tree_as_found(&audit_data(shared)?, &copy)?;
    permguard_audit_plane::store::files::FileStore::open(
        permguard_host_core::storage::Dir::create_root(&copy).ok()?,
        permguard_host_core::storage::journal::Options::default(),
    )
    .ok()
}

/// Waits until `done` answers something, at most two minutes, failing with `what` and the logs.
fn wait_for<T>(dirs: &[&Path], what: &str, done: impl FnMut() -> Option<T>) -> T {
    wait_within(dirs, what, Duration::from_secs(120), done)
}

/// [`wait_for`], at most `within`.
fn wait_within<T>(
    dirs: &[&Path],
    what: &str,
    within: Duration,
    mut done: impl FnMut() -> Option<T>,
) -> T {
    wait_saying(dirs, what, within, || {
        done().ok_or_else(|| "not yet".to_owned())
    })
}

/// [`wait_within`], failing with what `done` said was missing at the last look too.
fn wait_saying<T>(
    dirs: &[&Path],
    what: &str,
    within: Duration,
    mut done: impl FnMut() -> Result<T, String>,
) -> T {
    let deadline = Instant::now() + within;
    loop {
        let missing = match done() {
            Ok(found) => return found,
            Err(missing) => missing,
        };
        assert!(
            Instant::now() < deadline,
            "{what}, never seen: {missing}:\n{}",
            dirs.iter()
                .map(|dir| logged(dir))
                .collect::<Vec<_>>()
                .join("\n----\n")
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The three processes, the Control Plane's Host backed up and then changed past its snapshot,
/// stopped and restored `dr`: what each test reconciles.
struct Restored {
    _scratch: Scratch,
    ports: Ports,
    platform: Option<Running>,
    shared: Option<Running>,
    shared_dir: PathBuf,
    control_dir: PathBuf,
    /// The successor Audit Plane's Host and its volume, once the partition changed its Audit Plane.
    _successor: Option<Running>,
    successor_dir: Option<PathBuf>,
    /// The Audit Plane's data as the snapshot was taken, for [`Taken::Sealed`].
    audit_before: Option<PathBuf>,
    control_plane: String,
    plane_id: PlaneId,
    /// The last `security_seq` the Control Plane's space took, all of it shipped and sealed.
    last: SecuritySeq,
    /// The zone made before the snapshot, deleted past it, and the one made past it.
    deleted: String,
    made: String,
}

impl Restored {
    fn dirs(&self) -> Vec<&Path> {
        let mut dirs = vec![self.shared_dir.as_path(), self.control_dir.as_path()];
        dirs.extend(self.successor_dir.as_deref());
        dirs
    }

    /// The zones commands toward the Control Plane.
    fn zones(&self, args: &[&str]) -> Answered {
        let endpoint = format!("https://localhost:{}", self.ports.control);
        let mut line = vec![
            "--control-plane",
            self.control_plane.as_str(),
            "--control-endpoint",
            endpoint.as_str(),
        ];
        line.extend(args);
        let first = cli(&self.shared_dir, self.ports, &line);
        if first.status != 0 && first.code == "unauthenticated" {
            return cli(&self.shared_dir, self.ports, &line);
        }
        first
    }

    /// `restore reconcile` on the stopped Control Plane's Host, with the administrator's
    /// credential, and more arguments.
    fn reconcile(&self, more: &[&str]) -> std::process::Output {
        let mut line = vec!["permguard".to_owned()];
        line.extend(credential(&self.shared_dir, self.ports));
        line.extend(
            [
                "restore",
                "reconcile",
                "--volume",
                &self.control_dir.display().to_string(),
                "--server-config",
                &self.control_dir.join("config.yml").display().to_string(),
                "-o",
                "json",
            ]
            .iter()
            .map(|arg| (*arg).to_owned()),
        );
        line.extend(more.iter().map(|arg| (*arg).to_owned()));
        offline_answer(&self.control_dir, &line)
    }

    /// What `restore reconcile` answered of the Control Plane's space.
    fn reported(&self, reconciled: &std::process::Output) -> serde_json::Value {
        let text = String::from_utf8_lossy(&reconciled.stdout);
        let at = text.find("[\n").expect("the reports");
        let reports: serde_json::Value = serde_json::Deserializer::from_str(&text[at..])
            .into_iter::<serde_json::Value>()
            .next()
            .expect("the reports")
            .expect("JSON");
        let mut reports = reports.as_array().expect("a report a space").iter();
        let of_space = self.plane_id.to_string();
        let report = reports.find(|report| report["plane_id"] == of_space);
        report.expect("the Control Plane's").clone()
    }

    /// The number the Control Plane's space was settled at.
    fn settled_at(&self) -> Option<SecuritySeq> {
        let marker = self.marker();
        marker.settled(self.plane_id).expect("settled").watermark
    }

    /// The Audit Plane's data put back from `from`, its Host stopped meanwhile: the copy of what it
    /// held, `replaced`.
    #[cfg(unix)]
    fn restore_audit_plane(&mut self, from: &Path, replaced: &str) -> PathBuf {
        self.shared.take().expect("the shared Planes").stop();
        let data = audit_data(&self.shared_dir).expect("the Audit Plane's data");
        let kept = self.control_dir.with_file_name(replaced);
        std::fs::rename(&data, &kept).expect("moved aside");
        copy_tree(from, &data);
        self.shared = Some(start(&self.shared_dir, true));
        kept
    }

    /// A copy of the stopped volume, beside it.
    fn back_up_stopped(&self, name: &str) -> PathBuf {
        let backup = self.control_dir.with_file_name(name);
        let entries = volume_entries(&self.control_dir);
        snapshot_inside_barrier(&self.control_dir, &entries, &backup);
        backup
    }

    /// Where each `security` trail of the stopped Control Plane's Host ends at the Audit Plane, by
    /// name: the last record a seal covers there, and the last one held.
    fn security_trails(&self) -> BTreeMap<String, (Option<u64>, u64)> {
        let host =
            permguard_host::credential::identifier_of(&self.control_dir.join("tls/host.pem"))
                .expect("the Host's credential");
        let host_id = HostId::parse_hyphenated(host.name().expect("a Host's name").as_str())
            .expect("a host_id");
        let store = wait_for(&self.dirs(), "the Audit Plane's trails read", || {
            audit_store(&self.shared_dir)
        });
        let trails = store.host_trails(&host_id).expect("its trails").into_iter();
        trails
            .filter(|trail| trail.key.name.starts_with("security:"))
            .map(|trail| {
                let seals = store.seals(&trail.digest()).expect("its seals");
                let sealed = seals.last().map(|seal| seal.last_seq);
                (trail.key.name, (sealed, trail.last_seq))
            })
            .collect()
    }

    fn marker(&self) -> permguard_host::restore::Marker {
        let held = permguard_host_core::storage::volume::hold(&self.control_dir)
            .expect("the volume is held");
        permguard_host::restore::VolumeRestore(&held)
            .load()
            .expect("reads")
            .expect("restored")
    }

    /// The restore marker, changed by `change` and written back.
    fn rewrite_marker(&self, change: impl FnOnce(&mut permguard_host::restore::Marker)) {
        let mut marker = self.marker();
        change(&mut marker);
        let held = permguard_host_core::storage::volume::hold(&self.control_dir)
            .expect("the volume is held");
        permguard_host::restore::VolumeRestore(&held)
            .store(&marker)
            .expect("written");
    }

    /// Leaves the settlement of the Control Plane's space at `watermark` open in the journal: what a
    /// run stopped right before or right after it wrote the marker leaves.
    fn settlement_left_open(&self, watermark: SecuritySeq) {
        use permguard_host::operations::journal::Initiator;
        use permguard_host::operations::mutation::{Applied, Begin, Failure, Mutations};
        use permguard_host::restore;

        let held = permguard_host_core::storage::volume::hold(&self.control_dir)
            .expect("the volume is held");
        let journal =
            Mutations::open_offline(&held, permguard_host::membership::registry(), "test")
                .expect("the journal");
        let stopped = journal.run::<(), String>(
            Begin {
                domain: restore::DOMAIN,
                operation: restore::RECONCILE,
                action: restore::AUDIT_RECONCILED,
                initiator: Initiator::System("test".to_owned()),
                request: None,
                target: Some(restore::reconcile_target(self.plane_id)),
            },
            |applying| {
                journal
                    .continue_security_seq(applying.operation_id(), &self.plane_id, watermark)
                    .map_err(Failure::Refused)?;
                Err::<Applied<()>, _>(Failure::Indeterminate("stopped here".to_owned()))
            },
        );
        assert!(stopped.is_err(), "it did not end");
        assert_eq!(journal.open_intents().len(), 1);
    }
}

/// What a test restores.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Taken {
    /// A backup of the running Host, changes made past it.
    Running,
    /// The same, taken once a seal the Audit Plane keeps covers each trail of the Control Plane.
    Sealed,
    /// The same as `Running`, at the default interval between two seals, the Host started again before
    /// the backup: that start seals each trail once, and nothing covers what is written past it but a
    /// `security_seq`.
    SealedOnce,
    /// The same, not started again: no seal at all covers a trail whose records carry no
    /// `security_seq`.
    NeverSealed,
    /// The same as `Running`, the partition changing its Audit Plane between the two.
    BeforeAHandover,
    /// A copy of the volume of the stopped Host, which never starts again.
    Stopped,
    /// The same, the Host started again and changes made past it, while the last day of its own
    /// ordinary trail does not read: what that trail held as it stopped never ships.
    StoppedThenChanged,
}

/// Restores the stopped volume `volume` from `snapshot`, for disaster recovery: the previous owner
/// fenced by a raised claim, then the plan and its run.
fn restore_dr(volume: &Path, snapshot: &Path) {
    for name in volume_entries(volume) {
        let path = volume.join(&name);
        if path.is_dir() {
            std::fs::remove_dir_all(&path).expect("removed");
        } else {
            std::fs::remove_file(&path).expect("removed");
        }
    }
    for name in volume_entries(snapshot) {
        let (from, to) = (snapshot.join(&name), volume.join(&name));
        if from.is_dir() {
            copy_tree(&from, &to);
        } else {
            std::fs::copy(&from, &to).expect("copied back");
        }
    }
    let boot = permguard_host_core::records::Boot::decode(
        &std::fs::read(volume.join("host/identity/BOOT")).expect("a start recorded"),
    )
    .expect("a BOOT");
    // A snapshot of a Host restored and never started holds a claim past its last start.
    permguard_host_core::storage::volume::set_claim(volume, boot.generation + 1)
        .or_else(|_| permguard_host_core::storage::volume::advance_claim(volume, false).map(|_| 0))
        .expect("claimed");
    let at = volume.display().to_string();
    let config = volume.join("config.yml").display().to_string();
    let plan = volume.join("restore.plan");
    let _ = std::fs::remove_file(&plan);
    let plan = plan.display().to_string();
    offline(
        volume,
        &[
            "permguard",
            "restore",
            "plan",
            "--volume",
            &at,
            "--server-config",
            &config,
            "--mode",
            "dr",
            "--reason",
            "the volume is lost",
            "--out",
            &plan,
        ]
        .map(str::to_owned),
    );
    offline(
        volume,
        &[
            "permguard",
            "restore",
            "run",
            "--volume",
            &at,
            "--server-config",
            &config,
            "--mode",
            "dr",
            "--confirm-file",
            &plan,
        ]
        .map(str::to_owned),
    );
}

/// Steps 1 to 4 of the module's documentation, in `name`'s scratch directory.
#[cfg(unix)]
fn restored(name: &str) -> Restored {
    restored_through(name, Taken::Running)
}

/// [`restored`], from what `taken` says.
#[cfg(unix)]
fn restored_through(name: &str, taken: Taken) -> Restored {
    let handover = taken == Taken::BeforeAHandover;
    let cold = matches!(taken, Taken::Stopped | Taken::StoppedThenChanged);
    let root = std::env::temp_dir().join(format!("permguard-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let scratch = Scratch(root.clone());
    let (platform_dir, shared_dir, control_dir) = (
        root.join("platform"),
        root.join("shared"),
        root.join("control"),
    );
    let ports = Ports::free();
    configure_platform(&platform_dir, ports, false);
    let platform = start(&platform_dir, false);
    share_authority(&platform_dir, &shared_dir);
    share_authority(&platform_dir, &control_dir);

    // The Control Plane's Host first starts with no shared Plane to reach: its identity provisioned,
    // nothing registered nor shipped by this boot (D-WP26-12). Stopped, the administrator is made
    // its recovery principal offline, for its Operations API.
    let checkpoint_interval = match taken {
        Taken::SealedOnce | Taken::NeverSealed => "1h",
        _ => "2s",
    };
    configure_control(&control_dir, ports, checkpoint_interval);
    start(&control_dir, true).stop();
    configure_shared(&shared_dir, ports);
    let shared = start(&shared_dir, true);
    offline(
        &control_dir,
        &[
            "permguard",
            "host",
            "grants",
            "bootstrap",
            "--volume",
            &control_dir.display().to_string(),
            "--fingerprint",
            &fingerprint(&shared_dir.join("tls/administrator.pem")),
        ]
        .map(str::to_owned),
    );
    let control_plane =
        permguard_host::credential::identifier_of(&control_dir.join("tls/control-plane.pem"))
            .expect("the Control Plane's credential")
            .to_string();

    // The permissions of the specification's table, and the administrator's: zones and fences on the
    // Control Plane, and the trails at the Audit Plane, which reconcile reads (D-635).
    attach_shared_planes(&shared_dir, ports);
    for (identifier, resource, scope) in [
        (
            ADMINISTRATOR,
            control_plane.as_str(),
            "zone-manager@plane/control/*",
        ),
        (ADMINISTRATOR, AUDIT_PLANE, "auditor@plane/audit/*"),
    ] {
        identities::attach(
            &|args| ok(&shared_dir, ports, args),
            identifier,
            resource,
            &[scope],
        );
    }

    let mut control = Some(start(&control_dir, true));
    let host = permguard_host::credential::identifier_of(&control_dir.join("tls/host.pem"))
        .expect("the Host's credential");
    let host_id =
        HostId::parse_hyphenated(host.name().expect("a Host's name").as_str()).expect("a host_id");
    let space = permguard_host::spaces::space_at(&control_dir, Kind::ControlPlane)
        .expect("the registry reads")
        .expect("the Control Plane's space");
    let plane_id = space.plane_id();
    let mut world = Restored {
        _scratch: scratch,
        ports,
        platform: Some(platform),
        shared: Some(shared),
        shared_dir,
        control_dir,
        _successor: None,
        successor_dir: None,
        audit_before: None,
        control_plane,
        plane_id,
        last: SecuritySeq::FIRST,
        deleted: String::new(),
        made: String::new(),
    };
    // At the Audit Plane on `audit`, within `within`: past a succession the cutover barrier comes
    // first, T + 10 minutes + 60 s + `time.max_clock_skew`.
    let shipped = |world: &Restored, audit: &Path, number: u64, within: Duration| {
        wait_within(
            &world.dirs(),
            &format!("the security_seq {number} shipped and sealed at the Audit Plane"),
            within,
            || sealed_number(audit, &host_id, plane_id.as_bytes()).filter(|held| *held >= number),
        )
    };

    // 1. A zone, a security mutation, shipped and sealed at the Audit Plane.
    let created = world.zones(&["zones", "create", "before"]);
    assert_eq!(created.status, 0, "{}", created.said);
    world.deleted = created.report["zone"]["id"]
        .as_str()
        .or_else(|| created.report["id"].as_str())
        .expect("the zone's id")
        .to_owned();
    let shared_dir = world.shared_dir.clone();
    let snapshot_number = shipped(&world, &shared_dir, 1, Duration::from_secs(120));
    if taken == Taken::SealedOnce {
        control.take().expect("the Host").stop();
        control = Some(start(&world.control_dir, true));
    }
    if taken == Taken::Sealed {
        wait_for(&world.dirs(), "every trail of the space sealed", || {
            let trails = sealed_trails(&shared_dir, &host_id, plane_id.as_bytes())?;
            let held = trails.iter().any(|name| name == "security:plane/control");
            held.then_some(())
        });
        let before = world.control_dir.with_file_name("audit-before");
        wait_for(&world.dirs(), "the Audit Plane's data copied", || {
            let _ = std::fs::remove_dir_all(&before);
            copy_tree_as_found(&audit_data(&shared_dir)?, &before)
        });
        world.audit_before = Some(before);
    }

    // 2. Backed up while it runs: the barrier raised, the volume copied inside it, the backup
    //    finalized; or copied once it has stopped.
    let snapshot = world.control_dir.join("snapshot");
    if cold {
        control.take().expect("the Host").stop();
        let entries = volume_entries(&world.control_dir);
        snapshot_inside_barrier(&world.control_dir, &entries, &snapshot);
    } else {
        let operations = format!("https://localhost:{}", ports.control_admin);
        let token = world.control_dir.join("backup.token");
        ok(
            &world.shared_dir,
            ports,
            &[
                "--host-endpoint",
                &operations,
                "host",
                "backup",
                "prepare",
                "--token-out",
                token.to_str().expect("UTF-8"),
            ],
        );
        let entries = volume_entries(&world.control_dir);
        snapshot_inside_barrier(&world.control_dir, &entries, &snapshot);
        ok(
            &world.shared_dir,
            ports,
            &[
                "--host-endpoint",
                &operations,
                "host",
                "backup",
                "finalize",
                "--backup-token-file",
                token.to_str().expect("UTF-8"),
                "--snapshot-id",
                "copy:reconcile",
            ],
        );
    }
    if taken == Taken::StoppedThenChanged {
        let trail = world
            .control_dir
            .join("host/audit/trails/operations")
            .join(permguard_host::audit::trail::resource_digest("host"));
        let (day, mut bytes) = day_files(&trail).pop().expect("the day it stopped");
        bytes[0] ^= 0xff;
        std::fs::write(day, bytes).expect("damaged");
        control = Some(start(&world.control_dir, true));
    }

    // Through a handover: the successor deployed, given the permissions the first one has, then named
    // by the Platform Plane deployed again, the first one at the head of its `history`; the
    // changes past the snapshot are made once the Authority Plane has recorded the succession.
    let audit_dir = if handover {
        world.successor_dir = Some(
            world
                .shared_dir
                .parent()
                .expect("the root")
                .join("successor"),
        );
        let successor_dir = world.successor_dir.clone().expect("set");
        share_authority(&platform_dir, &successor_dir);
        attest(
            &successor_dir,
            "audit-plane",
            SUCCESSOR,
            "audit-plane.localhost",
        );
        configure_successor(&successor_dir, ports);
        world._successor = Some(start(&successor_dir, true));
        for (identifier, scope) in [
            (every("host").as_str(), "host-member@plane/audit/*"),
            (
                every("control-plane").as_str(),
                "audit-member@plane/audit/*",
            ),
            (AUTHORITY_PLANE, "audit-member@plane/audit/*"),
            (INVENTORY_PLANE, "audit-member@plane/audit/*"),
            (ADMINISTRATOR, "auditor@plane/audit/*"),
        ] {
            identities::attach(
                &|args| ok(&world.shared_dir, ports, args),
                identifier,
                SUCCESSOR,
                &[scope],
            );
        }
        identities::attach(
            &|args| ok(&world.shared_dir, ports, args),
            SUCCESSOR,
            AUTHORITY_PLANE,
            &["key-reporter@plane/authority"],
        );
        world.platform.take().expect("the Platform Plane").stop();
        configure_platform(&platform_dir, ports, true);
        world.platform = Some(start(&platform_dir, false));
        let shown = ok(&world.shared_dir, ports, &["platform", "show"]);
        assert_eq!(shown["audit"]["identifier"], SUCCESSOR, "{shown}");
        let digest = shown["digest"].as_str().expect("its digest").to_owned();
        wait_for(
            &world.dirs(),
            "the succession recorded by the Authority Plane",
            || {
                let log = logged(&world.shared_dir);
                log.lines()
                    .any(|line| {
                        line.contains("authority.platform_followed") && line.contains(&digest)
                    })
                    .then_some(())
            },
        );
        // Every Host follows within `platform.refresh`: each says so, naming the new document.
        for dir in world.dirs() {
            wait_for(
                &world.dirs(),
                &format!("the succession followed by the Host of {}", dir.display()),
                || {
                    logged(dir)
                        .lines()
                        .any(|line| {
                            line.contains("host.platform_followed") && line.contains(&digest)
                        })
                        .then_some(())
                },
            );
        }
        successor_dir
    } else {
        world.shared_dir.clone()
    };

    // 3. Past the snapshot: the zone taken away, another made, a tenant fenced; each shipped.
    if let Some(control) = control {
        let deleted = world.zones(&["zones", "delete", &world.deleted.clone()]);
        assert_eq!(deleted.status, 0, "{}", deleted.said);
        let made = world.zones(&["zones", "create", "after"]);
        assert_eq!(made.status, 0, "{}", made.said);
        world.made = made.report["zone"]["id"]
            .as_str()
            .or_else(|| made.report["id"].as_str())
            .expect("the zone's id")
            .to_owned();
        let fenced = world.zones(&["tenants", "fence", FENCED, "--state", "suspended"]);
        assert_eq!(fenced.status, 0, "{}", fenced.said);
        let shipped_number = shipped(
            &world,
            &audit_dir,
            snapshot_number + 3,
            Duration::from_secs(if handover { 1_200 } else { 120 }),
        );
        control.stop();

        // Everything the space took is at the Audit Plane, sealed: the last number it holds.
        let last = {
            let held = permguard_host_core::storage::volume::hold(&world.control_dir)
                .expect("the volume is held");
            permguard_host::operations::mutation::Mutations::open_offline(
                &held,
                permguard_host::membership::registry(),
                "test",
            )
            .expect("the journal")
            .last_security_seq(&plane_id)
            .expect("the space took numbers")
        };
        assert_eq!(last.number(), shipped_number, "every number shipped");
        world.last = last;
    } else {
        world.last = SecuritySeq::new(0, snapshot_number).expect("a number");
    }

    // 4. The snapshot restored in place of the volume, for disaster recovery.
    restore_dr(&world.control_dir, &snapshot);
    let marker = world.marker();
    let awaiting = marker
        .awaiting
        .iter()
        .find(|awaiting| awaiting.plane_id == plane_id)
        .expect("the Control Plane awaits reconcile");
    assert_eq!(
        awaiting.last.map(|last| last.number()),
        Some(snapshot_number),
        "reconcile starts at the snapshot's number"
    );
    // A Host that runs no Authority Plane leaves only its Control Plane awaiting, and its own
    // space, whose records are replayed whenever reconcile runs (D-705).
    assert!(
        marker
            .awaiting
            .iter()
            .all(|awaiting| awaiting.plane_id == plane_id || awaiting.plane_id == PlaneId::HOST),
        "{:?}",
        marker.awaiting
    );
    world
}

/// Key registration, "once the last holder's session has ended, closed or past its lease", and
/// Restore and clone (SEC-007, D-720), between two Hosts: both stopped and started again on their
/// volumes, the Audit Plane's first. The Control Plane's Host finds no Audit Plane to end its
/// sessions at, so its next boot is refused `registration_clone` for its own space and its Plane's,
/// and the registrations of the boot before are kept. Nobody touches it: once those sessions'
/// tokens have expired, and never before, the same boot registers both, the claim held and nothing
/// refused as stale. The tokens end with the credentials they were obtained with, which are short.
#[cfg(unix)]
#[test]
fn sec_007_two_hosts_started_again_wait_for_the_old_sessions_to_expire_and_then_register() {
    use permguard_host::registration::registrar::{RegistrationStore as _, space_key};
    use permguard_host::registration::store::VolumeRegistrations;

    /// Longer than the start, the permissions and the first shipping take; the sessions last this
    /// and the tolerance a token's expiry is given.
    const CREDENTIALS_LAST: u64 = 90;
    /// That tolerance (`permguard_audit_plane::ingest`).
    const TOLERANCE: u64 = 60;

    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("past 1970")
            .as_secs()
    };
    let root = std::env::temp_dir().join(format!("permguard-clone-window-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let _scratch = Scratch(root.clone());
    let (platform_dir, shared_dir, control_dir) = (
        root.join("platform"),
        root.join("shared"),
        root.join("control"),
    );
    let ports = Ports::free();
    configure_platform(&platform_dir, ports, false);
    let _platform = start(&platform_dir, false);
    share_authority(&platform_dir, &shared_dir);
    share_authority(&platform_dir, &control_dir);
    // Its first start reaches no shared Plane: it makes its identity and its credentials alone.
    configure_control(&control_dir, ports, "2s");
    start(&control_dir, true).stop();
    configure_shared(&shared_dir, ports);
    let shared = start(&shared_dir, true);
    attach_shared_planes(&shared_dir, ports);
    let control_plane = every("control-plane") + "default";
    identities::attach(
        &|args| ok(&shared_dir, ports, args),
        ADMINISTRATOR,
        &control_plane,
        &["zone-manager@plane/control/*"],
    );

    let identifier = |stem: &str| {
        permguard_host::credential::identifier_of(&control_dir.join(format!("tls/{stem}.pem")))
            .expect("a credential")
    };
    let host = identifier("host");
    let host_id =
        HostId::parse_hyphenated(host.name().expect("a Host's name").as_str()).expect("a host_id");
    let plane_id = permguard_host::spaces::space_at(&control_dir, Kind::ControlPlane)
        .expect("the registry reads")
        .expect("the Control Plane's space")
        .plane_id();
    let spaces = [PlaneId::HOST, plane_id];
    let held = || {
        let audit = permguard_host::spaces::space_at(&shared_dir, Kind::AuditPlane)
            .expect("the registry reads")
            .expect("the Audit Plane's space");
        let registry = VolumeRegistrations::new(&shared_dir, audit.plane_id())
            .load()
            .expect("the registrations read");
        spaces.map(|space| {
            registry
                .spaces
                .get(&space_key(&host_id, &space.to_string()))
                .map(|held| (held.boot_id.clone(), held.generation))
        })
    };
    // The same keys under a certificate that ends at `ends`, or as long as any.
    let credentials = |ends: Option<u64>| {
        for (stem, identifier) in [
            ("host", &host),
            ("control-plane", &identifier("control-plane")),
        ] {
            let key = control_dir.join(format!("tls/{stem}.key"));
            let key = rcgen::KeyPair::from_pem(&std::fs::read_to_string(key).expect("its key"))
                .expect("parses");
            let identifier = identifier.to_string();
            issue_for_key(&control_dir, stem, &identifier, "localhost", &key, ends);
        }
    };

    let ends = now() + CREDENTIALS_LAST;
    credentials(Some(ends));
    let control = start(&control_dir, true);
    let dirs = [shared_dir.as_path(), control_dir.as_path()];
    // A record of the Control Plane's own space: what it ships opens its session.
    let endpoint = format!("https://localhost:{}", ports.control);
    ok(
        &shared_dir,
        ports,
        &[
            "--control-plane",
            &control_plane,
            "--control-endpoint",
            &endpoint,
            "zones",
            "create",
            "one",
        ],
    );
    // When each space's session ends, as the Audit Plane keeps it: a boot that shipped has one.
    let sessions = |boots: &[String; 2]| {
        let store = audit_store(&shared_dir)?;
        let mut ends = Vec::new();
        for (space, boot) in spaces.iter().zip(boots) {
            let boot = permguard_core::identifier::Uuid::parse(boot).expect("a boot_id");
            ends.push(store.session(space.as_bytes(), boot.as_bytes()).ok()??);
        }
        Some(ends)
    };
    let (before, expire) = wait_for(&dirs, "both spaces registered and shipping", || {
        let [Some(own), Some(plane)] = held() else {
            return None;
        };
        let boots = [own.0.clone(), plane.0.clone()];
        sessions(&boots).map(|expire| ([own, plane], expire))
    });
    assert!(
        expire.iter().all(|expire| *expire <= ends),
        "no session outlives its credential: {expire:?}, {ends}"
    );
    let first = *expire.iter().min().expect("two sessions") + TOLERANCE;
    assert!(!logged(&control_dir).contains("registration_clone"));

    // The Audit Plane's Host stops first, so the other ends no session there.
    shared.stop();
    let running = logged(&control_dir).len();
    control.stop();
    let said = logged(&control_dir).split_off(running);
    assert!(said.contains("host.audit_ship_close_failed"), "{said}");
    assert!(!said.contains("host.audit_ship_closed\""), "{said}");

    credentials(None);
    let _shared = start(&shared_dir, true);
    let _control = start(&control_dir, true);
    wait_for(&dirs, "the new boot refused as a clone", || {
        logged(&control_dir)
            .contains("\"code\":\"registration_clone\"")
            .then_some(())
    });
    assert!(now() < first, "too slow to see the window: make it longer");

    // By itself, and not before the first of them has expired.
    let after = wait_within(
        &dirs,
        "both spaces registered by the new boot",
        Duration::from_secs(CREDENTIALS_LAST + TOLERANCE + 120),
        || {
            let held = held();
            for (held, before) in held.iter().zip(&before) {
                let held = held.as_ref().expect("a registration is never lost");
                assert!(
                    held == before || now() >= first,
                    "registered beside a live session: {held:?}"
                );
            }
            let [Some(own), Some(plane)] = held else {
                return None;
            };
            (own.0 != before[0].0 && plane.0 != before[1].0).then_some([own, plane])
        },
    );
    assert_eq!(after[0].0, after[1].0, "one boot, never started again");
    assert_eq!(
        after.map(|(_, claim)| claim),
        before.map(|(_, claim)| claim),
        "the claim held"
    );
    assert!(
        !logged(&control_dir).contains("registration_stale"),
        "{}",
        logged(&control_dir)
    );
}

/// SEC-027, SEC-010 (`req1-iam-community.md` Restore and clone): a Control Plane restored `dr` is
/// reconciled from the Audit Plane its Host shipped its trails to: every security mutation past
/// the snapshot replayed in `security_seq` order, the space settled `reconciled` at the last number
/// the Audit Plane proved, a second run changing nothing, and the Plane, started again, serving the
/// state after them: the zone taken away is not brought back.
#[cfg(unix)]
#[test]
fn sec_027_sec_010_a_space_restored_dr_is_reconciled_from_the_audit_plane_end_to_end() {
    let world = restored("reconcile-end-to-end");

    let reconciled = world.reconcile(&[]);
    let said = String::from_utf8_lossy(&reconciled.stderr).into_owned();
    assert!(
        reconciled.status.success(),
        "{said}\n{}",
        String::from_utf8_lossy(&reconciled.stdout)
    );
    let marker = world.marker();
    let settled = marker
        .settled(world.plane_id)
        .expect("the Control Plane settled");
    assert_eq!(settled.settlement.as_str(), "reconciled", "{said}");
    assert_eq!(
        settled.watermark,
        Some(world.last),
        "the last number shipped"
    );
    assert!(!marker.awaits(world.plane_id));
    // The Host's own space, settled from its own trail at the same Audit Plane.
    assert_eq!(
        marker
            .settled(PlaneId::HOST)
            .map(|settled| settled.settlement.as_str()),
        Some("reconciled"),
        "{said}"
    );

    // Run twice: nothing changes, every record applied once, past the watermark only.
    let again = world.reconcile(&[]);
    assert!(
        again.status.success(),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    let unchanged = world.marker();
    assert_eq!(unchanged.settled(world.plane_id), Some(settled));
    let counter = {
        let held = permguard_host_core::storage::volume::hold(&world.control_dir)
            .expect("the volume is held");
        permguard_host::operations::mutation::Mutations::open_offline(
            &held,
            permguard_host::membership::registry(),
            "test",
        )
        .expect("the journal")
        .last_security_seq(&world.plane_id)
    };
    assert_eq!(counter, Some(world.last), "the counter continues from it");

    // Started again, ready, and serving the state past the snapshot.
    let _control = start(&world.control_dir, true);
    let listed = wait_for(&world.dirs(), "the zones of the reconciled Plane", || {
        let listed = world.zones(&["zones", "list"]);
        (listed.status == 0).then_some(listed.report)
    });
    let text = listed.to_string();
    assert!(text.contains(&world.made), "the zone made past it: {text}");
    assert!(
        !text.contains(&world.deleted),
        "the zone taken away is not brought back: {text}"
    );
    let gone = world.zones(&["zones", "get", &world.deleted]);
    assert_ne!(gone.status, 0, "{}", gone.said);
    let fence = world.zones(&["tenants", "fence", "status", FENCED]);
    assert_eq!(fence.status, 0, "{}", fence.said);
    assert_eq!(
        fence.report["fence"]["state"], "suspended",
        "{}",
        fence.report
    );
}

/// SEC-027, SEC-047 (`req1-iam-community.md` Restore and clone; Changing the Audit Plane; D-1089):
/// a Control Plane restored `dr` is reconciled through a handover. Its snapshot's records were
/// shipped to the first Audit Plane; the partition then changed its Audit Plane, and the records
/// past the snapshot were spooled through the cutover barrier and shipped to the successor, each
/// trail there starting with a handover that names the first one and the checkpoint it
/// acknowledged. `restore reconcile` reads each trail before its handover at the first Audit
/// Plane, now in the Platform Plane's `history` and serving reads only, and after it at the
/// successor: the space settles `reconciled` at the last number, and the Control Plane serves the
/// state past the snapshot. Runs past the barrier, T + 10 minutes + 60 s + `time.max_clock_skew`.
#[cfg(unix)]
#[test]
fn sec_027_sec_047_a_space_restored_dr_is_reconciled_through_a_handover_end_to_end() {
    let world = restored_through("reconcile-through-handover", Taken::BeforeAHandover);
    let successor_dir = world.successor_dir.clone().expect("the successor");

    // At the successor, each trail of the space the first Audit Plane holds starts with a handover
    // naming it, so what came before is only there; a trail begun past the cutover starts with its
    // first record.
    let host = permguard_host::credential::identifier_of(&world.control_dir.join("tls/host.pem"))
        .expect("the Host's credential");
    let host_id =
        HostId::parse_hyphenated(host.name().expect("a Host's name").as_str()).expect("a host_id");
    let space = Some(*world.plane_id.as_bytes());
    let before: Vec<String> = kept_trails(&world.shared_dir, &host_id)
        .into_iter()
        .filter(|(plane_id, _, _)| *plane_id == space)
        .map(|(_, name, _)| name)
        .collect();
    let after: Vec<_> = wait_for(&world.dirs(), "the successor's trails", || {
        kept_starts(&successor_dir, &host_id)
    })
    .into_iter()
    .filter(|(plane_id, _, _)| *plane_id == space)
    .collect();
    assert!(
        !before.is_empty(),
        "the snapshot's trails at the first Audit Plane"
    );
    let handed = after
        .iter()
        .filter(|(_, name, start)| {
            let carried = before.contains(name);
            assert_eq!(
                start.as_deref(),
                carried.then_some(AUDIT_PLANE),
                "{name}: a handover from the first Audit Plane exactly when it held the trail"
            );
            carried
        })
        .count();
    assert!(handed > 0, "a trail handed over: {after:?}");

    let reconciled = world.reconcile(&[]);
    let said = String::from_utf8_lossy(&reconciled.stderr).into_owned();
    assert!(
        reconciled.status.success(),
        "{said}\n{}",
        String::from_utf8_lossy(&reconciled.stdout)
    );
    let marker = world.marker();
    let settled = marker
        .settled(world.plane_id)
        .expect("the Control Plane settled");
    assert_eq!(settled.settlement.as_str(), "reconciled", "{said}");
    assert_eq!(
        settled.watermark,
        Some(world.last),
        "the last number shipped"
    );
    assert!(!marker.awaits(world.plane_id));

    let _control = start(&world.control_dir, true);
    let listed = wait_for(&world.dirs(), "the zones of the reconciled Plane", || {
        let listed = world.zones(&["zones", "list"]);
        (listed.status == 0).then_some(listed.report)
    });
    let text = listed.to_string();
    assert!(text.contains(&world.made), "the zone made past it: {text}");
    assert!(
        !text.contains(&world.deleted),
        "the zone taken away is not brought back: {text}"
    );
    let fence = world.zones(&["tenants", "fence", "status", FENCED]);
    assert_eq!(fence.status, 0, "{}", fence.said);
    assert_eq!(
        fence.report["fence"]["state"], "suspended",
        "{}",
        fence.report
    );
}

/// SEC-027, SEC-010 (`req1-iam-community.md` Restore and clone): a restored Host started by mistake
/// before `restore reconcile`, then stopped, takes nothing from what the Audit Plane was told of
/// it, nor from its reconcile: the space settles `reconciled` at the last number shipped.
#[cfg(unix)]
#[test]
fn sec_027_a_restored_host_started_before_reconcile_is_still_reconciled_end_to_end() {
    let world = restored("reconcile-started-first");

    let host = permguard_host::credential::identifier_of(&world.control_dir.join("tls/host.pem"))
        .expect("the Host's credential");
    let host = host.name().expect("a Host's name").as_str();
    // Each trail of the Control Plane as the Host last stated it, and when it stated the space.
    let stated = || {
        let shown = cli(&world.shared_dir, world.ports, &["audit", "hosts", host]);
        assert_eq!(shown.status, 0, "{}", shown.said);
        let of_space = |of: &serde_json::Value| of["plane_id"] == world.plane_id.to_string();
        let at = shown.report["stated"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|stated| of_space(stated))
            .map(|stated| stated["stated_at"].as_str().unwrap_or_default().to_owned())
            .expect("the space stated");
        let behind: Vec<serde_json::Value> = shown.report["behind"]
            .as_array()
            .expect("a list")
            .iter()
            .filter(|behind| of_space(behind))
            .cloned()
            .collect();
        (at, behind)
    };
    let before = stated();
    // The restore ran on a clock a day ahead: no time tells the snapshot's seals from those to come.
    world.rewrite_marker(|marker| marker.at += 86_400);

    let control = start(&world.control_dir, true);
    let refused = world.zones(&["zones", "list"]);
    assert_eq!(refused.code, "restore_not_reconciled", "{}", refused.said);
    // Long enough for its passes and its heartbeats, each every two seconds.
    std::thread::sleep(Duration::from_secs(12));
    control.stop();
    assert_eq!(stated(), before, "it states nothing of the space");

    // Restored by a build that did not record what the snapshot knew, nothing is proved.
    let marker = world.marker();
    world.rewrite_marker(|marker| {
        for space in &mut marker.awaiting {
            space.trails = None;
        }
    });
    let older = world.reconcile(&[]);
    assert!(!older.status.success(), "nothing is proved");
    let said = String::from_utf8_lossy(&older.stderr);
    assert!(said.contains("recovery_uncertain"), "{said}");
    world.rewrite_marker(|held| *held = marker.clone());

    let reconciled = world.reconcile(&[]);
    let said = String::from_utf8_lossy(&reconciled.stderr).into_owned();
    assert!(
        reconciled.status.success(),
        "{said}\n{}",
        String::from_utf8_lossy(&reconciled.stdout)
    );
    let marker = world.marker();
    let settled = marker
        .settled(world.plane_id)
        .expect("the Control Plane settled");
    assert_eq!(settled.settlement.as_str(), "reconciled", "{said}");
    assert_eq!(
        settled.watermark,
        Some(world.last),
        "the last number shipped"
    );
    let own = marker
        .settled(permguard_host_core::ids::PlaneId::HOST)
        .expect("the Host's own space settled");
    assert_eq!(own.settlement.as_str(), "reconciled", "{said}");

    let _control = start(&world.control_dir, true);
    let (at, behind) = wait_for(&world.dirs(), "the reconciled space stated again", || {
        Some(stated()).filter(|(at, _)| *at > before.0)
    });
    assert!(
        behind.iter().all(|behind| behind["stated_at"] == *at),
        "nothing stated before the restore stands: {behind:?}"
    );
}

/// SEC-027 (`req1-iam-community.md` Restore and clone): a Host that stopped cleanly holds what it
/// wrote as it stopped, its Audit Plane the start of it. Restored `dr` from a copy taken then, every
/// space settles `reconciled`, the changes made past the copy replayed while the Host's own ordinary
/// trail stays short of it. Started, it ships what the copy held and nothing stands behind; past
/// changes replayed, its trails and the ones kept are two, and it ships nothing (the known limit).
#[cfg(unix)]
#[test]
fn sec_027_a_cold_backup_of_a_stopped_host_is_reconciled_and_ships_its_tail_end_to_end() {
    for taken in [Taken::Stopped, Taken::StoppedThenChanged] {
        let changed = taken == Taken::StoppedThenChanged;
        let world = restored_through(&format!("reconcile-cold-{changed}"), taken);
        let host =
            permguard_host::credential::identifier_of(&world.control_dir.join("tls/host.pem"))
                .expect("the Host's credential");
        let host = host.name().expect("a Host's name").as_str().to_owned();
        let host_id = HostId::parse_hyphenated(&host).expect("a host_id");
        // The trails the copy holds more of than the Audit Plane, by the space that wrote them.
        let marker = world.marker();
        let held: Vec<(Option<[u8; 16]>, String, u64)> = marker
            .awaiting
            .iter()
            .flat_map(|space| {
                let id = Some(*space.plane_id.as_bytes());
                let id = id.filter(|_| space.plane_id != PlaneId::HOST);
                let known = space.trails.as_ref().expect("read").iter();
                known.map(move |known| {
                    let last = known.last.as_ref().expect("a record").0;
                    (id, known.name.clone(), last)
                })
            })
            .collect();
        let short = || {
            let kept = kept_trails(&world.shared_dir, &host_id);
            let mut held = held.clone();
            held.retain(|(space, name, last)| {
                !kept
                    .iter()
                    .any(|kept| kept.0 == *space && kept.1 == *name && kept.2 >= *last)
            });
            held
        };
        assert!(
            short()
                .iter()
                .any(|(space, name, _)| space.is_none() && name == "operations:host"),
            "what the Host wrote as it stopped is in the copy alone: {held:?}"
        );

        let reconciled = world.reconcile(&[]);
        let said = String::from_utf8_lossy(&reconciled.stderr).into_owned();
        assert!(
            reconciled.status.success(),
            "{said}\n{}",
            String::from_utf8_lossy(&reconciled.stdout)
        );
        let marker = world.marker();
        for space in [world.plane_id, PlaneId::HOST] {
            let settled = marker.settled(space).expect("settled");
            assert_eq!(settled.settlement.as_str(), "reconciled", "{said}");
        }
        let settled = marker.settled(world.plane_id).expect("settled");
        assert_eq!(settled.watermark, Some(world.last), "{said}");

        let _control = start(&world.control_dir, true);
        let zones = wait_for(&world.dirs(), "the zones of the reconciled Plane", || {
            let listed = world.zones(&["zones", "list"]);
            (listed.status == 0).then(|| listed.report.to_string())
        });
        assert_eq!(zones.contains(&world.deleted), !changed, "{zones}");
        assert_eq!(
            changed,
            !world.made.is_empty() && zones.contains(&world.made)
        );
        if changed {
            continue;
        }
        wait_saying(
            &world.dirs(),
            "every trail the copy held at the Audit Plane, and nothing behind",
            Duration::from_secs(120),
            || {
                let shown = cli(&world.shared_dir, world.ports, &["audit", "hosts", &host]);
                let short = short();
                let clear = ["behind", "gaps", "forks", "audit_rollback"]
                    .iter()
                    .all(|member| shown.report[member].as_array().is_some_and(Vec::is_empty));
                if short.is_empty() && clear {
                    return Ok(());
                }
                Err(format!("{short:?}, {}", shown.report))
            },
        );
    }
}

/// SEC-010 (`req1-iam-community.md` Restore and clone, the case table): with the Audit Plane that
/// holds the trails lost, nothing is proved: `restore reconcile` answers `restore_not_reconciled`,
/// `recovery_uncertain`, the Control Plane serves nothing, and only the operator's confirmation,
/// by name, settles it as `risk_accepted`, recorded and never shown as reconciled.
#[cfg(unix)]
#[test]
fn sec_010_a_restore_against_a_lost_audit_plane_is_recovery_uncertain_and_never_reconciled() {
    let mut world = restored("reconcile-lost-audit-plane");

    // The Audit Plane lost: its Host stopped.
    world.shared.take().expect("the shared Planes").stop();
    let uncertain = world.reconcile(&[]);
    assert!(!uncertain.status.success(), "nothing is proved");
    let said = String::from_utf8_lossy(&uncertain.stderr);
    assert!(
        said.contains("restore_not_reconciled") && said.contains("recovery_uncertain"),
        "{said}"
    );
    assert!(world.marker().awaits(world.plane_id), "still awaiting");

    // Started meanwhile, the restored Control Plane serves nothing: the Authority Plane's Host
    // back only so the administrator gets a token, its Audit Plane read by nobody.
    let shared = start(&world.shared_dir, true);
    let control = start(&world.control_dir, true);
    let refused = world.zones(&["zones", "list"]);
    assert_ne!(refused.status, 0);
    assert_eq!(refused.code, "restore_not_reconciled", "{}", refused.said);
    control.stop();
    shared.stop();

    // Only the operator's confirmation settles it: by name, with its reason, as `risk_accepted`,
    // its next epoch opened, never reconciled.
    let accepted = world.reconcile(&[
        "--accept-risk",
        "the Audit Plane is lost",
        "--operator",
        "mario",
    ]);
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    let marker = world.marker();
    let settled = marker
        .settled(world.plane_id)
        .expect("the Control Plane settled");
    assert_eq!(settled.settlement.as_str(), "risk_accepted");
    assert_ne!(settled.settlement.as_str(), "reconciled");
    assert_eq!(settled.by, "mario");
    assert_eq!(
        found_of(settled),
        Some(Finding::AuditPlaneUnavailable),
        "{settled:?}"
    );
    assert!(!marker.awaits(world.plane_id));
}

/// What reconcile found of a space settled `risk_accepted`.
#[cfg(unix)]
fn found_of(settled: &permguard_host::restore::Settled) -> Option<Finding> {
    match &settled.settlement {
        permguard_host::restore::Settlement::RiskAccepted { found, .. } => {
            found.as_ref().map(|found| found.finding)
        }
        permguard_host::restore::Settlement::Reconciled => None,
    }
}

/// SEC-010, SEC-027 (`req1-iam-community.md` Restore and clone): a trail the snapshot knew is gone
/// from the Audit Plane, every other proved. Accepting that risk gives up only what is not proved:
/// the zone made past the snapshot is there, the one taken away is not brought back, and the
/// tenant's fence still stands.
#[cfg(unix)]
#[test]
fn sec_010_accepting_a_risk_applies_what_is_proved_end_to_end() {
    let world = restored("reconcile-accepts-the-proved");
    world.rewrite_marker(|marker| {
        let space = marker
            .awaiting
            .iter_mut()
            .find(|space| space.plane_id == world.plane_id)
            .expect("the Control Plane awaits");
        let trails = space.trails.as_mut().expect("read");
        trails.push(permguard_host::restore::reconcile::Known {
            name: "security:zone/00000000-0000-7000-8000-000000000001".to_owned(),
            checkpoint: None,
            acknowledged: Some(4),
            last: None,
            judged: None,
        });
        trails.sort_by(|a, b| a.name.cmp(&b.name));
    });

    let accepted = world.reconcile(&["--accept-risk", "a disk was lost", "--operator", "mario"]);
    let said = String::from_utf8_lossy(&accepted.stderr).into_owned();
    assert!(accepted.status.success(), "{said}");
    let report = world.reported(&accepted);
    assert_eq!(report["state"], "risk_accepted", "{report}");
    assert_eq!(report["replayed"], 3, "{report}");
    assert_eq!(report["finding"], "audit_rollback", "{report}");
    assert_eq!(report["reason"], "a disk was lost", "{report}");
    assert!(report["proved"].is_string(), "{report}");
    assert!(report["not_applied"].is_null(), "{report}");
    let marker = world.marker();
    let settled = marker.settled(world.plane_id).expect("settled");
    assert_eq!(found_of(settled), Some(Finding::AuditRollback));

    // The start finishes a settlement a crash left open, for the space takes no number before.
    let watermark = settled.watermark.and_then(SecuritySeq::next);
    world.settlement_left_open(watermark.expect("a number"));
    let _control = start(&world.control_dir, true);
    let listed = wait_for(&world.dirs(), "the zones of the settled Plane", || {
        let listed = world.zones(&["zones", "list"]);
        (listed.status == 0).then_some(listed.report)
    });
    let text = listed.to_string();
    assert!(text.contains(&world.made), "the zone made past it: {text}");
    assert!(!text.contains(&world.deleted), "the zone deleted: {text}");
    let fence = world.zones(&["tenants", "fence", "status", FENCED]);
    assert_eq!(
        fence.report["fence"]["state"], "suspended",
        "{}",
        fence.said
    );
    let made = world.zones(&["zones", "create", "after-the-restore"]);
    assert_eq!(made.status, 0, "the space takes its numbers: {}", made.said);
}

/// SEC-027, SEC-010 (`req1-iam-community.md` Restore and clone): a backup taken after a risk was
/// accepted with the Audit Plane lost, restored once that Audit Plane is back. The snapshot goes on
/// at 1.1 and holds nothing of the numbers the Audit Plane keeps past 0.1: they are another history,
/// each one named, never `reconciled` past them. The Plane started meanwhile serves nothing, a
/// settlement open in its journal and the marker not settled included. Accepted, the tenant fenced
/// there is fenced, and neither the zone made there nor the change of the other one is applied.
#[cfg(unix)]
#[test]
fn sec_027_a_backup_taken_after_an_accepted_risk_names_what_it_gave_up_end_to_end() {
    let mut world = restored_through("reconcile-second-life", Taken::Sealed);
    world.shared.take().expect("the shared Planes").stop();
    let accepted = world.reconcile(&["--accept-risk", "the disk is lost", "--operator", "mario"]);
    let said = String::from_utf8_lossy(&accepted.stderr).into_owned();
    assert!(accepted.status.success(), "{said}");
    let marker = world.marker();
    let settled = marker.settled(world.plane_id).expect("settled");
    let opened = SecuritySeq::new(1, 1);
    assert_eq!(settled.watermark, opened, "{said}");

    let second = world.back_up_stopped("second-backup");
    restore_dr(&world.control_dir, &second);
    world.shared = Some(start(&world.shared_dir, true));

    // A settlement a crash left open before it wrote the marker settles nothing at the start.
    world.settlement_left_open(SecuritySeq::new(2, 1).expect("a number"));
    let control = start(&world.control_dir, true);
    let refused = world.zones(&["zones", "list"]);
    assert_eq!(refused.code, "restore_not_reconciled", "{}", refused.said);
    control.stop();
    assert!(world.marker().awaits(world.plane_id), "still awaiting");

    let uncertain = world.reconcile(&[]);
    assert!(!uncertain.status.success(), "another history");
    let said = String::from_utf8_lossy(&uncertain.stderr);
    assert!(
        said.contains("recovery_uncertain") && said.contains("another history"),
        "{said}"
    );
    assert!(world.marker().awaits(world.plane_id), "{said}");

    let accepted = world.reconcile(&["--accept-risk", "read each", "--operator", "mario"]);
    let said = String::from_utf8_lossy(&accepted.stderr).into_owned();
    assert!(accepted.status.success(), "{said}");
    let report = world.reported(&accepted);
    assert_eq!(report["state"], "risk_accepted", "{report}");
    assert_eq!(report["finding"], "trail_forked", "{report}");
    assert_eq!(report["proved"], "1.1", "{report}");
    assert_eq!(report["replayed"], 1, "{report}");
    let left: Vec<&str> = report["not_applied"]
        .as_array()
        .expect("what was left")
        .iter()
        .filter_map(|left| left.as_str()?.split(' ').next())
        .collect();
    assert_eq!(left, ["0.2", "0.3"], "{report}");
    let held = world.settled_at();

    // What was read then is judged once: a backup taken after it asks nothing of it again.
    let third = world.back_up_stopped("third-backup");
    restore_dr(&world.control_dir, &third);
    let reconciled = world.reconcile(&[]);
    let said = String::from_utf8_lossy(&reconciled.stderr).into_owned();
    assert!(reconciled.status.success(), "{said}");
    let report = world.reported(&reconciled);
    assert_eq!(report["state"], "reconciled", "{report}");
    assert_eq!(report["replayed"], 0, "{report}");
    assert_eq!(world.settled_at(), held, "{report}");

    let _control = start(&world.control_dir, true);
    let listed = wait_for(&world.dirs(), "the zones of the settled Plane", || {
        let listed = world.zones(&["zones", "list"]);
        (listed.status == 0).then_some(listed.report)
    });
    let text = listed.to_string();
    assert!(!text.contains(&world.made), "the zone given up: {text}");
    let fence = world.zones(&["tenants", "fence", "status", FENCED]);
    let state = &fence.report["fence"]["state"];
    assert_eq!(state, "suspended", "{}", fence.said);
}

/// SEC-027 (`req1-iam-community.md` Restore and clone): a space proved once is not in doubt at its
/// next restore. The records `reconcile` replayed are at the Audit Plane and in no trail of the
/// restored Host: a backup taken after it is `reconciled` again with nothing left to replay, and so is
/// one taken after that. Not while the Audit Plane is itself restored from before those records: that
/// is `audit_rollback`, and `reconciled` once it holds them again.
#[cfg(unix)]
#[test]
fn sec_027_a_backup_taken_after_a_proved_reconcile_is_reconciled_again_end_to_end() {
    let mut world = restored_through("reconcile-again", Taken::Sealed);
    let reconciled = |world: &Restored| {
        let reconciled = world.reconcile(&[]);
        let said = String::from_utf8_lossy(&reconciled.stderr).into_owned();
        let shown = String::from_utf8_lossy(&reconciled.stdout).into_owned();
        assert!(reconciled.status.success(), "{said}\n{shown}");
        let report = world.reported(&reconciled);
        assert_eq!(report["state"], "reconciled", "{report}");
        (report["replayed"].as_u64(), world.settled_at())
    };
    assert_eq!(reconciled(&world), (Some(3), Some(world.last)));
    for backup in ["second-backup", "third-backup"] {
        let taken = world.back_up_stopped(backup);
        restore_dr(&world.control_dir, &taken);
        assert_eq!(reconciled(&world), (Some(0), Some(world.last)), "{backup}");
    }

    let taken = world.back_up_stopped("fourth-backup");
    restore_dr(&world.control_dir, &taken);
    let before = world.audit_before.clone().expect("copied");
    let whole = world.restore_audit_plane(&before, "audit-whole");
    let uncertain = world.reconcile(&[]);
    assert!(!uncertain.status.success(), "the Audit Plane went back");
    let report = world.reported(&uncertain);
    assert_eq!(report["state"], "recovery_uncertain", "{report}");
    assert_eq!(report["finding"], "audit_rollback", "{report}");
    assert!(world.marker().awaits(world.plane_id), "{report}");
    world.restore_audit_plane(&whole, "audit-rolled-back");
    assert_eq!(reconciled(&world), (Some(0), Some(world.last)));

    let _control = start(&world.control_dir, true);
    let listed = wait_for(&world.dirs(), "the zones of the settled Plane", || {
        let listed = world.zones(&["zones", "list"]);
        (listed.status == 0).then_some(listed.report)
    });
    let text = listed.to_string();
    assert!(text.contains(&world.made), "the zone made: {text}");
    assert!(!text.contains(&world.deleted), "the zone deleted: {text}");
}

/// Two lives of one Host restored from the same snapshot, each settled, backed up and restored again,
/// against an Audit Plane that never changes: one where the risk was accepted with that Audit Plane
/// lost, then with it back, and one proved. What each settlement judged leaves the next restore
/// nothing to ask, though the Host started before it wrote and sealed in the place of what the Audit
/// Plane holds.
#[cfg(unix)]
fn settled_once(world: &mut Restored) {
    let started_before_it_is_settled = |world: &Restored| {
        let control = start(&world.control_dir, true);
        let refused = world.zones(&["zones", "list"]);
        assert_eq!(refused.code, "restore_not_reconciled", "{}", refused.said);
        control.stop();
    };
    let settled = |world: &Restored, life: &str, more: &[&str], state: &str| {
        let settled = world.reconcile(more);
        let said = String::from_utf8_lossy(&settled.stderr).into_owned();
        let shown = String::from_utf8_lossy(&settled.stdout).into_owned();
        assert!(settled.status.success(), "{life}: {said}\n{shown}");
        let report = world.reported(&settled);
        assert_eq!(report["state"], state, "{life}: {report}");
        report["replayed"].as_u64()
    };
    let restored_again = |world: &Restored, name: &str| {
        let backup = world.back_up_stopped(name);
        restore_dr(&world.control_dir, &backup);
    };
    let accepted = ["--accept-risk", "the disk is lost", "--operator", "mario"];
    let held = world.security_trails();

    world.shared.take().expect("the shared Planes").stop();
    settled(world, "accepted", &accepted, "risk_accepted");
    restored_again(world, "accepted-lost");
    world.shared = Some(start(&world.shared_dir, true));
    started_before_it_is_settled(world);
    let uncertain = world.reconcile(&[]);
    assert!(!uncertain.status.success(), "another history");
    settled(world, "accepted", &accepted, "risk_accepted");
    let at = world.settled_at();
    restored_again(world, "accepted-again");
    let replayed = settled(world, "accepted", &[], "reconciled");
    assert_eq!((replayed, world.settled_at()), (Some(0), at), "accepted");

    restore_dr(&world.control_dir, &world.control_dir.join("snapshot"));
    started_before_it_is_settled(world);
    let replayed = settled(world, "proved", &[], "reconciled");
    let last = Some(world.last);
    assert_eq!((replayed, world.settled_at()), (Some(3), last), "proved");
    restored_again(world, "proved-again");
    let replayed = settled(world, "proved", &[], "reconciled");
    assert_eq!((replayed, world.settled_at()), (Some(0), last), "proved");

    assert_eq!(world.security_trails(), held, "the Audit Plane never moved");
}

/// SEC-027 (`req1-iam-community.md` Restore and clone): at the default interval between two
/// seals a Host stopped leaves its Audit Plane ordinary records past the last seal of its trails, which
/// no seal ever covers. Once a settlement judged those trails, they are no doubt at the next restore.
#[cfg(unix)]
#[test]
fn sec_027_records_no_seal_covers_are_judged_once_end_to_end() {
    let mut world = restored_through("reconcile-unsealed-tail", Taken::SealedOnce);
    let trails = world.security_trails();
    for name in ["security:host", "security:plane/control"] {
        let (sealed, last) = trails[name];
        assert!(sealed.is_some_and(|sealed| sealed < last), "{trails:?}");
    }
    settled_once(&mut world);
}

/// SEC-027 (`req1-iam-community.md` Restore and clone): the same of a trail the Audit Plane
/// holds with no seal at all: the settlement that read it whole records its last record.
#[cfg(unix)]
#[test]
fn sec_027_a_trail_never_sealed_is_judged_once_end_to_end() {
    let mut world = restored_through("reconcile-never-sealed", Taken::NeverSealed);
    let trails = world.security_trails();
    assert_eq!(trails["security:plane/control"].0, None, "{trails:?}");
    settled_once(&mut world);
}

/// One Host running the Authority, Audit, Inventory and Control Plane, its Operations API asking
/// for a credential, its Audit Plane admitting each certificate of `recovery` as a recovery
/// principal of `host` for that Host's Authority Plane's export (D-892).
fn configure_whole(dir: &Path, ports: Ports, host: &str, recovery: &[&str]) {
    let recovery = if recovery.is_empty() {
        String::new()
    } else {
        let entries: String = recovery
            .iter()
            .map(|fingerprint| {
                format!("    - {{ host: \"{host}\", fingerprint: \"sha256:{fingerprint}\" }}\n")
            })
            .collect();
        format!("  recovery:\n{entries}")
    };
    write(
        dir,
        &format!(
            "{common}host:\n  addr: 127.0.0.1:{host}\n\
             admin:\n  addr: 127.0.0.1:{admin}\n  \
             tls: {{ cert: tls/server.pem, key: tls/server.key, client_auth: credential }}\n\
             peer:\n  addr: 127.0.0.1:{peer}\n\
             runtime:\n  planes: [authority, audit, inventory, control]\n\
             authorityPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{authority}, public_url: \"https://localhost:{authority}\", tls: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }} }}\n\
             auditPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{audit}, public_url: \"https://audit-plane.localhost:{audit}\", tls: {{ cert: tls/audit-plane.pem, key: tls/audit-plane.key }} }}\n    grpc: {{ enabled: true, addr: 127.0.0.1:{audit}, tls: {{ cert: tls/audit-plane.pem, key: tls/audit-plane.key }} }}\n{recovery}\
             inventoryPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{inventory}, public_url: \"https://inventory-plane.localhost:{inventory}\", tls: {{ cert: tls/inventory-plane.pem, key: tls/inventory-plane.key }} }}\n\
             controlPlane:\n  name: default\n  public:\n    http: {{ enabled: true, addr: 127.0.0.1:{control}, \
             public_url: \"https://localhost:{control}\", \
             tls: {{ cert: tls/control-plane.pem, key: tls/control-plane.key, client_auth: credential }} }}\n",
            common = common(ports),
            host = free_port(),
            admin = ports.control_admin,
            peer = ports.shared_peer,
            authority = ports.authority,
            audit = ports.audit,
            inventory = ports.inventory,
            control = ports.control,
        ),
    );
}

/// What the Audit Plane on `dir` keeps of the Host `host_id`: each trail by the space that shipped
/// it, the Host's own under `None`, and its last sequence; read from a copy of its store.
fn kept_trails(dir: &Path, host_id: &HostId) -> Vec<(Option<[u8; 16]>, String, u64)> {
    let Ok(Some(space)) = permguard_host::spaces::space_at(dir, Kind::AuditPlane) else {
        return Vec::new();
    };
    let Ok(data) = permguard_host::spaces::state_dir(dir, &space) else {
        return Vec::new();
    };
    let copy = dir
        .parent()
        .expect("the scratch directory")
        .join("audit-kept-copy");
    let _ = std::fs::remove_dir_all(&copy);
    if copy_tree_as_found(data.path(), &copy).is_none() {
        return Vec::new();
    }
    let Some(store) = permguard_host_core::storage::Dir::create_root(&copy)
        .ok()
        .and_then(|root| {
            permguard_audit_plane::store::files::FileStore::open(
                root,
                permguard_host_core::storage::journal::Options::default(),
            )
            .ok()
        })
    else {
        return Vec::new();
    };
    store
        .host_trails(host_id)
        .unwrap_or_default()
        .into_iter()
        .map(|trail| (trail.key.plane_id, trail.key.name.clone(), trail.last_seq))
        .collect()
}

/// A trail an Audit Plane keeps: the space that shipped it, its name, and the Audit Plane its
/// handover names when it starts with one.
type TrailStart = (Option<[u8; 16]>, String, Option<String>);

/// What the Audit Plane on `dir` keeps of the Host `host_id`: each trail by the space that shipped
/// it and its name, and the Audit Plane its handover names when it starts with one; read from a
/// copy, `None`
/// when a write under way tore it.
fn kept_starts(dir: &Path, host_id: &HostId) -> Option<Vec<TrailStart>> {
    let space = permguard_host::spaces::space_at(dir, Kind::AuditPlane).ok()??;
    let data = permguard_host::spaces::state_dir(dir, &space).ok()?;
    let copy = dir
        .parent()
        .expect("the scratch directory")
        .join("audit-starts-copy");
    let _ = std::fs::remove_dir_all(&copy);
    copy_tree_as_found(data.path(), &copy)?;
    let store = permguard_audit_plane::store::files::FileStore::open(
        permguard_host_core::storage::Dir::create_root(&copy).ok()?,
        permguard_host_core::storage::journal::Options::default(),
    )
    .ok()?;
    let trails = store.host_trails(host_id).ok()?;
    Some(
        trails
            .into_iter()
            .map(|trail| {
                let before = match trail.start {
                    permguard_audit_plane::trail::Start::Handover { audit_plane, .. } => {
                        Some(audit_plane.to_string())
                    }
                    _ => None,
                };
                (trail.key.plane_id, trail.key.name.clone(), before)
            })
            .collect(),
    )
}

/// The last record of the Authority Plane's trail `plane/authority` the Host keeps under `trails`,
/// once a checkpoint covers it; read from a copy, `None` when a write under way tore it.
fn sealed_on_the_host(trails: &Path) -> Option<u64> {
    let copy = trails
        .ancestors()
        .find(|dir| dir.ends_with("whole"))?
        .with_file_name("host-trails-copy");
    let _ = std::fs::remove_dir_all(&copy);
    copy_tree_as_found(trails, &copy)?;
    let state = permguard_host::audit::trail::Trail::open(
        &permguard_host_core::storage::Dir::create_root(&copy).ok()?,
        permguard_host::audit::Class::Security,
        "plane/authority",
        None,
    )
    .ok()?
    .state();
    let last = state.next_seq.checked_sub(1)?;
    (state.last_checkpoint?.last_seq >= last).then_some(last)
}

/// The day files of the trail kept in `trail`, each with its bytes.
fn day_files(trail: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    std::fs::read_dir(trail)
        .expect("the trail lists")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| {
                    name.starts_with("20")
                        && name.ends_with(permguard_host::audit::trail::DAY_SUFFIX)
                })
        })
        .map(|path| {
            let bytes = std::fs::read(&path).expect("the day reads");
            (path, bytes)
        })
        .collect()
}

/// The recovery export of the Host `host_id` over gRPC, to the certificate `tls` shows.
fn exported_over_grpc(
    ports: Ports,
    tls: &permguard_client::TlsOptions,
    host_id: &str,
) -> permguard_contracts::audit::v1::RecoveryExport {
    use permguard_contracts::audit::v1::{ExportRecoveryRequest, audit_service_client};
    let channel = permguard_client::grpc::GrpcChannel::connect(
        &format!("grpcs://audit-plane.localhost:{}", ports.audit),
        tls,
        Box::new(permguard_peer_client::narrate::Silent),
    )
    .expect("a channel");
    let mut client = audit_service_client::AuditServiceClient::new(channel.channel());
    channel
        .run(
            "ExportRecovery",
            client.export_recovery(ExportRecoveryRequest {
                host_id: host_id.to_owned(),
            }),
        )
        .expect("the recovery principal reads the export")
}

/// D-WP80-14 (finding 1), D-892, SEC-027 (`req1-iam-community.md` Audit Plane: "The Host's trail:
/// kept apart from each space's trail", "One per Host: … but not the Audit Plane's own space";
/// Restore and clone, the recovery principal): one Host running the Authority, Audit, Inventory
/// and Control Plane ships every trail, its own included, each coordinating space's
/// registrations recorded in that space's own trail, never refused `forged`; the Audit Plane's
/// own space keeps its trail. Restored `dr` into a copy, its own space, its Control Plane and its
/// Authority Plane reach `reconciled`, the Authority Plane read by the recovery principal's
/// certificate with no token of it, the read recorded, and that certificate alone refused every
/// other read.
///
/// The Host then lost the day its Authority Plane's trail recorded a revoked token in, before it
/// shipped, and wrote on: the Audit Plane refuses what follows and shows it in the recovery export,
/// the same over REST and gRPC, and the restored Authority Plane is `recovery_uncertain`, never
/// reconciled without that revocation; the day put back and shipped, it is reconciled.
#[cfg(unix)]
#[test]
fn a_whole_host_ships_every_trail_and_its_restored_copy_reconciles_every_space() {
    let root = std::env::temp_dir().join(format!("permguard-whole-host-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let _scratch = Scratch(root.clone());
    let (platform_dir, whole_dir, copy_dir) =
        (root.join("platform"), root.join("whole"), root.join("copy"));
    let ports = Ports::free();
    configure_platform(&platform_dir, ports, false);
    let _platform = start(&platform_dir, false);
    share_authority(&platform_dir, &whole_dir);

    // A first start makes the Host and its credentials; stopped, its Audit Plane is told the
    // administrator recovers its Authority Plane, and the administrator is its recovery
    // principal on the Operations API, offline.
    configure_whole(&whole_dir, ports, "", &[]);
    start(&whole_dir, true).stop();
    let host = permguard_host::credential::identifier_of(&whole_dir.join("tls/host.pem"))
        .expect("the Host's credential");
    let host_id =
        HostId::parse_hyphenated(host.name().expect("a Host's name").as_str()).expect("a host_id");
    // The administrator, also this Host's recovery principal on its Operations API, and the
    // developer, a recovery principal at the Audit Plane alone.
    let administrator = fingerprint(&whole_dir.join("tls/administrator.pem"));
    let developer = fingerprint(&whole_dir.join("tls/developer.pem"));
    configure_whole(
        &whole_dir,
        ports,
        &host.to_string(),
        &[administrator.as_str(), developer.as_str()],
    );
    offline(
        &whole_dir,
        &[
            "permguard",
            "host",
            "grants",
            "bootstrap",
            "--volume",
            &whole_dir.display().to_string(),
            "--fingerprint",
            &administrator,
        ]
        .map(str::to_owned),
    );
    let mut whole = start(&whole_dir, true);
    let control_plane =
        permguard_host::credential::identifier_of(&whole_dir.join("tls/control-plane.pem"))
            .expect("the Control Plane's credential")
            .to_string();
    let space_of = |kind: Kind| {
        permguard_host::spaces::space_at(&whole_dir, kind)
            .expect("the registry reads")
            .expect("its space")
            .plane_id()
    };
    let (control_id, authority_id, inventory_id, audit_id) = (
        space_of(Kind::ControlPlane),
        space_of(Kind::AuthorityPlane),
        space_of(Kind::InventoryPlane),
        space_of(Kind::AuditPlane),
    );
    for (identifier, resource, scope) in [
        (
            ADMINISTRATOR,
            control_plane.as_str(),
            "zone-manager@plane/control/*",
        ),
        (ADMINISTRATOR, AUDIT_PLANE, "auditor@plane/audit/*"),
    ] {
        identities::attach(
            &|args| ok(&whole_dir, ports, args),
            identifier,
            resource,
            &[scope],
        );
    }
    let zones = |args: &[&str]| {
        let endpoint = format!("https://localhost:{}", ports.control);
        let mut line = vec![
            "--control-plane",
            control_plane.as_str(),
            "--control-endpoint",
            endpoint.as_str(),
        ];
        line.extend(args);
        ok(&whole_dir, ports, &line)
    };
    zones(&["zones", "create", "before"]);

    // Every trail ships: the Host's own, and the Control, Authority and Inventory Plane's, the
    // Inventory Plane's registrations in its own trail; the Audit Plane's own space ships nothing.
    let kept = wait_for(
        &[&whole_dir],
        "every trail of the Host at its Audit Plane",
        || {
            let kept = kept_trails(&whole_dir, &host_id);
            let has = |space: Option<PlaneId>, name: &str| {
                kept.iter().any(|(held, trail, _)| {
                    *held == space.map(|space| *space.as_bytes()) && trail == name
                })
            };
            (has(None, "security:host")
                && has(
                    Some(control_id),
                    "security:plane/control/tenant/platform/profile/native",
                )
                .then_some(())
                .or_else(|| has(Some(control_id), "security:plane/control").then_some(()))
                .is_some()
                && has(Some(inventory_id), "security:plane/inventory")
                && kept
                    .iter()
                    .any(|(held, _, _)| *held == Some(*authority_id.as_bytes())))
            .then_some(kept)
        },
    );
    assert!(
        kept.iter()
            .all(|(held, _, _)| *held != Some(*audit_id.as_bytes())),
        "the Audit Plane's own space keeps its trail: {kept:?}"
    );
    let forged: Vec<String> = logged(&whole_dir)
        .lines()
        .filter(|line| line.contains("host.audit_ship_refused") && line.contains("forged"))
        .map(str::to_owned)
        .collect();
    assert!(
        forged.is_empty(),
        "no batch refused forged: no trail holds another space's record: {forged:#?}"
    );

    // Backed up while it runs, through its Operations API; the volume copied inside the barrier.
    let operations = format!("https://localhost:{}", ports.control_admin);
    let token = whole_dir.join("backup.token");
    ok(
        &whole_dir,
        ports,
        &[
            "--host-endpoint",
            &operations,
            "host",
            "backup",
            "prepare",
            "--token-out",
            token.to_str().expect("UTF-8"),
        ],
    );
    // The Host's own Audit Plane takes batches inside the barrier, a writer the barrier does not
    // pause, and may remove a file the copy is reaching.
    let entries = volume_entries(&whole_dir);
    snapshot_inside_barrier(&whole_dir, &entries, &copy_dir);
    ok(
        &whole_dir,
        ports,
        &[
            "--host-endpoint",
            &operations,
            "host",
            "backup",
            "finalize",
            "--backup-token-file",
            token.to_str().expect("UTF-8"),
            "--snapshot-id",
            "copy:whole",
        ],
    );
    std::fs::copy(whole_dir.join("config.yml"), copy_dir.join("config.yml")).expect("copied");
    copy_tree(&whole_dir.join("tls"), &copy_dir.join("tls"));

    // Past the snapshot: the Control and the Authority Plane each change, shipped and sealed.
    zones(&["zones", "create", "after"]);
    identities::attach(
        &|args| ok(&whole_dir, ports, args),
        ADMINISTRATOR,
        INVENTORY_PLANE,
        &["inventory-reader@plane/inventory/*"],
    );
    for (space, what) in [
        (control_id, "the Control Plane"),
        (authority_id, "the Authority Plane"),
    ] {
        let held = {
            let held = permguard_host_core::storage::volume::hold(&copy_dir).expect("held");
            permguard_host::operations::mutation::Mutations::open_offline(
                &held,
                permguard_host::membership::registry(),
                "test",
            )
            .expect("the journal")
            .last_security_seq(&space)
            .map_or(0, |seq| seq.number())
        };
        wait_for(
            &[&whole_dir],
            &format!("{what}'s change past the snapshot shipped and sealed"),
            || {
                sealed_number(&whole_dir, &host_id, space.as_bytes())
                    .filter(|number| *number > held)
            },
        );
    }

    // The Authority Plane's next change, a token revoked, recorded and sealed on the Host and not
    // shipped: the day it is in is lost, and another revocation follows it. A change of permissions
    // would not do: it moves the Identity Sources, and the Host registers and ships at once.
    let trail = whole_dir
        .join(permguard_host::spaces::DIRECTORY)
        .join(authority_id.to_string())
        .join("audit/trails");
    let days = trail
        .join("security")
        .join(permguard_host::audit::trail::resource_digest(
            "plane/authority",
        ));
    let config = std::fs::read_to_string(whole_dir.join("config.yml")).expect("the config");
    let unshipped = config.replace("ship_interval: 2s", "ship_interval: 4m");
    assert_ne!(unshipped, config);
    let revoke = || {
        // The administrator's own token, obtained by the read before when none is kept.
        ok(&whole_dir, ports, &["authority", "whoami"]);
        ok(&whole_dir, ports, &["authority", "token", "revoke"]);
    };
    let kept_of_authority = || {
        kept_trails(&whole_dir, &host_id)
            .into_iter()
            .find(|(held, name, _)| {
                *held == Some(*authority_id.as_bytes()) && name == "security:plane/authority"
            })
            .map(|(_, _, last)| last)
    };
    whole.stop();
    std::fs::write(whole_dir.join("config.yml"), &unshipped).expect("the config writes");
    whole = start(&whole_dir, true);
    // The start's own passes may ship a revocation: another is made until one stays behind.
    let recorded = (0..5).any(|_| {
        let before = sealed_on_the_host(&trail);
        revoke();
        let sealed = wait_for(&[&whole_dir], "the revocation sealed on the Host", || {
            sealed_on_the_host(&trail).filter(|sealed| Some(*sealed) > before)
        });
        std::thread::sleep(Duration::from_secs(3));
        kept_of_authority().is_some_and(|kept| kept < sealed)
    });
    assert!(recorded, "a revocation recorded and not shipped");
    whole.stop();
    let lost = day_files(&days);
    for (day, _) in &lost {
        std::fs::remove_file(day).expect("the day is lost");
    }
    std::fs::write(whole_dir.join("config.yml"), &config).expect("the config writes");
    whole = start(&whole_dir, true);
    revoke();
    let tls = permguard_client::TlsOptions {
        ca_file: Some(whole_dir.join("tls/ca.pem")),
        cert_file: Some(whole_dir.join("tls/developer.pem")),
        key_file: Some(whole_dir.join("tls/developer.key")),
        ..permguard_client::TlsOptions::default()
    };
    let audit = permguard_client::audit::AuditClient::new(
        &format!("https://audit-plane.localhost:{}", ports.audit),
        &tls,
        Box::new(permguard_peer_client::narrate::Silent),
    )
    .expect("a client");
    let host_text = host_id.hyphenated();
    let shown = wait_for(
        &[&whole_dir],
        "the Audit Plane shows what the Authority Plane's trail lost",
        || {
            let export = audit.recovery_export(&host_text).ok()?;
            ["gaps", "behind", "audit_rollback"]
                .iter()
                .all(|member| {
                    export["completeness"][member]
                        .as_array()
                        .is_some_and(|shown| !shown.is_empty())
                })
                .then_some(export)
        },
    );
    for member in ["behind", "audit_rollback"] {
        for trail in shown["completeness"][member].as_array().expect("a list") {
            assert_eq!(trail["plane_id"], authority_id.to_string(), "{shown}");
        }
    }

    // The copy restored `dr`, the claim raised, then reconciled against the Audit Plane that runs.
    let boot = permguard_host_core::records::Boot::decode(
        &std::fs::read(copy_dir.join("host/identity/BOOT")).expect("a start recorded"),
    )
    .expect("a BOOT");
    permguard_host_core::storage::volume::set_claim(&copy_dir, boot.generation + 1)
        .expect("claimed");
    let volume = copy_dir.display().to_string();
    let config = copy_dir.join("config.yml").display().to_string();
    let plan = copy_dir.join("restore.plan").display().to_string();
    for line in [
        vec![
            "permguard",
            "restore",
            "plan",
            "--volume",
            &volume,
            "--server-config",
            &config,
            "--mode",
            "dr",
            "--reason",
            "the volume is lost",
            "--out",
            &plan,
        ],
        vec![
            "permguard",
            "restore",
            "run",
            "--volume",
            &volume,
            "--server-config",
            &config,
            "--mode",
            "dr",
            "--confirm-file",
            &plan,
        ],
    ] {
        offline(
            &copy_dir,
            &line.into_iter().map(str::to_owned).collect::<Vec<_>>(),
        );
    }
    let mut line = vec!["permguard".to_owned()];
    line.extend(credential(&whole_dir, ports));
    line.extend(
        [
            "restore",
            "reconcile",
            "--volume",
            &volume,
            "--server-config",
            &config,
            "-o",
            "json",
        ]
        .map(str::to_owned),
    );
    let reconcile = || {
        let reconciled = offline_answer(&copy_dir, &line);
        let said = format!(
            "{}\n{}",
            String::from_utf8_lossy(&reconciled.stdout),
            String::from_utf8_lossy(&reconciled.stderr)
        );
        let held = permguard_host_core::storage::volume::hold(&copy_dir).expect("held");
        let marker = permguard_host::restore::VolumeRestore(&held)
            .load()
            .expect("reads")
            .expect("restored");
        (reconciled.status.success(), said, marker)
    };
    let (settled, said, marker) = reconcile();
    assert!(!settled, "{said}");
    assert!(marker.awaits(authority_id), "{said}");
    assert!(said.contains("recovery_uncertain"), "{said}");
    assert!(said.contains("security:plane/authority"), "{said}");
    assert!(
        !said.contains("not_known_again"),
        "a space that does not serve yet: {said}"
    );
    assert_eq!(
        marker
            .settled(control_id)
            .map(|settled| settled.settlement.as_str()),
        Some("reconciled"),
        "a space whose trails are whole: {said}"
    );

    // The same document over gRPC, to the same certificate.
    let over_rest = audit.recovery_export(&host_text).expect("over REST");
    let over_grpc = exported_over_grpc(ports, &tls, &host_text);
    assert_eq!(over_grpc.plane_id, authority_id.to_string());
    let completeness = over_grpc.completeness.expect("what it shows missing");
    let same = |rest: &serde_json::Value, grpc: serde_json::Value, what: &str| {
        // When the heartbeat that stated it was heard moves between the two reads.
        let mut rest = rest.clone();
        for held in rest.as_array_mut().expect("a list") {
            held.as_object_mut().expect("an object").remove("stated_at");
        }
        assert_eq!(rest, grpc, "{what}");
    };
    let rest = &over_rest["completeness"];
    same(
        &rest["gaps"],
        completeness
            .gaps
            .iter()
            .map(|gap| {
                serde_json::json!({
                    "trail": gap.trail, "from_seq": gap.from_seq, "to_seq": gap.to_seq,
                    "to_record": gap.to_record, "through_seq": gap.through_seq,
                    "through_record": gap.through_record,
                })
            })
            .collect(),
        "gaps",
    );
    same(
        &rest["forks"],
        completeness
            .forks
            .iter()
            .map(|fork| {
                serde_json::json!({
                    "trail": fork.trail, "at_seq": fork.at_seq, "batch": fork.batch,
                })
            })
            .collect(),
        "forks",
    );
    same(
        &rest["behind"],
        completeness
            .behind
            .iter()
            .map(|behind| {
                serde_json::json!({
                    "trail": behind.trail, "plane_id": behind.plane_id, "class": behind.class,
                    "resource": behind.resource, "host_last_seq": behind.host_last_seq,
                    "host_last_record": behind.host_last_record,
                    "host_checkpoint": behind.host_checkpoint,
                    "kept_last_seq": behind.kept_last_seq, "unreadable": behind.unreadable,
                })
            })
            .collect(),
        "behind",
    );
    same(
        &rest["audit_rollback"],
        completeness
            .audit_rollback
            .iter()
            .map(|rolled| {
                serde_json::json!({
                    "trail": rolled.trail, "plane_id": rolled.plane_id, "class": rolled.class,
                    "resource": rolled.resource, "acknowledged": rolled.acknowledged,
                    "kept": rolled.kept,
                })
            })
            .collect(),
        "audit_rollback",
    );

    // The day put back as it was, before what the Host wrote since; shipped, the trail is whole.
    whole.stop();
    for (day, mut bytes) in lost {
        bytes.extend(std::fs::read(&day).unwrap_or_default());
        std::fs::write(&day, bytes).expect("put back");
    }
    whole = start(&whole_dir, true);
    wait_saying(
        &[&whole_dir],
        "the Authority Plane's trail whole at the Audit Plane",
        Duration::from_secs(120),
        || {
            let export = audit
                .recovery_export(&host_text)
                .map_err(|error| format!("no recovery export: {error}"))?;
            for member in ["behind", "audit_rollback"] {
                let shown = &export["completeness"][member];
                if !shown.as_array().is_some_and(Vec::is_empty) {
                    return Err(format!("{member} shows {shown}"));
                }
            }
            sealed_number(&whole_dir, &host_id, authority_id.as_bytes())
                .ok_or_else(|| "no sealed security number is read of its store".to_owned())
        },
    );
    let (settled, said, marker) = reconcile();
    assert!(settled, "{said}");
    // The Authority Plane serves again, and what it does not know again is said, with what to do.
    let of_authority = said
        .find(&authority_id.to_string())
        .map(|at| &said[at..])
        .expect("the Authority Plane's space");
    for told in [
        "\"not_known_again\"",
        "first token after the snapshot",
        "its key is not denied under another certificate",
        "give a new key to whoever had a certificate revoked since the snapshot",
        "permguard authority revocations revoke-host",
    ] {
        assert!(of_authority.contains(told), "{told}: {said}");
    }
    assert_eq!(
        said.matches("\"not_known_again\"").count(),
        1,
        "of the Authority Plane alone: {said}"
    );
    for (space, what) in [
        (PlaneId::HOST, "the Host's own space"),
        (control_id, "the Control Plane"),
        (authority_id, "the Authority Plane"),
    ] {
        assert_eq!(
            marker
                .settled(space)
                .map(|settled| settled.settlement.as_str()),
            Some("reconciled"),
            "{what}: {said}"
        );
    }
    // The Authority Plane's export was read by the recovery principal, and recorded.
    assert!(
        logged(&whole_dir).contains("audit.recovery.read"),
        "the recovery read recorded"
    );

    // A recovery principal's certificate alone: the restored Authority Plane's export, and no
    // other read. The developer's, which the Audit Plane's Host maps to no principal of its own.
    let export = audit
        .recovery_export(&host_text)
        .expect("the recovery principal reads the export");
    assert_eq!(export["plane_id"], authority_id.to_string());
    assert!(
        !export["trails"].as_array().expect("trails").is_empty(),
        "{export}"
    );
    let refused = audit
        .hosts(Some(&host_text), None)
        .expect_err("every other read asks a token");
    assert_eq!(refused.reason, "unauthenticated", "{refused}");
    let refused = audit
        .export("platform", "sha256:00")
        .expect_err("a trail's export asks a token");
    assert_eq!(refused.reason, "unauthenticated", "{refused}");
    let anonymous = permguard_client::audit::AuditClient::new(
        &format!("https://audit-plane.localhost:{}", ports.audit),
        &permguard_client::TlsOptions {
            ca_file: Some(whole_dir.join("tls/ca.pem")),
            ..permguard_client::TlsOptions::default()
        },
        Box::new(permguard_peer_client::narrate::Silent),
    )
    .expect("a client");
    let refused = anonymous
        .recovery_export(&host_text)
        .expect_err("no certificate, no recovery read");
    assert_eq!(refused.reason, "unauthenticated", "{refused}");
    whole.stop();
}
