// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Deleting a tenant on a Control Plane, through the CLI, over both transports
//! (`req1-iam-community.md` Tenants on the volume, steps 1, 2 and 6; Tenants, a deletion ends three
//! times; SEC-024, SEC-039).
//!
//! The development administrator, with its certificate, finds the Authority Plane through the
//! Platform Plane, creates a zone of a tenant and fences it `deleting`; `gc tenant plan` and `run`,
//! through the Host's Operations API under the recovery principal, are refused
//! `deletion_incomplete` until the sequence holds, and for the fixed tenants; then the run leaves
//! the tenant's tombstone, its directories are gone and another tenant's kept, `zones create`
//! under it answers `tenant_deleted`, and `tenants fence status` says it is deleted.

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

const CONTROL_PLANE: &str = "permguard://localhost/global/local/control-plane/local";
const ADMINISTRATOR: &str = "permguard://localhost/global/local/authority-plane/tenants/administration/identity/administrator";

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

impl Running {
    /// Asked to stop as an orchestrator asks, SIGTERM, then waited for: the volume is released
    /// whole, the processes the runtime started with it.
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

/// The ports of the process: the Platform Plane, the Authority Plane, the Control Plane and the
/// Host's Operations API.
#[derive(Clone, Copy)]
struct Ports {
    platform: u16,
    authority: u16,
    control: u16,
    operations: u16,
}

/// The Platform, Authority and Control Planes, each listener over HTTP and gRPC; the Control Plane
/// and the Operations API ask for a credential.
fn configure(dir: &Path) -> Ports {
    let ports = Ports {
        platform: free_port(),
        authority: free_port(),
        control: free_port(),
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
             tls: {{ cert: tls/server.pem, key: tls/server.key, client_auth: credential }}\n\
             public:\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
             runtime:\n  planes: [platform, authority, control]\n\
             {platform}\
             authorityPlane:\n  public:\n    {authority}\n\
             operations:\n\
             \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
             \x20 secrets: {{ provider: directory }}\n\
             \x20 audit: {{ pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"v1\" }} }}\n\
             controlPlane:\n  public:\n    {control}\n",
            host = free_port(),
            operations = ports.operations,
            platform = support::platform(
                ports.platform,
                &format!("https://localhost:{}", ports.authority), &support::SHARED
            ),
            // The Authority Plane serves its credential, which the CLI proves under the anchor.
            authority = public(ports.authority, "authority-plane", "none"),
            control = public(ports.control, "control-plane", "credential"),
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

/// What one command line answered: its status, its report on stdout as JSON when it is one, and
/// its refusal's code on stderr.
struct Answered {
    status: u8,
    report: serde_json::Value,
    code: String,
    said: String,
}

/// Runs the CLI with `args` after the administrator's credential and the Platform Plane, under
/// `-o json`.
fn cli(dir: &Path, ports: Ports, args: &[&str]) -> Answered {
    let tls = dir.join("tls");
    let path = |name: &str| tls.join(name).display().to_string();
    let platform = format!("https://localhost:{}", ports.platform);
    // The CLI's own configuration, and the token cache beside it, this test's alone.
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

/// A command line that succeeds, and its report.
fn ok(dir: &Path, ports: Ports, args: &[&str]) -> serde_json::Value {
    let answered = cli(dir, ports, args);
    assert_eq!(answered.status, 0, "{args:?}: {}", answered.said);
    answered.report
}

/// The test the offline command line runs in, when this test binary is started for it.
const OFFLINE_CLI: &str = "an_offline_command_line_in_a_process_of_its_own";
/// The command line it runs, as a JSON array.
const OFFLINE_LINE: &str = "GC_TENANT_OFFLINE_LINE";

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

#[cfg(unix)]
#[test]
#[ignore = "WP-07: it gives identities their assignments with `authority rights set` or `delete`, whose route WP-03 removed with the rights table; the identities' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn sec_039_a_tenant_is_deleted_through_the_operations_api_over_both_transports() {
    let dir = std::env::temp_dir().join(format!("permguard-gc-tenant-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    let ports = configure(&dir);
    // The first start provisions the volume; the recovery principal, the administrator's
    // certificate, is committed offline with the server stopped, as an operator does.
    start(&dir).stop();
    let administrator = fingerprint(&dir.join("tls/administrator.pem"));
    let volume = dir.display().to_string();
    // In a process of its own: an offline command claims the volume, and its claim ends with its
    // process, before the server claims the volume again.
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
                volume,
                "--fingerprint",
                administrator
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
    let _running = start(&dir);

    // The administrator's rights toward the Control Plane: zones and fences, on every tenant.
    let rights = [
        "authority",
        "rights",
        "set",
        ADMINISTRATOR,
        "--resource",
        CONTROL_PLANE,
        "--scope",
        "zone-manager@plane/control/*",
    ];
    ok(&dir, ports, &rights);
    let space =
        permguard_host::spaces::state_at(&dir, permguard_core::identifier::Kind::ControlPlane)
            .expect("the registry reads")
            .expect("the Control Plane's space");
    let space_root = space.parent().expect("the space").to_path_buf();

    for (scheme, tenant) in [
        ("https", "0198f2aa-0000-7000-8000-0000000000a1"),
        ("grpcs", "0198f2aa-0000-7000-8000-0000000000a2"),
    ] {
        let control = format!("{scheme}://localhost:{}", ports.control);
        let host = format!("{scheme}://localhost:{}", ports.operations);
        // The first call after a change of rights may meet the token it revoked: it is dropped,
        // and the next asks a new one.
        let zones = |args: &[&str]| {
            let mut line = vec![
                "--control-plane",
                CONTROL_PLANE,
                "--control-endpoint",
                &control,
            ];
            line.extend(args);
            let first = cli(&dir, ports, &line);
            if first.status != 0 && first.code == "unauthenticated" {
                return cli(&dir, ports, &line);
            }
            first
        };
        let gc = |args: &[&str]| {
            let mut line = vec!["--host-endpoint", host.as_str()];
            line.extend(args);
            cli(&dir, ports, &line)
        };
        let plan_file = dir.join(format!("{scheme}-gc-tenant.plan"));
        let plan = |tenant: &str| {
            let _ = std::fs::remove_file(&plan_file);
            gc(&[
                "gc",
                "tenant",
                "plan",
                "--tenant",
                tenant,
                "--out",
                plan_file.to_str().expect("UTF-8"),
            ])
        };

        // A zone of the tenant, and one of `application`, kept by the deletion.
        let created = zones(&["zones", "create", "payroll", "--tenant", tenant]);
        assert_eq!(created.status, 0, "{scheme}: {}", created.said);
        let zone_id = created.report["zone"]["id"]
            .as_str()
            .or_else(|| created.report["id"].as_str())
            .expect("the zone's id")
            .to_owned();
        let kept = zones(&["zones", "create", &format!("kept-{scheme}")]);
        assert_eq!(kept.status, 0, "{scheme}: {}", kept.said);
        let theirs = space.join("tenants").join(tenant);
        assert!(theirs.is_dir(), "{scheme}: the tenant's directory");

        // The fixed tenants are never deleted; an open tenant is not being deleted.
        for fixed in ["application", "administration"] {
            let refused = plan(fixed);
            assert_ne!(refused.status, 0, "{scheme}: {fixed}");
            assert_eq!(
                refused.code, "invalid_argument",
                "{scheme}: {}",
                refused.said
            );
        }
        let refused = plan(tenant);
        assert_eq!(
            refused.code, "deletion_incomplete",
            "{scheme}: {}",
            refused.said
        );

        // Fenced `deleting`, it still holds a zone.
        let fenced = zones(&["tenants", "fence", tenant, "--state", "deleting"]);
        assert_eq!(fenced.status, 0, "{scheme}: {}", fenced.said);
        let refused = plan(tenant);
        assert_eq!(
            refused.code, "deletion_incomplete",
            "{scheme}: {}",
            refused.said
        );
        let status = zones(&["tenants", "fence", "status", tenant]);
        assert_eq!(
            status.report["fence"]["deletion"], "out_of_service",
            "{scheme}"
        );

        // Its zone deleted, the sequence holds: planned and run.
        let deleted = zones(&["zones", "delete", &zone_id, "--tenant", tenant]);
        assert_eq!(deleted.status, 0, "{scheme}: {}", deleted.said);
        let planned = plan(tenant);
        assert_eq!(planned.status, 0, "{scheme}: {}", planned.said);
        assert_eq!(planned.report["job"], "tenant");
        let ran = gc(&[
            "gc",
            "tenant",
            "run",
            "--confirm-file",
            plan_file.to_str().expect("UTF-8"),
        ]);
        assert_eq!(ran.status, 0, "{scheme}: {}", ran.said);

        // Its tombstone left in the catalog, its directories gone, another tenant's kept.
        assert!(
            space
                .join("tombstones/tenants")
                .join(format!("{tenant}.json"))
                .is_file(),
            "{scheme}: the tombstone"
        );
        for gone in [
            theirs.clone(),
            space_root.join("secrets/tenants").join(tenant),
        ] {
            assert!(!gone.exists(), "{scheme}: {} removed", gone.display());
        }
        assert!(
            space.join("tenants/application").is_dir(),
            "{scheme}: another tenant's directory stays"
        );

        // Deleted: no zone comes back under it, and its fence says so.
        let refused = zones(&["zones", "create", "again", "--tenant", tenant]);
        assert_ne!(refused.status, 0, "{scheme}");
        assert_eq!(refused.code, "tenant_deleted", "{scheme}: {}", refused.said);
        let status = zones(&["tenants", "fence", "status", tenant]);
        assert_eq!(status.status, 0, "{scheme}: {}", status.said);
        assert_eq!(
            status.report["fence"]["deletion"], "deleted",
            "{scheme}: {}",
            status.report
        );
        assert_eq!(status.report["fence"]["state"], "deleting", "{scheme}");
    }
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
            std::fs::copy(entry.path(), &target).expect("the file copies");
        }
    }
}

/// What a restore brings back of a volume: everything but the CLI's own files, the certificates
/// the test's clients hold, the runtime's log and the snapshot itself.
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
                "snapshot" | "cli" | "tls" | "config.yml" | "stderr.log"
            ) && !name.ends_with(".plan")
        })
        .collect()
}

/// Runs the offline command line `line` on the volume `dir` in a process of its own, as an
/// operator does with every instance stopped: its claim on the volume ends with its process.
fn offline(dir: &Path, line: serde_json::Value) {
    let ran = offline_answer(dir, &line);
    assert!(
        ran.status.success(),
        "{line}: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
}

/// Runs the offline command `line` on the volume in `dir`, whatever it answers.
fn offline_answer(dir: &Path, line: &serde_json::Value) -> std::process::Output {
    Command::new(std::env::current_exe().expect("this test binary"))
        .args([OFFLINE_CLI, "--exact", "--nocapture"])
        .env(OFFLINE_LINE, line.to_string())
        .env("PERMGUARD_WORKING_DIR", dir)
        .output()
        .expect("the offline command runs")
}

/// `req1-iam-community.md` Restore and clone, Tenants on the volume (SEC-039: a deleted tenant
/// never comes back by a restore): the tenant's deletion takes a number of the Control Plane's
/// `security_seq`, past the last a snapshot taken before it holds; a `dr` restore of that snapshot
/// records the snapshot's number as where `restore reconcile` starts, and the restored Authority
/// and Control Planes serve nothing until it has run, so the copy older than the tombstone never
/// brings the tenant back: its zone is not served, and no zone is created under it.
#[cfg(unix)]
#[test]
#[ignore = "WP-07: it gives identities their assignments with `authority rights set` or `delete`, whose route WP-03 removed with the rights table; the identities' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn sec_039_a_restore_older_than_a_tenants_tombstone_never_brings_it_back() {
    use permguard_host::restore::RestoreStore as _;

    let dir = std::env::temp_dir().join(format!(
        "permguard-gc-tenant-restore-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    let ports = configure(&dir);
    start(&dir).stop();
    let volume = dir.display().to_string();
    let config = dir.join("config.yml").display().to_string();
    offline(
        &dir,
        serde_json::json!([
            "permguard",
            "host",
            "grants",
            "bootstrap",
            "--volume",
            volume,
            "--fingerprint",
            fingerprint(&dir.join("tls/administrator.pem"))
        ]),
    );
    let running = start(&dir);
    ok(
        &dir,
        ports,
        &[
            "authority",
            "rights",
            "set",
            ADMINISTRATOR,
            "--resource",
            CONTROL_PLANE,
            "--scope",
            "zone-manager@plane/control/*",
        ],
    );
    let tenant = "0198f2aa-0000-7000-8000-0000000000b1";
    let control = format!("https://localhost:{}", ports.control);
    let host = format!("https://localhost:{}", ports.operations);
    let zones = |args: &[&str]| {
        let mut line = vec![
            "--control-plane",
            CONTROL_PLANE,
            "--control-endpoint",
            &control,
        ];
        line.extend(args);
        let first = cli(&dir, ports, &line);
        if first.status != 0 && first.code == "unauthenticated" {
            return cli(&dir, ports, &line);
        }
        first
    };
    let created = zones(&["zones", "create", "payroll", "--tenant", tenant]);
    assert_eq!(created.status, 0, "{}", created.said);
    let zone_id = created.report["zone"]["id"]
        .as_str()
        .or_else(|| created.report["id"].as_str())
        .expect("the zone's id")
        .to_owned();
    let fenced = zones(&["tenants", "fence", tenant, "--state", "deleting"]);
    assert_eq!(fenced.status, 0, "{}", fenced.said);
    let deleted = zones(&["zones", "delete", &zone_id, "--tenant", tenant]);
    assert_eq!(deleted.status, 0, "{}", deleted.said);
    running.stop();

    // The snapshot, taken with every instance stopped, before the tenant's tombstone.
    let snapshot = dir.join("snapshot");
    let entries = volume_entries(&dir);
    for name in &entries {
        let from = dir.join(name);
        if from.is_dir() {
            copy_tree(&from, &snapshot.join(name));
        } else {
            std::fs::create_dir_all(&snapshot).expect("the snapshot");
            std::fs::copy(&from, snapshot.join(name)).expect("copied");
        }
    }
    let space =
        permguard_host::spaces::space_at(&dir, permguard_core::identifier::Kind::ControlPlane)
            .expect("the registry reads")
            .expect("the Control Plane's space");
    let last = || {
        let held = permguard_host::storage::volume::hold(&dir).expect("the volume is held");
        permguard_host::operations::mutation::Mutations::open_offline(&held, "test")
            .expect("the journal")
            .last_security_seq(&space.plane_id())
    };
    let before = last();

    // The tenant deleted: its tombstone takes the Control Plane's next number.
    let running = start(&dir);
    let plan_file = dir.join("gc-tenant.plan");
    let gc = |args: &[&str]| {
        let mut line = vec!["--host-endpoint", host.as_str()];
        line.extend(args);
        cli(&dir, ports, &line)
    };
    let planned = gc(&[
        "gc",
        "tenant",
        "plan",
        "--tenant",
        tenant,
        "--out",
        plan_file.to_str().expect("UTF-8"),
    ]);
    assert_eq!(planned.status, 0, "{}", planned.said);
    let ran = gc(&[
        "gc",
        "tenant",
        "run",
        "--confirm-file",
        plan_file.to_str().expect("UTF-8"),
    ]);
    assert_eq!(ran.status, 0, "{}", ran.said);
    let refused = zones(&["zones", "create", "again", "--tenant", tenant]);
    assert_eq!(refused.code, "tenant_deleted", "{}", refused.said);
    running.stop();
    let tombstone = last().expect("the tombstone took a number");
    assert!(
        before.is_none_or(|before| before < tombstone),
        "the tombstone's {tombstone} is past the snapshot's {before:?}"
    );

    // The snapshot restored in place of the volume, for disaster recovery: the previous owner
    // fenced by a raised claim, then the plan and its run.
    for name in volume_entries(&dir) {
        let path = dir.join(&name);
        if path.is_dir() {
            std::fs::remove_dir_all(&path).expect("removed");
        } else {
            std::fs::remove_file(&path).expect("removed");
        }
    }
    for name in &entries {
        let from = snapshot.join(name);
        if from.is_dir() {
            copy_tree(&from, &dir.join(name));
        } else {
            std::fs::copy(&from, dir.join(name)).expect("copied back");
        }
    }
    let boot = permguard_host::identity::record::Boot::decode(
        &std::fs::read(dir.join("host/identity/BOOT")).expect("a start recorded"),
    )
    .expect("a BOOT");
    permguard_host::storage::volume::set_claim(&dir, boot.generation + 1).expect("claimed");
    let restore_plan = dir.join("restore.plan").display().to_string();
    offline(
        &dir,
        serde_json::json!([
            "permguard",
            "restore",
            "plan",
            "--volume",
            volume,
            "--server-config",
            config,
            "--mode",
            "dr",
            "--reason",
            "the tenant's tombstone is past the snapshot",
            "--out",
            restore_plan
        ]),
    );
    offline(
        &dir,
        serde_json::json!([
            "permguard",
            "restore",
            "run",
            "--volume",
            volume,
            "--server-config",
            config,
            "--mode",
            "dr",
            "--confirm-file",
            restore_plan
        ]),
    );
    let marker = {
        let held = permguard_host::storage::volume::hold(&dir).expect("the volume is held");
        permguard_host::restore::VolumeRestore(&held)
            .load()
            .expect("reads")
            .expect("restored")
    };
    let awaiting = marker
        .awaiting
        .iter()
        .find(|awaiting| awaiting.plane_id == space.plane_id())
        .expect("the Control Plane awaits reconcile");
    assert_eq!(
        awaiting.last, before,
        "reconcile starts at the snapshot's number"
    );
    assert!(awaiting.last.is_none_or(|last| last < tombstone));

    // `restore reconcile` with no Audit Plane to read the trails at proves nothing: the spaces
    // stay awaiting, `recovery_uncertain`, and only the operator's confirmation would settle them.
    let reconciled = offline_answer(
        &dir,
        &serde_json::json!([
            "permguard",
            "restore",
            "reconcile",
            "--volume",
            volume,
            "--server-config",
            config,
            "-o",
            "json"
        ]),
    );
    assert!(!reconciled.status.success(), "nothing is proved");
    let said = String::from_utf8_lossy(&reconciled.stderr);
    assert!(
        said.contains("restore_not_reconciled") && said.contains("recovery_uncertain"),
        "{said}"
    );
    let still = {
        let held = permguard_host::storage::volume::hold(&dir).expect("the volume is held");
        permguard_host::restore::VolumeRestore(&held)
            .load()
            .expect("reads")
            .expect("restored")
    };
    assert!(
        still.awaits(space.plane_id()),
        "the Control Plane still awaits"
    );

    // Restarted, the restored Planes serve nothing before `restore reconcile`: the tenant's zone
    // is not served, and no zone is created under it.
    let running = start(&dir);
    for args in [
        &["zones", "create", "again", "--tenant", tenant][..],
        &["zones", "get", &zone_id, "--tenant", tenant][..],
        &["tenants", "fence", "status", tenant][..],
    ] {
        let refused = zones(args);
        assert_ne!(refused.status, 0, "{args:?}");
        assert_eq!(
            refused.code, "restore_not_reconciled",
            "{args:?}: {}",
            refused.said
        );
    }

    // Only the operator's confirmation settles a space completeness cannot be proved for: by name,
    // with its reason, as `risk_accepted`, never as reconciled, its next epoch opened.
    drop(running);
    offline(
        &dir,
        serde_json::json!([
            "permguard",
            "restore",
            "reconcile",
            "--volume",
            volume,
            "--server-config",
            config,
            "--accept-risk",
            "no Audit Plane in this test",
            "--operator",
            "mario"
        ]),
    );
    let accepted = {
        let held = permguard_host::storage::volume::hold(&dir).expect("the volume is held");
        permguard_host::restore::VolumeRestore(&held)
            .load()
            .expect("reads")
            .expect("restored")
    };
    let settled = accepted
        .settled(space.plane_id())
        .expect("the Control Plane settled");
    assert_eq!(settled.settlement.as_str(), "risk_accepted");
    assert_eq!(settled.by, "mario");
    assert_eq!(
        settled.watermark,
        before
            .unwrap_or(permguard_core::security::SecuritySeq::FIRST)
            .next_epoch(),
        "the next epoch opened at 1"
    );
    assert!(!accepted.awaits(space.plane_id()));
}
