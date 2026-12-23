// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Host that runs the Audit and Inventory Planes in its own process enrolls and registers at
//! them in process, and the Audit Plane reports a revoked Host's keys to the Authority Plane
//! (`req1-iam-community.md` Key registration, Audit Plane, Inventory Plane, Revocation; SEC-019,
//! SEC-003, SEC-047).
//!
//! The all-in-one runs the Platform, Authority, Audit, Control, Data and Inventory Planes. The
//! development administrator gives the rights of the specification's table: the Host toward the
//! Audit and the Inventory Plane, each Plane's space toward the Audit Plane, and the Audit,
//! Inventory and Control Planes toward the Authority Plane. Then, with nothing else done:
//!
//! 1. the Host is enrolled at both Planes, with its own token, and the keys of its own space and of
//!    every space but the Audit and the Platform Plane's are registered at the Audit Plane, each
//!    with its own token, read back from what each Plane keeps and from what the Host keeps;
//! 2. the administrator revokes the Host at the Authority Plane;
//! 3. the Audit Plane learns it from the Authority Plane's revocations, refuses the Host, and
//!    reports its keys, which the Authority Plane lists as reported and denies: no token is issued
//!    to the credential of the Host or of a space it registered;
//! 4. the Inventory Plane learns it from the same revocations, read with its own token, and
//!    refuses the Host.

#![allow(clippy::expect_used)]

mod support;

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

use permguard_client::credentials::{CredentialFiles, Listener};
use permguard_client::tls::{ServerTrusted, TlsOptions};
use permguard_client::token_source::{AuthorityPlane, Credentials, Renewal, TokenSource};
use permguard_core::identifier::{Identifier, Kind};
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};
use permguard_host::membership::registration::host::RegisteredStore as _;
use permguard_host::membership::registration::registrar::{
    RegistrationStore as _, Registry, space_key,
};
use permguard_host::membership::registration::store::{VolumeRegistered, VolumeRegistrations};
use permguard_host::spaces::PlaneId;

const PREFIX: &str = "permguard://localhost/global/local";
const AUTHORITY_PLANE: &str = "permguard://localhost/global/local/authority-plane";
const AUDIT_PLANE: &str = "permguard://localhost/global/local/audit-plane";
const INVENTORY_PLANE: &str = "permguard://localhost/global/local/inventory-plane";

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

/// The ports the test reaches: the Platform Plane and the Authority Plane.
#[derive(Clone, Copy)]
struct Ports {
    platform: u16,
    authority: u16,
}

/// The six Planes in one process: the Host's registrations every five seconds, the Audit Plane's
/// reading of the revocations every two, each within the Authority Plane's per-client rate of
/// `/token` while the rights are not given yet.
fn configure(dir: &Path) -> Ports {
    let ports = Ports {
        platform: free_port(),
        authority: free_port(),
    };
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{host}\n\
             runtime:\n  planes: [platform, authority, audit, control, data, inventory]\n\
             {platform}\
             audit:\n  ship_interval: 5s\n\
             revocation:\n  refresh: 2s\n\
             authorityPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{authority}, public_url: \"https://localhost:{authority}\", tls: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }} }}\n\
             operations:\n\
             \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
             \x20 secrets: {{ provider: directory }}\n\
             auditPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{audit}, tls: {{ cert: tls/audit-plane.pem, key: tls/audit-plane.key }} }}\n\
             controlPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{control} }}\n\
             dataPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{data} }}\n\
             inventoryPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{inventory} }}\n",
            host = free_port(),
            platform = support::platform(
                ports.platform,
                &format!("https://localhost:{}", ports.authority), &support::SHARED
            ),
            authority = ports.authority,
            audit = free_port(),
            control = free_port(),
            data = free_port(),
            inventory = free_port(),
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

/// What the process logged, for a failure's message.
fn logged(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("stdout.log")).unwrap_or_default()
}

/// Runs the CLI with `args` as the development administrator, finding the Authority Plane through
/// the Platform Plane, and answers its report; a refusal fails the test.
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
        "{args:?}: {}\n{}",
        String::from_utf8_lossy(&captured.stderr),
        logged(dir)
    );
    serde_json::from_slice(&captured.stdout).unwrap_or(serde_json::Value::Null)
}

/// The credential files of the development certificate `stem`, under `tls/`.
fn credential(dir: &Path, stem: &str) -> CredentialFiles {
    CredentialFiles::new(
        dir.join(format!("tls/{stem}.pem")),
        dir.join(format!("tls/{stem}.key")),
    )
}

/// What reaches the Authority Plane: its server proved under the volume's anchor.
fn anchored(dir: &Path) -> TlsOptions {
    TlsOptions {
        server_trust: Some(ServerTrusted(Arc::new(UnderAnchor::new(
            Arc::new(PlatformAnchor::read(&dir.join("tls/ca.pem")).expect("the anchor")),
            Identifier::parse(AUTHORITY_PLANE).expect("an identifier"),
        )))),
        ..TlsOptions::default()
    }
}

/// The tokens of the credential `stem` at the Authority Plane.
fn source(dir: &Path, ports: Ports, stem: &str) -> Arc<TokenSource> {
    Arc::new(
        TokenSource::new(
            AuthorityPlane::at(&format!("https://localhost:{}", ports.authority)),
            Credentials::Certificate(credential(dir, stem)),
            None,
            Renewal::Cli,
            anchored(dir),
        )
        .expect("a source"),
    )
}

/// The Authority Plane's REST API, as the development administrator calls it with its token.
fn administrator(dir: &Path, ports: Ports) -> permguard_client::http::Client {
    permguard_client::http::Client::new(
        Duration::from_secs(10),
        TlsOptions {
            authorizer: Some(source(dir, ports, "administrator").toward(Some(AUTHORITY_PLANE))),
            ..anchored(dir)
        },
        true,
    )
    .expect("a client")
}

/// The Plane of `kind` on the volume: its plane id and identifier.
fn space(dir: &Path, kind: Kind) -> (PlaneId, Identifier) {
    let space = permguard_host::spaces::space_at(dir, kind)
        .expect("the space registry reads")
        .unwrap_or_else(|| panic!("a space of kind {kind:?}"));
    (space.plane_id(), space.identifier().clone())
}

/// The registry the coordinating space of `kind` keeps.
fn registry(dir: &Path, kind: Kind) -> Registry {
    VolumeRegistrations::new(dir, space(dir, kind).0)
        .load()
        .expect("the registrations read")
}

/// Waits until `done` holds, at most a minute, failing with `what` and the process's log.
fn wait_until(dir: &Path, what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(
            Instant::now() < deadline,
            "{what}, never seen:\n{}",
            logged(dir)
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The rights of the specification's table (Rights), given again through the API as an
/// administrator gives them: the Host toward the Audit and the Inventory Plane, the spaces that
/// ship their trail toward the Audit Plane, and the coordinators that read the revocations, the
/// Audit, Inventory and Control Planes, toward the Authority Plane.
fn give_rights(dir: &Path, ports: Ports) {
    let host_prefix = format!("{PREFIX}/host/");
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
            &format!("{PREFIX}/control-plane/"),
            AUDIT_PLANE,
            "audit-member@plane/audit/*",
        ),
        (
            &format!("{PREFIX}/data-plane/"),
            AUDIT_PLANE,
            "audit-member@plane/audit/*",
        ),
        (AUTHORITY_PLANE, AUDIT_PLANE, "audit-member@plane/audit/*"),
        (INVENTORY_PLANE, AUDIT_PLANE, "audit-member@plane/audit/*"),
        (AUDIT_PLANE, AUTHORITY_PLANE, "key-reporter@plane/authority"),
        // Every Control Plane reads the Hosts revoked for the memberships it coordinates
        // (D-WP24a-6).
        (
            &format!("{PREFIX}/control-plane/"),
            AUTHORITY_PLANE,
            "key-reporter@plane/authority",
        ),
        // The Inventory Plane reads the Hosts revoked with its own token (D-WP88-3).
        (
            INVENTORY_PLANE,
            AUTHORITY_PLANE,
            "key-reporter@plane/authority",
        ),
    ] {
        cli(
            dir,
            ports,
            &[
                "authority",
                "rights",
                "set",
                identifier,
                "--resource",
                resource,
                "--scope",
                scope,
            ],
        );
    }
}

/// The Host, and the spaces that register at the Audit Plane: every one but the Audit and the
/// Platform Plane's, each under its own plane id, the Host's own among them.
fn registering(dir: &Path) -> (Identifier, Vec<(PlaneId, Identifier)>) {
    let host = permguard_host::credential::identifier_of(&dir.join("tls/host.pem"))
        .expect("the Host's credential");
    let spaces = [
        Kind::AuthorityPlane,
        Kind::ControlPlane,
        Kind::DataPlane,
        Kind::InventoryPlane,
    ]
    .into_iter()
    .map(|kind| space(dir, kind))
    .chain([(PlaneId::HOST, host.clone())])
    .collect();
    (host, spaces)
}

/// The key the Audit Plane's registry holds the space `plane_id` of this test's Host under.
fn held_key(dir: &Path, plane_id: &PlaneId) -> String {
    let host = permguard_host::credential::identifier_of(&dir.join("tls/host.pem"))
        .expect("the Host's credential");
    space_key(
        host.name().expect("a Host's name").as_str(),
        &plane_id.to_string(),
    )
}

/// Whether every space of `registering` is registered at the Audit Plane, and its acknowledgement
/// kept by the Host, which writes it once the call returns.
fn acknowledged(dir: &Path, registering: &[(PlaneId, Identifier)]) -> bool {
    let held = registry(dir, Kind::AuditPlane);
    let Ok(kept) = VolumeRegistered::new(dir).load() else {
        return false;
    };
    registering.iter().all(|(plane_id, _)| {
        held.spaces
            .get(&held_key(dir, plane_id))
            .is_some_and(|held| {
                kept.coordinators
                    .get(AUDIT_PLANE)
                    .and_then(|at| at.spaces.get(&plane_id.to_string()))
                    .and_then(|at| at.acknowledged.as_deref())
                    == Some(held.digest.as_str())
            })
    })
}

#[cfg(unix)]
#[test]
#[ignore = "WP-07: it gives identities their assignments with `authority rights set` or `delete`, whose route WP-03 removed with the rights table; the identities' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn sec_019_sec_003_sec_047_the_host_registers_in_process_and_its_keys_are_reported_once_revoked() {
    let dir = std::env::temp_dir().join(format!("permguard-shared-planes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    let ports = configure(&dir);
    let _running = start(&dir);

    give_rights(&dir, ports);

    let (host, registering) = registering(&dir);
    let host_id = host.name().expect("a Host's name").as_str().to_owned();
    let registered = || acknowledged(&dir, &registering);
    wait_until(
        &dir,
        "every space's keys registered at the Audit Plane and acknowledged",
        registered,
    );

    // SEC-019: each space registered on the Host enrolled first with its own credential, under
    // its own identifier, with the keys of its key sets; none of the Audit or Platform Plane.
    let audit = registry(&dir, Kind::AuditPlane);
    let enrolled = &audit.hosts[&host_id];
    assert_eq!(enrolled.identifier, host.to_string());
    assert_eq!(enrolled.revoked_at, None);
    for (plane_id, identifier) in &registering {
        let held = &audit.spaces[&space_key(&host_id, &plane_id.to_string())];
        assert_eq!(held.host_id, host_id, "{identifier}");
        assert_eq!(held.identifier, identifier.to_string());
        assert_eq!(
            held.generation_kind, "claim",
            "{identifier}: a Host on a volume"
        );
    }
    for kind in [Kind::AuditPlane, Kind::PlatformPlane] {
        assert!(
            !audit.spaces.contains_key(&space(&dir, kind).0.to_string()),
            "{kind:?} registers nowhere"
        );
    }
    let purposes: BTreeSet<&str> = audit
        .keys
        .values()
        .map(|holder| holder.purpose.as_str())
        .collect();
    assert_eq!(
        purposes,
        BTreeSet::from([
            "authority.tokens",
            "authority.trust",
            "control.attest",
            "data.attest",
            "host.operations",
        ])
    );
    // The Inventory Plane takes the Host's enrollment alone, on a pass of its own: waited for, and
    // its acknowledgement too, which the Host keeps once the call returns.
    wait_until(&dir, "the Host enrolled at the Inventory Plane", || {
        registry(&dir, Kind::InventoryPlane)
            .hosts
            .contains_key(&host_id)
            && VolumeRegistered::new(&dir)
                .load()
                .is_ok_and(|kept| kept.coordinators.contains_key(INVENTORY_PLANE))
    });
    let inventory = registry(&dir, Kind::InventoryPlane);
    assert_eq!(inventory.hosts[&host_id].identifier, host.to_string());
    assert!(inventory.spaces.is_empty());
    // SEC-047: the Host enrolled and registered at the Audit and the Inventory Plane its Platform
    // Plane names, and nowhere else; what it keeps is what each acknowledged.
    let kept = VolumeRegistered::new(&dir)
        .load()
        .expect("the Host's state");
    assert_eq!(
        kept.coordinators
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([AUDIT_PLANE, INVENTORY_PLANE])
    );
    for (plane_id, identifier) in &registering {
        let at = &kept.coordinators[AUDIT_PLANE].spaces[&plane_id.to_string()];
        assert_eq!(
            at.acknowledged.as_deref(),
            Some(
                audit.spaces[&space_key(&host_id, &plane_id.to_string())]
                    .digest
                    .as_str()
            ),
            "{identifier}"
        );
        assert!(at.pending.is_none(), "{identifier}");
    }

    // Every Plane here runs on the one Host about to be revoked: once the Audit Plane learns it, it
    // reports every key the Host's spaces registered, the Inventory Plane's own among them, and the
    // Inventory Plane, its key denied, reads nothing more. So the Audit Plane's read is taken away
    // first, and given back once the Inventory Plane has learnt the Host revoked: each learns it in
    // turn, whichever of their passes comes first.
    cli(
        &dir,
        ports,
        &[
            "authority",
            "rights",
            "delete",
            AUDIT_PLANE,
            "--resource",
            AUTHORITY_PLANE,
        ],
    );

    // The Host is revoked at the Authority Plane.
    let client = administrator(&dir, ports);
    let endpoint =
        permguard_client::Endpoint::parse(&format!("https://localhost:{}", ports.authority))
            .expect("an endpoint");
    let revoked = client
        .request_keyed(
            &endpoint,
            "POST",
            "/authority/v1/revocations/hosts",
            Some(&serde_json::json!({ "identifier": host.to_string() }).to_string()),
            "revoke-the-host",
        )
        .expect("the revocation is answered");
    assert_eq!(revoked.status, 200, "{}", revoked.body);

    // SEC-003: the Inventory Plane learns it too, and refuses the Host from then on.
    wait_until(&dir, "the Host revoked at the Inventory Plane", || {
        registry(&dir, Kind::InventoryPlane)
            .hosts
            .get(&host_id)
            .is_some_and(|held| held.revoked_at.is_some())
    });

    cli(
        &dir,
        ports,
        &[
            "authority",
            "rights",
            "set",
            AUDIT_PLANE,
            "--resource",
            AUTHORITY_PLANE,
            "--scope",
            "key-reporter@plane/authority",
        ],
    );

    // SEC-003: the Audit Plane learns it, refuses the Host from then on, and reports every
    // credential key a registration of it proved, until the Authority Plane acknowledges them.
    wait_until(&dir, "the revoked Host's keys reported", || {
        registry(&dir, Kind::AuditPlane)
            .hosts
            .get(&host_id)
            .is_some_and(|held| held.revoked_at.is_some() && held.reported)
    });
    let reported: BTreeSet<String> = registry(&dir, Kind::AuditPlane)
        .credentials
        .into_keys()
        .collect();
    assert_eq!(
        reported.len(),
        registering.len(),
        "one credential key a space"
    );
    let listed = client
        .get(&endpoint, "/authority/v1/revocations?page_size=1000")
        .expect("the revocations are answered");
    assert_eq!(listed.status, 200, "{}", listed.body);
    let listed: serde_json::Value = serde_json::from_str(&listed.body).expect("JSON");
    let revocations = listed["revocations"].as_array().expect("revocations");
    assert!(
        revocations
            .iter()
            .any(|held| held["revoked"] == "host" && held["identifier"] == host.to_string()),
        "{listed}"
    );
    let keys: BTreeSet<String> = revocations
        .iter()
        .filter(|held| {
            held["revoked"] == "key"
                && held["identifier"] == host.to_string()
                && held.get("authority").is_none()
        })
        .filter_map(|held| held["thumbprint"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(keys, reported, "every key reported, by the revoked Host");

    // The keys reported are denied: no token for the Host's credential or a space's it
    // registered, toward any destination.
    for stem in ["host", "data-plane", "control-plane"] {
        let refused = source(&dir, ports, stem).token(Some(AUDIT_PLANE), Listener::Mtls, None);
        assert!(refused.is_err(), "{stem}: its key is denied");
    }
}

/// SEC-007 and SEC-019 (`req1-iam-community.md` Key registration, Restore and clone; D-720): a
/// Host started again on its own volume, a new boot under the claim generation it held, while
/// the boot before it shipped its trails to the Audit Plane under a token not yet expired, is
/// held as a clone: a space whose trail shipped is refused `registration_clone`, never
/// `registration_stale` (D-668), the registration of the boot before kept, and the new boot ships
/// nothing of it until that session ends, the token's life later; a space with no live session
/// registers again at once, the next in its chain under the claim held.
#[cfg(unix)]
#[test]
#[ignore = "WP-07: it gives identities their assignments with `authority rights set` or `delete`, whose route WP-03 removed with the rights table; the identities' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn sec_007_sec_019_a_host_started_again_while_its_last_boot_ships_is_a_clone_until_that_session_ends()
 {
    let dir = std::env::temp_dir().join(format!(
        "permguard-shared-planes-restart-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    let ports = configure(&dir);
    let running = start(&dir);
    give_rights(&dir, ports);
    let (_, registering) = registering(&dir);
    wait_until(&dir, "every space registered at its first start", || {
        acknowledged(&dir, &registering)
    });
    // The boot before ships: its stream is a live session at the Audit Plane.
    let host = permguard_host::credential::identifier_of(&dir.join("tls/host.pem"))
        .expect("the Host's credential");
    let host_id = permguard_host::secrets::parse_uuid(host.name().expect("a Host's name").as_str())
        .expect("a host_id");
    wait_until(&dir, "the Host's trails shipped", || {
        use permguard_audit_plane::store::Store as _;
        let Ok(Some(audit)) = permguard_host::spaces::space_at(&dir, Kind::AuditPlane) else {
            return false;
        };
        permguard_host::spaces::state_dir(&dir, &audit)
            .ok()
            .and_then(|data| {
                permguard_audit_plane::store::files::FileStore::open(
                    data,
                    permguard_host::storage::journal::Options::default(),
                )
                .ok()
            })
            .is_some_and(|store| {
                store
                    .host_trails(&host_id)
                    .is_ok_and(|trails| !trails.is_empty())
            })
    });
    let before = registry(&dir, Kind::AuditPlane).spaces;

    // A plain restart: the process stops and starts again on the same volume, its claim unchanged.
    drop(running);
    let _running = start(&dir);
    wait_until(&dir, "the new boot refused as a clone", || {
        logged(&dir).contains("registration_clone")
    });
    // The window a crash leaves is reported, `degraded: registration_clone` (D-941).
    wait_until(&dir, "the clone window reported", || {
        logged(&dir).contains("host.registration_clone_window")
    });
    // A space whose trail the boot before shipped keeps that boot's registration; one it had not
    // shipped yet holds no live session, and its next registration continues its chain at once.
    let after = registry(&dir, Kind::AuditPlane).spaces;
    for (plane_id, identifier) in &registering {
        let space = held_key(&dir, plane_id);
        let (first, again) = (&before[&space], &after[&space]);
        if again.boot_id == first.boot_id {
            continue;
        }
        assert_eq!(
            (again.generation_kind.as_str(), again.generation),
            (first.generation_kind.as_str(), first.generation),
            "{identifier}: the claim held"
        );
        let registration = permguard_host::membership::registration::record::Registration::decode(
            &again.bytes().expect("held"),
        )
        .expect("reads");
        assert_eq!(
            registration
                .body()
                .previous
                .as_ref()
                .map(ToString::to_string),
            Some(first.digest.clone()),
            "{identifier}: the next in its chain"
        );
    }
    let own = held_key(&dir, &PlaneId::HOST);
    assert_eq!(
        after[&own].boot_id, before[&own].boot_id,
        "the Host's own space, whose trail shipped, keeps the boot before"
    );
    assert!(
        !logged(&dir).contains("registration_stale"),
        "no registration refused stale:\n{}",
        logged(&dir)
    );
}

/// Key registration ("once the last holder's session has ended, closed or past its lease"),
/// D-941: a Host stopped gracefully ends its boot's `audit.ship` sessions at its Audit Plane
/// before it exits, recorded, so started again on its own volume its new boot registers at once,
/// the Host's own space and every space whose trail shipped, never refused as a clone; a crash
/// keeps the window (the test above).
#[cfg(unix)]
#[test]
#[ignore = "WP-07: it gives identities their assignments with `authority rights set` or `delete`, whose route WP-03 removed with the rights table; the identities' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn a_host_stopped_gracefully_registers_its_next_boot_at_once() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-shared-planes-graceful-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    let ports = configure(&dir);
    let mut running = start(&dir);
    give_rights(&dir, ports);
    let (_, registering) = registering(&dir);
    wait_until(&dir, "every space registered at its first start", || {
        acknowledged(&dir, &registering)
    });
    let own = held_key(&dir, &PlaneId::HOST);
    let host = permguard_host::credential::identifier_of(&dir.join("tls/host.pem"))
        .expect("the Host's credential");
    let host_id = permguard_host::secrets::parse_uuid(host.name().expect("a Host's name").as_str())
        .expect("a host_id");
    wait_until(&dir, "the Host's trails shipped", || {
        use permguard_audit_plane::store::Store as _;
        let Ok(Some(audit)) = permguard_host::spaces::space_at(&dir, Kind::AuditPlane) else {
            return false;
        };
        permguard_host::spaces::state_dir(&dir, &audit)
            .ok()
            .and_then(|data| {
                permguard_audit_plane::store::files::FileStore::open(
                    data,
                    permguard_host::storage::journal::Options::default(),
                )
                .ok()
            })
            .is_some_and(|store| {
                store
                    .host_trails(&host_id)
                    .is_ok_and(|trails| !trails.is_empty())
            })
    });
    let before = registry(&dir, Kind::AuditPlane).spaces;

    // A change of the Hosts' rights revokes every token of theirs (Revocation): once the Audit
    // Plane holds the revocation, past `revocation.refresh`, the Host's last word at the stop is
    // refused with the token it holds, and asks a new one.
    cli(
        &dir,
        ports,
        &[
            "authority",
            "rights",
            "set",
            &format!("{PREFIX}/host/"),
            "--resource",
            &format!("{PREFIX}/control-plane/local"),
            "--scope",
            "hosts.enroll@plane/control/*",
        ],
    );
    std::thread::sleep(Duration::from_secs(6));

    // A graceful stop: the process is asked to stop, and does.
    let stopped = std::process::Command::new("kill")
        .args(["-TERM", &running.0.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(stopped.success());
    let deadline = Instant::now() + Duration::from_secs(60);
    while running.0.try_wait().expect("waits").is_none() {
        assert!(Instant::now() < deadline, "the Host did not stop");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        logged(&dir).contains("host.audit_ship_closed"),
        "the sessions ended at the stop:\n{}",
        logged(&dir)
    );
    drop(running);

    let _running = start(&dir);
    wait_until(
        &dir,
        "the Host's own space registered under its new boot",
        || {
            registry(&dir, Kind::AuditPlane)
                .spaces
                .get(&own)
                .is_some_and(|again| again.boot_id != before[&own].boot_id)
        },
    );
    assert!(
        !logged(&dir).contains("registration_clone"),
        "no space refused as a clone:\n{}",
        logged(&dir)
    );
}
