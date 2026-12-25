// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit and Inventory Plane of a Host on its Peer API (`req1-iam-community.md` APIs; Audit
//! Plane, `audit.ship`, Heartbeat; Inventory Plane, `inventory.report`; SEC-047): every Host ships
//! and reports there, each call with its own token, on a connection showing its credential, the
//! Peer API showing the Plane's own credential by its server name.
//!
//! The all-in-one runs the Platform, Authority, Audit, Control, Data and Inventory Planes, its Peer
//! API on a port of the test's own. Once its Host has registered at its Audit Plane and enrolled at
//! its Inventory Plane, in process, the test calls the Peer API as that Host, over REST and gRPC:
//!
//! 1. an `audit.ship` heartbeat under the Host's registration is heard, and answered the same on
//!    both transports; one of another boot is refused `registration_stale`;
//! 2. a report, whole, is acknowledged, and a heartbeat standing for it too; a heartbeat for no
//!    report held is refused `not_found`;
//! 3. a token for the Inventory Plane sent to the Audit Plane's route is refused `forbidden`, the
//!    Peer API reaching no Plane by a kind its `aud` does not name.

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_client::credentials::CertificateCredential;
use permguard_client::host_v1 as proto;
use permguard_client::narrate::Silent;
use permguard_client::tls::{ServerTrusted, TlsOptions};
use permguard_client::token_source::{AuthorityPlane, Credential, Renewal, TokenSource};
use permguard_core::identifier::{Kind, PermguardId};
use permguard_host::audit::ship::{Heartbeat, HeartbeatAck};
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};
use permguard_host::inventory::{self, PlatformStanding, Report};
use permguard_host::membership::registration::record::Generation;
use permguard_host::membership::registration::registrar::{
    RegistrationStore as _, Registry, space_key,
};
use permguard_host::membership::registration::store::VolumeRegistrations;
use permguard_host::spaces::PlaneId;

const PREFIX: &str = "permguard://cluster.local/global/local-region/platform";
const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";
const AUDIT_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/audit-plane/default";
const INVENTORY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/inventory-plane/default";
/// The sequence of the test's report: past any the Host's own reporting reaches in a run.
const SEQUENCE: u64 = 1_000_000;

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

/// The ports the test reaches.
#[derive(Clone, Copy)]
struct Ports {
    platform: u16,
    authority: u16,
    peer: u16,
}

/// The six Planes in one process, its Peer API on a port of the test's own, which the platform
/// record names as the Audit and the Inventory Plane's `peer`.
fn configure(dir: &Path) -> Ports {
    let ports = Ports {
        platform: free_port(),
        authority: free_port(),
        peer: free_port(),
    };
    let platform = support::platform(
        ports.platform,
        &format!("https://localhost:{}", ports.authority),
        &support::SHARED,
    )
    .replace(":5445", &format!(":{}", ports.peer));
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{host}\n\
             peer:\n  addr: 127.0.0.1:{peer}\n\
             runtime:\n  planes: [platform, authority, audit, control, data, inventory]\n\
             {platform}\
             audit:\n  ship_interval: 5s\n\
             revocation:\n  refresh: 2s\n\
             authorityPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{authority}, public_url: \"https://localhost:{authority}\", tls: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }} }}\n\
             operations:\n\
             \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
             \x20 secrets: {{ provider: directory }}\n\
             auditPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{audit}, tls: {{ cert: tls/audit-plane.pem, key: tls/audit-plane.key }} }}\n\
             controlPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{control} }}\n\
             dataPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{data} }}\n\
             inventoryPlane:\n  name: default\n  public:\n    http: {{ addr: 127.0.0.1:{inventory} }}\n",
            host = free_port(),
            peer = ports.peer,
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
    while Instant::now() < deadline
        && !(seen.contains("server.started") && seen.contains("peer_api.listening"))
    {
        match stdout.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => seen.push_str(&String::from_utf8_lossy(&buffer[..read])),
        }
    }
    let running = Running(child);
    assert!(
        seen.contains("server.started") && seen.contains("peer_api.listening"),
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

/// The volume's local authority: what proves the Authority Plane and each Plane on the Peer API.
fn anchor(dir: &Path) -> Arc<PlatformAnchor> {
    Arc::new(PlatformAnchor::read(&dir.join("tls/ca.pem")).expect("the anchor"))
}

/// Proves the server to be `identifier`, by its credential under the volume's local authority.
fn proving(dir: &Path, identifier: &str) -> ServerTrusted {
    ServerTrusted(Arc::new(UnderAnchor::new(
        anchor(dir),
        PermguardId::parse(identifier).expect("an identifier"),
    )))
}

/// The tokens of the development credential `stem` at the Authority Plane.
fn source(dir: &Path, ports: Ports, stem: &str) -> Arc<TokenSource> {
    Arc::new(
        TokenSource::new(
            AuthorityPlane::at(&format!("https://localhost:{}", ports.authority)),
            Credential::Certificate(CertificateCredential::new(
                dir.join(format!("tls/{stem}.pem")),
                dir.join(format!("tls/{stem}.key")),
            )),
            None,
            Renewal::Cli,
            TlsOptions {
                server_trust: Some(proving(dir, AUTHORITY_PLANE)),
                ..TlsOptions::default()
            },
        )
        .expect("a source"),
    )
}

/// The CLI as the development administrator, finding the Authority Plane through the Platform
/// Plane; a refusal fails the test.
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

/// The permissions of the specification's table (Identities and permissions) the test needs: the Host toward the Audit and
/// the Inventory Plane, each Plane's space toward the Audit Plane, and the coordinators that read
/// the revocations toward the Authority Plane.
fn attach_permissions(dir: &Path, ports: Ports) {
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
        (
            &format!("{PREFIX}/control-plane/"),
            AUTHORITY_PLANE,
            "key-reporter@plane/authority",
        ),
        (
            INVENTORY_PLANE,
            AUTHORITY_PLANE,
            "key-reporter@plane/authority",
        ),
    ] {
        support::identities::attach(
            &|args| cli(dir, ports, args),
            identifier,
            resource,
            &[scope],
        );
    }
}

/// The registry the coordinating space of `kind` keeps.
fn registry(dir: &Path, kind: Kind) -> Registry {
    let space = permguard_host::spaces::space_at(dir, kind)
        .expect("the space registry reads")
        .unwrap_or_else(|| panic!("a space of kind {kind:?}"));
    VolumeRegistrations::new(dir, space.plane_id())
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

/// The Peer API's address for `name`, the server name its credential is picked by.
fn peer(ports: Ports, name: &str, scheme: &str) -> String {
    format!("{scheme}://{name}:{}", ports.peer)
}

/// The Peer API's REST routes, as the Host calls them: its token toward `plane`, the connection
/// showing its credential, the server proved to be `plane`.
struct Rest {
    client: permguard_client::http::Client,
    endpoint: permguard_client::Endpoint,
}

impl Rest {
    fn new(dir: &Path, ports: Ports, host: &Arc<TokenSource>, plane: &str, name: &str) -> Self {
        Self {
            client: permguard_client::http::Client::new(
                Duration::from_secs(10),
                TlsOptions {
                    authorizer: Some(host.toward(Some(plane))),
                    server_trust: Some(proving(dir, plane)),
                    ..TlsOptions::default()
                },
                true,
            )
            .expect("a client"),
            endpoint: permguard_client::Endpoint::parse(&peer(ports, name, "https"))
                .expect("an endpoint"),
        }
    }

    /// `POST path` with `member` the base64url of `bytes`: the status and the answer.
    fn post(&self, path: &str, member: &str, bytes: &[u8]) -> (u16, serde_json::Value) {
        let body = serde_json::json!({ member: URL_SAFE_NO_PAD.encode(bytes) }).to_string();
        let answered = self
            .client
            .request(&self.endpoint, "POST", path, Some(&body))
            .expect("answered");
        (
            answered.status,
            serde_json::from_str(&answered.body).unwrap_or(serde_json::Value::Null),
        )
    }
}

/// The acknowledgement's bytes of a REST answer.
fn ack(answer: &serde_json::Value) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(answer["ack"].as_str().expect("an ack"))
        .expect("base64url")
}

/// The Peer API's gRPC service, as the Host calls it.
fn grpc(
    dir: &Path,
    ports: Ports,
    host: &Arc<TokenSource>,
    plane: &str,
    name: &str,
) -> permguard_client::grpc::GrpcChannel {
    permguard_client::grpc::GrpcChannel::connect(
        &peer(ports, name, "grpcs"),
        &TlsOptions {
            authorizer: Some(host.toward(Some(plane))),
            ca_file: Some(dir.join("tls/ca.pem")),
            ..TlsOptions::default()
        },
        Box::new(Silent),
    )
    .expect("a channel")
}

/// The code a gRPC refusal carries.
fn code_of(status: &tonic::Status) -> String {
    status
        .metadata()
        .get(permguard_core::api::GRPC_ERROR_CODE)
        .and_then(|code| code.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

#[cfg(unix)]
#[test]
fn sec_047_the_audit_and_inventory_plane_take_shipping_and_reports_on_the_peer_api() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-shared-planes-peer-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    let ports = configure(&dir);
    let _running = start(&dir);
    attach_permissions(&dir, ports);

    let host = permguard_host::credential::identifier_of(&dir.join("tls/host.pem"))
        .expect("the Host's credential");
    let host_id = host.name().expect("a Host's name").as_str().to_owned();
    let host_bytes = permguard_host::secrets::parse_uuid(&host_id).expect("a uuid");
    wait_until(&dir, "the Host registered at the Audit Plane", || {
        registry(&dir, Kind::AuditPlane)
            .spaces
            .contains_key(&space_key(&host_id, &PlaneId::HOST.to_string()))
    });
    wait_until(&dir, "the Host enrolled at the Inventory Plane", || {
        registry(&dir, Kind::InventoryPlane)
            .hosts
            .contains_key(&host_id)
    });
    let held = registry(&dir, Kind::AuditPlane).spaces
        [&space_key(&host_id, &PlaneId::HOST.to_string())]
        .clone();
    let boot = permguard_host::secrets::parse_uuid(&held.boot_id).expect("a boot id");
    let generation = match held.generation_kind.as_str() {
        "lease" => Generation::Lease(held.generation),
        _ => Generation::Claim(held.generation),
    };
    let tokens = source(&dir, ports, "host");

    // 1. `audit.ship` with no batch, under the Host's registration: heard, the same on both
    // transports; another boot refused until it registers.
    let heartbeat = |boot_id: [u8; 16]| Heartbeat {
        audit_plane: permguard_core::identifier::PermguardId::parse(AUDIT_PLANE)
            .expect("the Audit Plane"),
        host_id: host_bytes,
        boot_id,
        generation,
        trails: Vec::new(),
        audit_rollback: Vec::new(),
        stopping: false,
    };
    let audit = Rest::new(&dir, ports, &tokens, AUDIT_PLANE, "audit-plane.localhost");
    // The registrar holds a registration before the Audit Plane keeps it beside its keys, which is
    // what a heartbeat is checked against: heard once both hold it, within the wait.
    let mut answer = serde_json::Value::Null;
    wait_until(
        &dir,
        "the Host's heartbeat heard under its registration",
        || {
            let (status, heard) = audit.post(
                "/host/v1/audit-ship/heartbeat",
                "heartbeat",
                &heartbeat(boot).encode().expect("encodes"),
            );
            answer = heard;
            status == 200
        },
    );
    let heard = HeartbeatAck::decode(&ack(&answer)).expect("an acknowledgement");
    assert_eq!(
        (heard.audit_plane.as_str(), heard.host_id),
        (AUDIT_PLANE, host_bytes)
    );
    let (status, answer) = audit.post(
        "/host/v1/audit-ship/heartbeat",
        "heartbeat",
        &heartbeat([0xee; 16]).encode().expect("encodes"),
    );
    assert_eq!(
        (status, answer["code"].as_str()),
        (409, Some("registration_stale")),
        "{answer}"
    );
    let channel = grpc(&dir, ports, &tokens, AUDIT_PLANE, "audit-plane.localhost");
    let mut client =
        proto::shared_plane_service_client::SharedPlaneServiceClient::new(channel.channel());
    let over_grpc = channel
        .run(
            "SharedPlaneService/ShipHeartbeat",
            client.ship_heartbeat(proto::HeartbeatRequest {
                heartbeat: heartbeat(boot).encode().expect("encodes"),
            }),
        )
        .expect("heard over gRPC");
    let heard = HeartbeatAck::decode(&over_grpc.ack).expect("an acknowledgement");
    assert_eq!(
        (heard.audit_plane.as_str(), heard.host_id),
        (AUDIT_PLANE, host_bytes)
    );
    let refused = channel
        .run(
            "SharedPlaneService/ShipHeartbeat",
            client.ship_heartbeat(proto::HeartbeatRequest {
                heartbeat: heartbeat([0xee; 16]).encode().expect("encodes"),
            }),
        )
        .expect_err("another boot");
    assert_eq!(code_of(&refused), "registration_stale");

    // 2. A report, whole, then a heartbeat standing for it; a heartbeat for no report held is
    // refused, so the Host sends its report whole. At a sequence the Host's own reports, which run
    // beside the test, never reach: theirs are older, and never answer for the test's.
    let inventory = Rest::new(
        &dir,
        ports,
        &tokens,
        INVENTORY_PLANE,
        "inventory-plane.localhost",
    );
    let report = Report {
        host: host.to_string(),
        host_id: host_bytes,
        boot_id: boot,
        generation: inventory::Generation::Claim(held.generation),
        sequence: SEQUENCE,
        issued_at: 1_800_000_000,
        peer: Some(peer(ports, "localhost", "https")),
        spaces: Vec::new(),
        platform: PlatformStanding {
            digest: "sha256:5b7e".to_owned(),
            changed: None,
            unreachable: Some("connection refused".to_owned()),
        },
    };
    let bytes = report.encode().expect("encodes");
    let report_heartbeat = |sequence, digest| inventory::Heartbeat {
        host_id: host_bytes,
        boot_id: boot,
        generation: inventory::Generation::Claim(held.generation),
        sequence,
        digest,
    };
    let (status, answer) = inventory.post(
        "/host/v1/inventory-report/heartbeat",
        "heartbeat",
        &report_heartbeat(SEQUENCE, inventory::digest(&bytes))
            .encode()
            .expect("encodes"),
    );
    assert_eq!(
        (status, answer["code"].as_str()),
        (404, Some("not_found")),
        "{answer}"
    );
    let (status, answer) = inventory.post("/host/v1/inventory-report", "report", &bytes);
    assert_eq!(status, 200, "{answer}\n{}", logged(&dir));
    let taken = inventory::Ack::decode(&ack(&answer)).expect("an acknowledgement");
    assert_eq!(
        (taken.inventory_plane.as_str(), taken.sequence, taken.digest),
        (INVENTORY_PLANE, SEQUENCE, inventory::digest(&bytes))
    );
    let channel = grpc(
        &dir,
        ports,
        &tokens,
        INVENTORY_PLANE,
        "inventory-plane.localhost",
    );
    let mut client =
        proto::shared_plane_service_client::SharedPlaneServiceClient::new(channel.channel());
    let over_grpc = channel
        .run(
            "SharedPlaneService/ReportHeartbeat",
            client.report_heartbeat(proto::HeartbeatRequest {
                heartbeat: report_heartbeat(SEQUENCE + 1, inventory::digest(&bytes))
                    .encode()
                    .expect("encodes"),
            }),
        )
        .expect("heard over gRPC");
    let taken = inventory::Ack::decode(&over_grpc.ack).expect("an acknowledgement");
    assert_eq!(
        (taken.sequence, taken.digest),
        (SEQUENCE + 1, inventory::digest(&bytes))
    );

    // 3. The Inventory Plane's token on the Audit Plane's route: no Audit Plane of this Host is
    // its `aud`.
    let (status, answer) = inventory.post(
        "/host/v1/audit-ship/heartbeat",
        "heartbeat",
        &heartbeat(boot).encode().expect("encodes"),
    );
    assert_eq!(
        (status, answer["code"].as_str()),
        (403, Some("forbidden")),
        "{answer}"
    );
}
