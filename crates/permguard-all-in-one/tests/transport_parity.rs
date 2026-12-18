// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Transport parity on a running all-in-one (owner decision of 2026-11-15): a deployment serves
//! HTTP alone, gRPC alone, or both, and a client finds and reads every plane over whichever it
//! speaks.
//!
//! The process registry is REST on the Server Host listener by contract, beside health and
//! metrics. It names each plane's own document when the plane serves HTTP and its `grpc_endpoint`
//! when it serves gRPC; from there every document of every plane is read through the client
//! library's `documents` facade: the plane's document, its streams, its keys, the status lists,
//! and every interface it publishes; of the Audit and Inventory Planes, their document and their
//! health. With both transports served, the two answers are the same JSON.

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::process::{Child, Command};

use permguard_client::documents::{self, Interface, Plane};
use permguard_client::narrate::Silent;
use permguard_client::tls::TlsOptions;
use serde_json::Value;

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
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .expect("a free port")
}

/// A running all-in-one, stopped and its directory removed when dropped.
struct Running {
    child: Child,
    dir: std::path::PathBuf,
    host: u16,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Which transports every plane serves.
#[derive(Clone, Copy, Debug)]
enum Served {
    Both,
    HttpOnly,
    GrpcOnly,
}

/// What a server says when an address it was configured with is taken: the operating system's
/// own words, `EADDRINUSE` on Unix and `WSAEADDRINUSE`, error 10048, on Windows.
const ADDRESS_IN_USE: &[&str] = &["Address already in use", "os error 10048"];

/// Whether `said` names an address that was taken.
fn address_in_use(said: &str) -> bool {
    ADDRESS_IN_USE.iter().any(|words| said.contains(words))
}

/// Starts the runtime with every plane serving `served`, and reads its log until it serves.
///
/// A port found free is released before the runtime, a process of its own, binds it, and another
/// process may take it in between: a start that failed on that alone is made again over other
/// ports, twice at most. Any other failure is the test's, as it was.
fn start(tag: &str, served: Served) -> Running {
    let mut said = String::new();
    for _ in 0..3 {
        match start_once(tag, served) {
            Ok(running) => return running,
            Err(lost) if address_in_use(&lost) => said = lost,
            Err(failed) => panic!("the runtime did not start ({served:?}): {failed}"),
        }
    }
    panic!("the runtime lost a port three times ({served:?}): {said}")
}

/// One start: the running runtime, or what it said when it did not serve.
fn start_once(tag: &str, served: Served) -> Result<Running, String> {
    let dir =
        std::env::temp_dir().join(format!("permguard-transport-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let (authority, control, data, host) = (free_port(), free_port(), free_port(), free_port());
    let (audit, inventory) = (free_port(), free_port());
    let public = |port: u16| match served {
        Served::Both => format!(
            "http: {{ enabled: true, addr: 127.0.0.1:{port} }}\n    grpc: {{ enabled: true, addr: 127.0.0.1:{port} }}"
        ),
        Served::HttpOnly => format!(
            "http: {{ enabled: true, addr: 127.0.0.1:{port} }}\n    grpc: {{ enabled: false }}"
        ),
        // Over TLS, as a deployment serving gRPC alone does: a token travels only over verified TLS.
        Served::GrpcOnly => format!(
            "http: {{ enabled: false }}\n    grpc: {{ enabled: true, addr: 127.0.0.1:{port}, tls: {{ cert: tls/server.pem, key: tls/server.key }} }}"
        ),
    };
    // The Authority Plane serves its attestation on whichever transport it serves, at the address
    // the Platform Plane publishes; in one process its keys and lists are handed over in memory,
    // never fetched.
    let attested = "tls: { cert: tls/authority-plane.pem, key: tls/authority-plane.key }";
    let authority_url = format!("https://localhost:{authority}");
    let authority_public = match served {
        Served::Both | Served::GrpcOnly => format!(
            "http: {{ enabled: true, addr: 127.0.0.1:{authority}, public_url: \"{authority_url}\", {attested} }}\n    grpc: {{ enabled: true, addr: 127.0.0.1:{authority}, {attested} }}"
        ),
        Served::HttpOnly => format!(
            "http: {{ enabled: true, addr: 127.0.0.1:{authority}, public_url: \"{authority_url}\", {attested} }}\n    grpc: {{ enabled: false }}"
        ),
    };
    let platform = support::platform(free_port(), &authority_url, &support::SHARED);
    // The Host listener over TLS names the material `autogenerate` writes, the authority and the
    // server's certificate, which the planes' gRPC listeners then serve with.
    let admin = match served {
        Served::GrpcOnly => format!(
            "admin:\n  addr: 127.0.0.1:{}\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n",
            free_port()
        ),
        Served::Both | Served::HttpOnly => String::new(),
    };
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             experimental:\n  dogwood: {{ enabled: true }}\n\
             host:\n  addr: 127.0.0.1:{host}\n\
             {admin}\
             runtime:\n  planes: [platform, authority, audit, control, data, inventory]\n\
             {platform}\
             authorityPlane:\n  public:\n    {authority_public}\n\
             operations:\n\
             \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
             \x20 secrets: {{ provider: directory }}\n\
             \x20 audit: {{ pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"v1\" }} }}\n\
             controlPlane:\n  public:\n    {}\n\
             \x20 decisions: {{ enabled: \"true\" }}\n\
             \x20 events: {{ enabled: \"true\" }}\n\
             dataPlane:\n  public:\n    {}\n\
             \x20 decisions:\n    log: {{ enabled: \"true\" }}\n\
             \x20 events:\n    enabled: \"true\"\n\
             auditPlane:\n  public:\n    {}\n\
             inventoryPlane:\n  public:\n    {}\n",
            public(control),
            public(data),
            public(audit),
            public(inventory),
        ),
    )
    .expect("the config writes");
    let mut child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", &dir)
        .stdout(std::process::Stdio::piped())
        // Kept, so that a start that lost a port can be told from one that failed.
        .stderr(std::fs::File::create(dir.join("stderr.log")).expect("a log"))
        .spawn()
        .expect("the runtime starts");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut seen = String::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut buffer = [0u8; 4096];
    while std::time::Instant::now() < deadline && !seen.contains("server.started") {
        match stdout.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => seen.push_str(&String::from_utf8_lossy(&buffer[..read])),
            Err(_) => break,
        }
    }
    if !seen.contains("server.started") {
        let _ = child.kill();
        let _ = child.wait();
        let said = std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default();
        return Err(format!("{seen}\n{said}"));
    }
    // Drained from here on, so a full pipe never blocks the runtime.
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    let running = Running { child, dir, host };
    // Ready once the Host holds the platform record, read from its own Platform Plane once that
    // listens: what every plane reports is compared from then on.
    while std::time::Instant::now() < deadline && !ready(&running) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Ok(running)
}

/// Whether the Host answers ready on its listener.
fn ready(running: &Running) -> bool {
    Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "5",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
        ])
        .arg(format!("http://127.0.0.1:{}/readyz", running.host))
        .output()
        .is_ok_and(|output| output.stdout == b"200")
}

/// The authority the runtime generated its certificates and attestations under.
fn verified(running: &Running) -> TlsOptions {
    TlsOptions {
        ca_file: Some(running.dir.join("tls/ca.pem")),
        ..TlsOptions::default()
    }
}

/// The process registry: REST on the Server Host listener.
fn registry(running: &Running) -> Value {
    let output = Command::new("curl")
        .args(["-sS", "--max-time", "10"])
        .arg(format!(
            "http://127.0.0.1:{}/.well-known/server-configuration",
            running.host
        ))
        .output()
        .expect("curl runs");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "the registry is not JSON: {error}: {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

/// The planes of the registry serving both transports: each one's REST base and gRPC URL, when it
/// names them. The Platform Plane serves REST alone (`discovered` reaches it).
fn planes(registry: &Value) -> Vec<(Plane, Option<String>, Option<String>)> {
    let mut planes: Vec<_> = registry["planes"]
        .as_object()
        .expect("the registry names planes")
        .iter()
        .filter(|(name, _)| name.as_str() != "platform-plane")
        .map(|(name, link)| {
            let plane = Plane::of_name(name).unwrap_or_else(|| panic!("`{name}` is not a plane"));
            let rest = link["server_configuration"].as_str().map(|url| {
                url.strip_suffix("/.well-known/server-configuration")
                    .expect("a plane's document is at its well-known")
                    .to_owned()
            });
            // The registry names the gRPC endpoint by the scheme its TLS decides.
            let grpc = link["grpc_endpoint"].as_str().map(|url| {
                url.replacen("https://", "grpcs://", 1)
                    .replacen("http://", "grpc://", 1)
            });
            (plane, rest, grpc)
        })
        .collect();
    planes.sort_by_key(|(plane, ..)| plane.name());
    assert_eq!(planes.len(), 5, "{registry}");
    planes
}

/// Every document `plane` publishes, read at `url` under `tls`, by name.
fn every_document(plane: Plane, url: &str, tls: &TlsOptions) -> Vec<(String, Value)> {
    let read = documents::client(url, plane, tls, Box::new(Silent))
        .unwrap_or_else(|error| panic!("{url}: {error}"));
    let answer = |what: &str, answered: Result<Value, permguard_client::catalog::Failure>| {
        answered.unwrap_or_else(|failure| {
            panic!("{} `{what}` at {url}: {}", plane.name(), failure.detail)
        })
    };
    let configuration = answer("configuration", read.configuration());
    assert_eq!(configuration["plane"], plane.name(), "{configuration}");
    // The Audit and Inventory Planes' documents, as the contract describes them.
    let schema = match plane {
        Plane::Audit => Some(("audit.json", "AuditPlaneConfiguration")),
        Plane::Inventory => Some(("inventory.json", "InventoryPlaneConfiguration")),
        Plane::Control | Plane::Data | Plane::Authority => None,
    };
    if let Some((contract, schema)) = schema {
        permguard_conformance::schema::Document::load(contract).check_json(schema, &configuration);
        assert!(
            configuration["identifier"]
                .as_str()
                .is_some_and(|identifier| identifier.ends_with(plane.name())),
            "{configuration}"
        );
    }
    // The Audit and Inventory Planes publish no key set.
    let mut held = match plane {
        Plane::Audit | Plane::Inventory => Vec::new(),
        _ => vec![("keys".to_owned(), answer("keys", read.keys()))],
    };
    // A plane's health moves with time: its liveness, readiness, phase and components compared,
    // never the instants a component last succeeded.
    let health = answer("health", read.health());
    held.push((
        "health".to_owned(),
        serde_json::json!({
            "live": health["live"],
            "ready": health["ready"],
            "state": health["state"],
            "components": health["components"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|component| (component["component"].clone(), component["kind"].clone(), component["required"].clone()))
                .map(|(component, kind, required)| serde_json::json!([component, kind, required]))
                .collect::<Vec<_>>(),
        }),
    ));
    match plane {
        Plane::Authority => {
            held.push((
                "status_lists".to_owned(),
                answer("status lists", read.status_lists()),
            ));
        }
        Plane::Control | Plane::Data => {
            held.push(("streams".to_owned(), answer("streams", read.streams())));
        }
        Plane::Audit | Plane::Inventory => {}
    }
    let interfaces: Vec<Interface> = configuration["interfaces"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(id, _)| Interface::of_id(id))
        .collect();
    if matches!(plane, Plane::Control | Plane::Data) {
        assert!(
            !interfaces.is_empty(),
            "{} publishes interfaces",
            plane.name()
        );
    }
    for interface in interfaces {
        held.push((
            interface.id().to_owned(),
            answer(interface.id(), read.interface(interface)),
        ));
    }
    held.push(("configuration".to_owned(), configuration));
    held
}

/// `permguard discover` from the process registry: every Plane's document is reached, the Platform,
/// Audit and Inventory Planes' included, over whichever transport each Plane serves.
fn discovered(running: &Running) {
    let ca = running.dir.join("tls/ca.pem").display().to_string();
    let config = running.dir.join("cli/config.yml").display().to_string();
    let registry = format!("http://127.0.0.1:{}", running.host);
    let captured = permguard_cli::shell::run_captured(
        [
            "permguard",
            "--config",
            &config,
            "-o",
            "json",
            "--tls-ca-file",
            &ca,
            "discover",
            &registry,
        ],
        false,
    );
    let said = String::from_utf8_lossy(&captured.stderr).into_owned();
    let report = String::from_utf8_lossy(&captured.stdout).into_owned();
    assert_eq!(captured.status, 0, "{said}{report}");
    let report: Value = serde_json::from_slice(&captured.stdout).expect("the report is JSON");
    assert_eq!(report["complete"], true, "{report}");
    for name in ["platform-plane", "audit-plane", "inventory-plane"] {
        let view = report["planes"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|view| view["plane"] == name)
            .unwrap_or_else(|| panic!("`{name}` is in the report: {report}"));
        assert!(view.get("unreachable").is_none(), "{view}");
        assert!(
            matches!(view["state"].as_str(), Some("ready" | "serving")),
            "{view}"
        );
    }
}

/// The fewest documents `plane` publishes: its own and its health, and beside them its keys and
/// its streams or status lists, but on the Audit and Inventory Planes.
fn least(plane: Plane) -> usize {
    match plane {
        Plane::Audit | Plane::Inventory => 2,
        Plane::Control | Plane::Data | Plane::Authority => 4,
    }
}

#[test]
fn every_document_of_every_plane_is_the_same_over_rest_and_grpc() {
    let running = start("both", Served::Both);
    discovered(&running);
    let verified = verified(&running);
    for (plane, rest, grpc) in planes(&registry(&running)) {
        let rest = rest.unwrap_or_else(|| panic!("{} names its document", plane.name()));
        let grpc = grpc.unwrap_or_else(|| panic!("{} names its gRPC endpoint", plane.name()));
        let over_rest = every_document(plane, &rest, &verified);
        let over_grpc = every_document(plane, &grpc, &verified);
        assert_eq!(
            over_rest.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            over_grpc.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            "{}: the same documents",
            plane.name()
        );
        for ((name, rest), (_, grpc)) in over_rest.iter().zip(&over_grpc) {
            assert_eq!(
                rest,
                grpc,
                "{} `{name}`: the same JSON both ways",
                plane.name()
            );
        }
    }
}

#[test]
fn with_http_off_every_plane_is_found_and_read_over_grpc() {
    let running = start("grpc-only", Served::GrpcOnly);
    discovered(&running);
    let verified = verified(&running);
    let mut endpoints = std::collections::BTreeMap::new();
    for (plane, rest, grpc) in planes(&registry(&running)) {
        // The Authority Plane keeps its HTTP listener, where every Host reads its keys and lists.
        assert!(
            rest.is_none() || plane == Plane::Authority,
            "{} serves no HTTP document",
            plane.name()
        );
        let grpc = grpc.unwrap_or_else(|| panic!("{} names its gRPC endpoint", plane.name()));
        assert!(grpc.starts_with("grpcs://"), "{grpc}");
        let read = every_document(plane, &grpc, &verified);
        assert!(read.len() >= least(plane), "{}: {read:?}", plane.name());
        endpoints.insert(plane.name(), grpc);
    }
    // A token issued over gRPC, with the administrator's key and for the Control Plane, admits an
    // operation over gRPC: the whole chain with HTTP off, from the Authority Plane to a Plane that
    // verifies its tokens.
    let text = std::fs::read_to_string(
        permguard_host::spaces::state_at(
            &running.dir,
            permguard_core::identifier::Kind::AuthorityPlane,
        )
        .expect("the space registry")
        .expect("the Authority Plane's space")
        .join("admin.key"),
    )
    .expect("the administrator's key is written");
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name).map(str::trim).map(str::to_owned))
            .unwrap_or_else(|| panic!("no {name} in the key file"))
    };
    let authority = permguard_client::authority::client(
        &endpoints["authority-plane"],
        &verified,
        Box::new(Silent),
    )
    .expect("the Authority Plane's client");
    let token = authority
        .issue_token(&permguard_client::authority::TokenAsk {
            client_id: field("access_key:"),
            secret_key: zeroize::Zeroizing::new(field("secret_key:")),
            // The token is asked for the Plane it is sent to.
            resource: Some("permguard://localhost/global/local/control-plane/local".to_owned()),
            ..permguard_client::authority::TokenAsk::default()
        })
        .unwrap_or_else(|failure| panic!("a token over gRPC: {}", failure.detail))
        .access_token;
    let tls = TlsOptions {
        token: Some(permguard_client::tls::Credential::new(token.into_bytes())),
        ..verified.clone()
    };
    let catalog = permguard_client::catalog::client(
        &endpoints["control-plane"],
        &tls,
        Box::new(Silent),
        None,
    )
    .expect("the catalog's client");
    // The built-in `admin` entry gives `platform-admin`, `zone-manager`'s operations among them:
    // it creates a zone, `zones.write` on the Control Plane, and reads it back.
    let zone = catalog
        .create_zone("billing")
        .unwrap_or_else(|failure| panic!("a zone over gRPC: {}", failure.detail));
    let zones = catalog
        .list_zones(None, None)
        .unwrap_or_else(|failure| panic!("the zones over gRPC: {}", failure.detail));
    assert_eq!(
        zones
            .zones
            .iter()
            .map(|found| &found.id)
            .collect::<Vec<_>>(),
        vec![&zone.id]
    );
}

#[test]
fn with_grpc_off_every_plane_is_found_and_read_over_rest() {
    let running = start("http-only", Served::HttpOnly);
    let verified = verified(&running);
    for (plane, rest, grpc) in planes(&registry(&running)) {
        assert!(grpc.is_none(), "{} names no gRPC endpoint", plane.name());
        let rest = rest.unwrap_or_else(|| panic!("{} names its document", plane.name()));
        let read = every_document(plane, &rest, &verified);
        assert!(read.len() >= least(plane), "{}: {read:?}", plane.name());
    }
}
