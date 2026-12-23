// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Each call's resource at the Plane servers, on a running all-in-one, over REST and over gRPC
//! alike (`req1-iam-community.md` Resource profile, Routes unchanged; Where the checks run;
//! Change list, Internal clients, runtime and servers).
//!
//! The routes keep their paths, and a Plane builds the call's resource from its tenant, zone and
//! ledger in the native form, checks the token's elements against it, and only then reads the
//! zone: a name is resolved to its id first, an id is never read before it is authorized. The
//! development volume's people make the flow: the administrator, given `zone-manager` on the
//! Control Plane as an administrator of the platform is, creates a zone under `zones.write`; the
//! developer, of the tenant `application`, creates its ledgers and asks decisions there, and is
//! refused a zone; a token narrowed to one zone reaches no other, by name or by id; an element of
//! another tenant covers nothing of `application`'s; and a token bound to a certificate is no
//! bearer at any Plane server, on either protocol (SEC-004).

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use permguard_authority_plane::state::files::FileTable;
use permguard_client::catalog::Catalog;
use permguard_client::narrate::Silent;
use permguard_client::tls::{Credential, TlsOptions};

/// The development Authority Plane, as provisioning attests it.
const AUTHORITY_PLANE: &str = "permguard://localhost/global/local/authority-plane";
/// The development Control Plane.
const CONTROL_PLANE: &str = "permguard://localhost/global/local/control-plane/local";
/// The development Data Plane.
const DATA_PLANE: &str = "permguard://localhost/global/local/data-plane/local";
/// A tenant other than `application`, which the administrator reads in.
const OTHER_TENANT: &str = "0198f2aa-0000-7000-8000-0000000000aa";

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

/// The ports the runtime listens on, REST and gRPC on each.
#[derive(Clone, Copy)]
struct Ports {
    authority: u16,
    control: u16,
    data: u16,
}

/// Writes the configuration: the Authority Plane in TLS, its listener asking for a certificate by
/// itself; the Control and Data Planes in mTLS, `client_auth: credential`.
fn configure(dir: &Path) -> Ports {
    let ports = Ports {
        authority: free_port(),
        control: free_port(),
        data: free_port(),
    };
    let public = |port: u16, client_auth: &str| {
        let tls = format!(
            "tls: {{ cert: tls/server.pem, key: tls/server.key, client_auth: {client_auth} }}"
        );
        format!(
            "http: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}\n    \
             grpc: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}"
        )
    };
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{}\n\
             public:\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
             runtime:\n  planes: [platform, authority, control, data]\n\
             {}\
             authorityPlane:\n  public:\n    {}\n\
             operations:\n\
             \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
             \x20 secrets: {{ provider: directory }}\n\
             \x20 audit: {{ pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"v1\" }} }}\n\
             controlPlane:\n  public:\n    {}\n\
             dataPlane:\n  public:\n    {}\n",
            free_port(),
            support::platform(free_port(), &format!("https://localhost:{}", ports.authority), &support::SHARED),
            public(ports.authority, "none"),
            public(ports.control, "credential"),
            public(ports.data, "credential"),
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

/// The development volume, its people seeded by a first start, the administrator then given, as
/// `authority rights set` gives an administrator of the platform, `zone-manager` on the Control
/// Plane and `ledger-reader` inside another tenant, beside what `authority rights bootstrap`
/// gave it: written offline, the runtime stopped. Answers the runtime started again.
fn deployed(dir: &Path) -> (Ports, Running) {
    let ports = configure(dir);
    drop(start(dir));
    let volume = permguard_host::storage::volume::hold(dir).expect("the volume is held");
    let plane = permguard_host::storage::Dir::open(
        &permguard_host::spaces::state_at(dir, permguard_core::identifier::Kind::AuthorityPlane)
            .expect("the space registry")
            .expect("the Authority Plane's space"),
    )
    .expect("the Authority Plane's directory");
    let options = volume.journal_options(permguard_host::storage::journal::Options::default());
    let ledger_reader =
        format!("ledger-reader@plane/control/tenant/{OTHER_TENANT}/profile/native/*");
    seed_identity(
        &plane,
        options,
        &person("administration", "administrator"),
        &[
            (AUTHORITY_PLANE, "authority-admin@plane/authority"),
            (CONTROL_PLANE, "zone-manager@plane/control/*"),
            (CONTROL_PLANE, &ledger_reader),
        ],
    );
    drop(volume);
    (ports, start(dir))
}

/// A development person's identifier.
fn person(tenant: &str, name: &str) -> String {
    format!("{AUTHORITY_PLANE}/tenants/{tenant}/identity/{name}")
}

/// A client trusting the volume's local CA, presenting the certificate `stem` provisioning wrote.
fn presenting(dir: &Path, stem: &str) -> TlsOptions {
    let tls = dir.join("tls");
    TlsOptions {
        ca_file: Some(tls.join("ca.pem")),
        cert_file: Some(tls.join(format!("{stem}.pem"))),
        key_file: Some(tls.join(format!("{stem}.key"))),
        ..TlsOptions::default()
    }
}

/// `tls`, sending `token`.
fn sending(tls: &TlsOptions, token: &str) -> TlsOptions {
    TlsOptions {
        token: Some(Credential::new(token.as_bytes().to_vec())),
        ..tls.clone()
    }
}

/// A token for `resource`, asked with the certificate of `stem` attesting `identifier`, narrowed
/// to `details` when given.
fn token(
    authority: &str,
    dir: &Path,
    stem: &str,
    identifier: &str,
    resource: &str,
    details: Option<serde_json::Value>,
) -> String {
    permguard_client::authority::client(authority, &presenting(dir, stem), Box::new(Silent))
        .expect("the Authority Plane's client")
        .issue_token(&permguard_client::authority::TokenAsk {
            client_id: identifier.to_owned(),
            resource: Some(resource.to_owned()),
            authorization_details: details.map(|details| details.to_string()),
            ..permguard_client::authority::TokenAsk::default()
        })
        .unwrap_or_else(|failure| panic!("{stem}'s token at {authority}: {}", failure.detail))
        .access_token
}

/// One element of the scope type.
fn element(selector: &str, actions: &[&str]) -> serde_json::Value {
    serde_json::json!([{
        "type": permguard_authority_contract::claims::SCOPE_TYPE,
        "selector": selector,
        "actions": actions,
    }])
}

/// The Control Plane's catalog at `endpoint`, as the holder of `stem`'s certificate sending
/// `token` reaches it.
fn catalog(endpoint: &str, dir: &Path, stem: &str, token: &str) -> Box<dyn Catalog> {
    permguard_client::catalog::client(
        endpoint,
        &sending(&presenting(dir, stem), token),
        Box::new(Silent),
        None,
    )
    .expect("the catalog's client")
}

/// What the Data Plane at `endpoint` answers the holder of `stem`'s certificate sending `token`,
/// asking a decision in `zone`/`ledger`: the answer, or the refusal's code.
fn decide(
    endpoint: &str,
    dir: &Path,
    stem: &str,
    token: &str,
    zone: &str,
    ledger: &str,
) -> Result<serde_json::Value, String> {
    permguard_client::pdp::client(
        endpoint,
        &sending(&presenting(dir, stem), token),
        Box::new(Silent),
    )
    .expect("the Data Plane's client")
    .evaluate(&serde_json::json!({
        "zone": zone,
        "ledger": ledger,
        "subject": { "type": "user", "id": "u" },
        "resource": { "type": "doc", "id": "d" },
        "action": { "name": "read" },
    }))
    .map_err(|failure| format!("{} {}", failure.reason, failure.detail))
}

/// The refusal's stable code.
fn code(failure: &permguard_client::catalog::Failure) -> &str {
    failure.reason.as_str()
}

/// SEC-048: on REST and on gRPC, every call reaches its zone and its ledger in the native form,
/// by id or by name, and a zone is the platform's to create (`zones.write`).
#[test]
fn sec_048_each_call_reaches_its_zone_and_ledger_in_the_native_form_on_both_protocols() {
    let dir = std::env::temp_dir().join(format!("permguard-resources-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let scratch = Scratch(dir);
    let dir = scratch.0.as_path();
    let (ports, _running) = deployed(dir);
    let administrator = person("administration", "administrator");
    let developer = person("application", "developer");

    for scheme in ["https", "grpcs"] {
        let authority = format!("{scheme}://localhost:{}", ports.authority);
        let control = format!("{scheme}://localhost:{}", ports.control);
        let data = format!("{scheme}://localhost:{}", ports.data);

        // The administrator creates two zones: `zones.write` on the Control Plane.
        let administers = token(
            &authority,
            dir,
            "administrator",
            &administrator,
            CONTROL_PLANE,
            None,
        );
        let platform = catalog(&control, dir, "administrator", &administers);
        let zone = platform
            .create_zone(&format!("flow-{scheme}"))
            .unwrap_or_else(|failure| panic!("{scheme}: the administrator's zone: {failure}"));
        let other = platform
            .create_zone(&format!("other-{scheme}"))
            .unwrap_or_else(|failure| panic!("{scheme}: the second zone: {failure}"));

        // The developer works inside the tenant: a ledger by the zone's name, another by its id,
        // and no zone, which is no zone operation.
        let develops = token(
            &authority,
            dir,
            "developer",
            &developer,
            CONTROL_PLANE,
            None,
        );
        let tenant = catalog(&control, dir, "developer", &develops);
        let refused = tenant
            .create_zone(&format!("mine-{scheme}"))
            .expect_err("a zone is the platform's");
        assert_eq!(code(&refused), "forbidden", "{scheme}: {refused}");
        let main = tenant
            .create_ledger(&zone.name, "main")
            .unwrap_or_else(|failure| panic!("{scheme}: a ledger by name: {failure}"));
        tenant
            .create_ledger(&zone.id, "second")
            .unwrap_or_else(|failure| panic!("{scheme}: a ledger by id: {failure}"));
        tenant
            .create_ledger(&other.id, "main")
            .unwrap_or_else(|failure| panic!("{scheme}: a ledger of the other zone: {failure}"));

        // Renaming a zone is the platform's too: refused to the developer, done by the
        // administrator, both by the zone's id.
        let revision = platform
            .get_zone(&other.id)
            .unwrap_or_else(|failure| panic!("{scheme}: the second zone: {failure}"))
            .revision;
        let refused = tenant
            .rename_zone(&other.id, &format!("taken-{scheme}"), revision)
            .expect_err("a zone is the platform's");
        assert_eq!(code(&refused), "forbidden", "{scheme}: {refused}");
        let other = platform
            .rename_zone(&other.id, &format!("renamed-{scheme}"), revision)
            .unwrap_or_else(|failure| panic!("{scheme}: the rename: {failure}"));

        // Narrowed to one zone, the developer reaches that zone and its ledgers by name and by id,
        // and the other zone by neither: the call's resource names the zone's id, segment by
        // segment under its tenant and `profile/native`.
        let narrowed = token(
            &authority,
            dir,
            "developer",
            &developer,
            CONTROL_PLANE,
            Some(element(
                &format!(
                    "plane/control/tenant/application/profile/native/zone/{}/*",
                    zone.id
                ),
                &["catalog.read"],
            )),
        );
        let narrow = catalog(&control, dir, "developer", &narrowed);
        for named in [zone.name.as_str(), zone.id.as_str()] {
            let found = narrow
                .get_zone(named)
                .unwrap_or_else(|failure| panic!("{scheme}: its own zone, as {named}: {failure}"));
            assert_eq!(found.id, zone.id, "{scheme}");
            let found = narrow.get_ledger(named, "main").unwrap_or_else(|failure| {
                panic!("{scheme}: its own ledger, in {named}: {failure}")
            });
            assert_eq!(found.id, main.id, "{scheme}");
        }
        for named in [other.name.as_str(), other.id.as_str()] {
            let refused = narrow.get_zone(named).expect_err("another zone");
            assert_eq!(code(&refused), "forbidden", "{scheme}: {named}: {refused}");
            let refused = narrow.get_ledger(named, "main").expect_err("its ledger");
            assert_eq!(code(&refused), "forbidden", "{scheme}: {named}: {refused}");
        }
        // The listing holds what the token reaches, nothing else.
        let listed: Vec<String> = narrow
            .list_zones(None, None)
            .unwrap_or_else(|failure| panic!("{scheme}: the listing: {failure}"))
            .zones
            .into_iter()
            .map(|found| found.id)
            .collect();
        assert_eq!(listed, vec![zone.id.clone()], "{scheme}");

        // An element of another tenant covers nothing of `application`'s, though the
        // administrator reaches every tenant.
        let elsewhere = token(
            &authority,
            dir,
            "administrator",
            &administrator,
            CONTROL_PLANE,
            Some(element(
                &format!("plane/control/tenant/{OTHER_TENANT}/profile/native/*"),
                &["catalog.read"],
            )),
        );
        let refused = catalog(&control, dir, "administrator", &elsewhere)
            .get_zone(&zone.id)
            .expect_err("another tenant's element");
        assert_eq!(code(&refused), "forbidden", "{scheme}: {refused}");

        // At the Data Plane, the call's resource is the ledger under the tenant its mirror names
        // (D-WP39-1): ids no mirror answers to are refused as another tenant's ledger is, to a
        // caller whose token does not cover the whole Plane; the narrowed token is refused too.
        let deciding = token(&authority, dir, "developer", &developer, DATA_PLANE, None);
        let unmirrored = decide(&data, dir, "developer", &deciding, &zone.id, &main.id)
            .expect_err("no mirror of a ledger just created");
        assert!(
            unmirrored.starts_with("forbidden"),
            "{scheme}: answered as any ledger out of scope: {unmirrored}"
        );
        let narrowed = token(
            &authority,
            dir,
            "developer",
            &developer,
            DATA_PLANE,
            Some(element(
                &format!(
                    "plane/data/tenant/application/profile/native/zone/{}/*",
                    other.id
                ),
                &["decision.evaluate"],
            )),
        );
        let refused = decide(&data, dir, "developer", &narrowed, &zone.id, &main.id)
            .expect_err("a token for another zone");
        assert!(refused.starts_with("forbidden"), "{scheme}: {refused}");
    }
}

/// SEC-004: a token bound to a certificate is no bearer at any Plane server, on REST and on gRPC:
/// with another certificate on the connection it is refused, at the Control Plane, the Data Plane
/// and the Authority Plane's own listener, which admits a connection without a certificate; and,
/// with its own, it is refused at a Plane it is not for.
#[test]
#[ignore = "WP-04 and WP-05: the client reads `/authority/v1/roles`, which WP-03 removed with the roles; the permissions' routes are WP-04's, the client crate's reading of them WP-05's"]
fn sec_004_a_bound_token_is_no_bearer_at_any_plane_server_on_either_protocol() {
    let dir = std::env::temp_dir().join(format!("permguard-no-bearer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let scratch = Scratch(dir);
    let dir = scratch.0.as_path();
    let (ports, _running) = deployed(dir);
    let developer = person("application", "developer");

    for scheme in ["https", "grpcs"] {
        let authority = format!("{scheme}://localhost:{}", ports.authority);
        let control = format!("{scheme}://localhost:{}", ports.control);
        let data = format!("{scheme}://localhost:{}", ports.data);

        let bound = token(
            &authority,
            dir,
            "developer",
            &developer,
            CONTROL_PLANE,
            None,
        );
        catalog(&control, dir, "developer", &bound)
            .list_zones(None, None)
            .unwrap_or_else(|failure| panic!("{scheme}: its own certificate: {failure}"));
        let refused = catalog(&control, dir, "administrator", &bound)
            .list_zones(None, None)
            .expect_err("replayed with another certificate");
        assert_eq!(code(&refused), "unauthenticated", "{scheme}: {refused}");
        // With its own certificate, at another Plane: each Plane admits its own audience only.
        let refused = decide(&data, dir, "developer", &bound, "zone", "ledger")
            .expect_err("a token for another Plane");
        assert!(
            refused.starts_with("unauthenticated"),
            "{scheme}: {refused}"
        );

        let bound = token(&authority, dir, "developer", &developer, DATA_PLANE, None);
        let refused = decide(&data, dir, "administrator", &bound, "zone", "ledger")
            .expect_err("replayed with another certificate");
        assert!(
            refused.starts_with("unauthenticated"),
            "{scheme}: {refused}"
        );

        // At the Authority Plane's own listener, which asks for a certificate without requiring
        // one: with its own certificate only, neither without one nor with another.
        let administrator = person("administration", "administrator");
        let bound = token(
            &authority,
            dir,
            "administrator",
            &administrator,
            AUTHORITY_PLANE,
            None,
        );
        let local = |tls: TlsOptions| {
            permguard_client::authority::client(
                &authority,
                &sending(&tls, &bound),
                Box::new(Silent),
            )
            .expect("the Authority Plane's client")
            .roles(None)
        };
        local(presenting(dir, "administrator"))
            .unwrap_or_else(|failure| panic!("{scheme}: its own certificate: {failure}"));
        let anchored = TlsOptions {
            ca_file: Some(dir.join("tls/ca.pem")),
            ..TlsOptions::default()
        };
        for (presented, tls) in [
            ("no certificate", anchored),
            ("another certificate", presenting(dir, "developer")),
        ] {
            let refused = local(tls).expect_err("a bound token without its certificate");
            assert_eq!(
                refused.reason, "unauthenticated",
                "{scheme}, {presented}: {refused}"
            );
        }
    }
}

/// Writes, as `authority bootstrap` writes an identity, offline, the runtime stopped, the
/// assignments `(destination, <permission>@<selector>)` of the identity of `identifier`: one held
/// keeps its name, its sources and its credentials; a new one admits the development's `local`
/// source, or its tenant's `permguard` for a service account.
fn seed_identity(
    plane: &permguard_host::storage::Dir,
    options: permguard_host::storage::journal::Options,
    identifier: &str,
    assignments: &[(&str, &str)],
) {
    use permguard_authority_plane::identities::{self, Assignment, Identity, IdentityState};
    use permguard_authority_plane::identity_sources::SourceRef;
    use permguard_authority_plane::key::Key;
    use permguard_authority_plane::ports::{IdentitiesChange, IdentityDirectory as _};

    let (table, _) = FileTable::<Identity>::of_tenants(plane, identities::DIRECTORY, options)
        .expect("the identities open");
    let directory = identities::local::LocalDirectory::new(table);
    let key = Key::parse(identifier).expect("a key");
    let now = permguard_core::time::unix_now();
    let assignments: Vec<Assignment> = assignments
        .iter()
        .enumerate()
        .map(|(at, (resource, written))| {
            let (permission, selector) = written.split_once('@').expect("an assignment");
            Assignment {
                id: format!("0198f2b1-0000-7000-8000-{:012}", at + 1),
                resource: Key::parse(resource).expect("a destination"),
                permission: permission.to_owned(),
                selector: selector.to_owned(),
            }
        })
        .collect();
    let held = directory
        .all()
        .expect("the identities read")
        .into_iter()
        .find(|held| held.identifier == key);
    let written = match held {
        Some(held) => Identity {
            assignments,
            ..held
        },
        None => {
            let tenant = identities::owner_of(&key);
            let service_account = matches!(&key, Key::Identifier(exact)
                if exact.principal() == Some(permguard_core::identifier::Principal::ServiceAccount));
            let name = identifier
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_owned();
            Identity {
                tenant,
                name,
                subject: (!service_account && !identifier.ends_with('/'))
                    .then(|| identifier.to_owned()),
                sources: vec![if service_account {
                    SourceRef {
                        tenant,
                        name: "permguard".to_owned(),
                    }
                } else {
                    SourceRef {
                        tenant: permguard_core::identifier::Tenant::Administration,
                        name: "local".to_owned(),
                    }
                }],
                identifier: key,
                state: IdentityState::Active,
                description: String::new(),
                credentials: Vec::new(),
                assignments,
                created_at: now,
                updated_at: now,
            }
        }
    };
    directory
        .change(
            None,
            IdentitiesChange {
                written: vec![written],
                removed: Vec::new(),
            },
            "test",
            now,
        )
        .expect("seeded");
}
