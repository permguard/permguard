// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Host that runs a Control Plane and two Data Planes registers its Data Planes' keys at the
//! Control Plane over its Peer API, and the Control Plane reports them once the Host is revoked
//! (`req1-iam-community.md` Memberships, step 3; Key registration; Revocation; SEC-019, SEC-003,
//! SEC-047).
//!
//! The all-in-one runs the Platform, Authority, Control and Data Planes, the Data Planes a list of
//! two, each naming its Control Plane by `dataPlane.control`, its Peer API's URL and its
//! identifier. The development administrator gives the rights of the specification's table: the
//! Host `hosts.enroll` toward the Control Plane, each Data Plane `data-plane-member` there, and the
//! Control Plane `key-reporter` toward the Authority Plane. Then, with nothing else done:
//!
//! 1. the Host proves the Control Plane's credential under the published authorities, enrolls
//!    there with its own token, and registers each Data Plane's keys there with that space's own
//!    token, read back from what the Control Plane keeps and from what the Host keeps; each Data
//!    Plane then joins, at start, the Control Plane its own entry names, which answers no
//!    membership, no grant admitting it;
//! 2. the administrator revokes the Host at the Authority Plane;
//! 3. the Control Plane learns it from the Authority Plane's revocations, refuses the Host, and
//!    reports the keys its Data Planes registered, which the Authority Plane lists as reported;
//!    its side of the memberships it coordinates records the Host revoked in its own journal.

#![allow(clippy::expect_used)]

mod support;

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

use permguard_client::credentials::CredentialFiles;
use permguard_client::tls::{ServerTrusted, TlsOptions};
use permguard_client::token_source::{AuthorityPlane, Credentials, Renewal, TokenSource};
use permguard_core::identifier::Identifier;
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};
use permguard_host::membership::registration::host::RegisteredStore as _;
use permguard_host::membership::registration::registrar::{RegistrationStore as _, Registry};
use permguard_host::membership::registration::store::{VolumeRegistered, VolumeRegistrations};

const PREFIX: &str = "permguard://localhost/global/local";
const AUTHORITY_PLANE: &str = "permguard://localhost/global/local/authority-plane";
const BILLING: &str = "permguard://localhost/global/local/control-plane/billing";
const BILLING_DP_01: &str = "permguard://localhost/global/local/data-plane/billing-dp-01";
const BILLING_DP_02: &str = "permguard://localhost/global/local/data-plane/billing-dp-02";
/// The zone of billing the Data Planes' rights name.
const ZONE: &str = "0198f2aa-0000-7000-8000-000000000010";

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
    fn stop(mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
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
    peer: u16,
}

/// Writes the configuration: the Platform and Authority Planes, and with `planes` the Control
/// Plane and its two Data Planes, each following it on the Peer API; the Host's registrations
/// every five seconds, the Control Plane's reading of the revocations every two.
fn configure(dir: &Path, ports: Ports, planes: bool) {
    let (runtime, planes) = if planes {
        let data = |stem: &str| {
            format!(
                "\x20 - credential: {{ cert: tls/{stem}.pem, key: tls/{stem}.key }}\n\
                 \x20   public:\n      http: {{ addr: 127.0.0.1:{} }}\n\
                 \x20   control: {{ url: \"https://localhost:{}\", identifier: \"{BILLING}\" }}\n",
                free_port(),
                ports.peer
            )
        };
        (
            "[platform, authority, control, data]",
            format!(
                "peer:\n  addr: 127.0.0.1:{}\n\
                 controlPlane:\n  credential: {{ cert: tls/billing.pem, key: tls/billing.key }}\n  \
                 public:\n    http: {{ addr: 127.0.0.1:{} }}\n\
                 dataPlane:\n{}{}",
                ports.peer,
                free_port(),
                data("billing-dp-01"),
                data("billing-dp-02"),
            ),
        )
    } else {
        ("[platform, authority]", String::new())
    };
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{host}\n\
             runtime:\n  planes: {runtime}\n\
             {platform}\
             audit:\n  ship_interval: 5s\n\
             revocation:\n  refresh: 2s\n\
             authorityPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{authority}, public_url: \"https://localhost:{authority}\", tls: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }} }}\n\
             operations:\n\
             \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
             \x20 secrets: {{ provider: directory }}\n\
             {planes}",
            host = free_port(),
            platform = support::platform(
                ports.platform,
                &format!("https://localhost:{}", ports.authority), &support::SHARED
            ),
            authority = ports.authority,
        ),
    )
    .expect("the config writes");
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

/// What the process logged, for a failure's message.
fn logged(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("stdout.log")).unwrap_or_default()
}

/// Issues the credential of `identifier` under the volume's local authority, `tls/ca.pem`, to
/// `tls/<stem>.pem` and `.key`, for client and server use, with the DNS name `localhost`.
fn attest(dir: &Path, stem: &str, identifier: &str) {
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
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("parameters");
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
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let certificate = params.signed_by(&key, &issuer).expect("signed");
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

/// Runs the CLI with `args` as the development administrator, finding the Authority Plane through
/// the Platform Plane; a refusal fails the test.
fn cli(dir: &Path, ports: Ports, args: &[&str]) {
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
}

/// The Authority Plane's REST API, as the development administrator calls it with its token.
fn administrator(dir: &Path, ports: Ports) -> permguard_client::http::Client {
    let anchored = TlsOptions {
        server_trust: Some(ServerTrusted(Arc::new(UnderAnchor::new(
            Arc::new(PlatformAnchor::read(&dir.join("tls/ca.pem")).expect("the anchor")),
            Identifier::parse(AUTHORITY_PLANE).expect("an identifier"),
        )))),
        ..TlsOptions::default()
    };
    let source = Arc::new(
        TokenSource::new(
            AuthorityPlane::at(&format!("https://localhost:{}", ports.authority)),
            Credentials::Certificate(CredentialFiles::new(
                dir.join("tls/administrator.pem"),
                dir.join("tls/administrator.key"),
            )),
            None,
            Renewal::Cli,
            anchored.clone(),
        )
        .expect("a source"),
    );
    permguard_client::http::Client::new(
        Duration::from_secs(10),
        TlsOptions {
            authorizer: Some(source.toward(Some(AUTHORITY_PLANE))),
            ..anchored
        },
        true,
    )
    .expect("a client")
}

/// The registry the Control Plane's space keeps.
fn registry(dir: &Path) -> Registry {
    let space =
        permguard_host::spaces::space_at(dir, permguard_core::identifier::Kind::ControlPlane)
            .expect("the space registry reads")
            .expect("the Control Plane's space");
    VolumeRegistrations::new(dir, space.plane_id())
        .load()
        .expect("the registrations read")
}

/// Waits until `done` holds, at most a minute and a half, failing with `what` and the log.
fn wait_until(dir: &Path, what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while !done() {
        assert!(
            Instant::now() < deadline,
            "{what}, never seen:\n{}",
            logged(dir)
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(unix)]
#[test]
#[ignore = "WP-07: it gives the Host and Plane identities their assignments with `authority rights set`, whose route WP-03 removed with the rights table; the identities' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn sec_019_sec_003_sec_047_data_planes_register_at_their_control_plane_over_the_peer_api() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-control-registrations-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    let ports = Ports {
        platform: free_port(),
        authority: free_port(),
        peer: free_port(),
    };
    // The first start provisions the volume and its local authority; each space is then given a
    // credential of its own under it, as an operator gives each space its certificate.
    configure(&dir, ports, false);
    start(&dir).stop();
    attest(&dir, "billing", BILLING);
    attest(&dir, "billing-dp-01", BILLING_DP_01);
    attest(&dir, "billing-dp-02", BILLING_DP_02);
    configure(&dir, ports, true);
    let running = start(&dir);

    // The rights of the specification's table (Rights): every Host enrolls at the Control Plane,
    // each Data Plane joins it on its zone, and every Control Plane reports a revoked Host's keys.
    let host_prefix = format!("{PREFIX}/host/");
    let member =
        format!("data-plane-member@plane/control/tenant/application/profile/native/zone/{ZONE}/*");
    for (identifier, resource, scope) in [
        (
            host_prefix.as_str(),
            BILLING,
            "hosts.enroll@plane/control/*",
        ),
        (BILLING_DP_01, BILLING, member.as_str()),
        (BILLING_DP_02, BILLING, member.as_str()),
        (
            &format!("{PREFIX}/control-plane/"),
            AUTHORITY_PLANE,
            "key-reporter@plane/authority",
        ),
    ] {
        cli(
            &dir,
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

    let host = permguard_host::credential::identifier_of(&dir.join("tls/host.pem"))
        .expect("the Host's credential");
    let host_id = host.name().expect("a Host's name").as_str().to_owned();
    // Registered at the Control Plane, and the acknowledgement kept by the Host, by plane id.
    wait_until(
        &dir,
        "both Data Planes' keys registered at the Control Plane and acknowledged",
        || {
            let held = registry(&dir);
            let Ok(kept) = VolumeRegistered::new(&dir).load() else {
                return false;
            };
            held.spaces.len() == 2
                && held.spaces.iter().all(|(plane_id, held)| {
                    kept.coordinators
                        .get(BILLING)
                        .and_then(|at| at.spaces.get(plane_id))
                        .and_then(|at| at.acknowledged.as_deref())
                        == Some(held.digest.as_str())
                })
        },
    );

    // SEC-019: the Host enrolled there with its own token, under its own identifier, and each
    // Data Plane registered on it, under its own identifier, with its `data.attest` key.
    let held = registry(&dir);
    assert_eq!(held.hosts[&host_id].identifier, host.to_string());
    assert_eq!(held.hosts[&host_id].revoked_at, None);
    assert_eq!(
        held.spaces
            .values()
            .map(|space| space.identifier.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([BILLING_DP_01, BILLING_DP_02]),
        "the two Data Planes, nothing else"
    );
    for space in held.spaces.values() {
        assert_eq!(space.host_id, host_id, "{}", space.identifier);
        assert_eq!(space.generation_kind, "claim", "{}", space.identifier);
    }
    assert_eq!(
        held.keys
            .values()
            .map(|holder| holder.purpose.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["data.attest"])
    );
    // SEC-047: the Host registered at the Control Plane its Data Planes name, by its identifier,
    // and at no other.
    let kept = VolumeRegistered::new(&dir)
        .load()
        .expect("the Host's state");
    assert_eq!(
        kept.coordinators
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([BILLING])
    );

    // Each Data Plane of the list joins, at start, the Control Plane its own entry names: with no
    // grant there, its Host says the space holds no membership (Memberships, step 2).
    wait_until(
        &dir,
        "each Data Plane's join at start answered by its Control Plane",
        || {
            let log = logged(&dir);
            held.spaces.keys().all(|plane_id| {
                log.lines().any(|line| {
                    line.contains("\"host.join_state\"")
                        && line.contains(plane_id.as_str())
                        && line.contains("\"holds\":false")
                })
            })
        },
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

    // SEC-003: the Control Plane learns it, refuses the Host from then on, and reports every
    // credential key a registration of its Data Planes proved, until acknowledged.
    wait_until(&dir, "the revoked Host's keys reported", || {
        registry(&dir)
            .hosts
            .get(&host_id)
            .is_some_and(|held| held.revoked_at.is_some() && held.reported)
    });
    let reported: BTreeSet<String> = registry(&dir).credentials.into_keys().collect();
    assert_eq!(reported.len(), 2, "one credential key a Data Plane");
    let listed = client
        .get(&endpoint, "/authority/v1/revocations?page_size=1000")
        .expect("the revocations are answered");
    assert_eq!(listed.status, 200, "{}", listed.body);
    let listed: serde_json::Value = serde_json::from_str(&listed.body).expect("JSON");
    let keys: BTreeSet<String> = listed["revocations"]
        .as_array()
        .expect("revocations")
        .iter()
        .filter(|held| {
            held["revoked"] == "key"
                && held["identifier"] == host.to_string()
                && held.get("authority").is_none()
        })
        .filter_map(|held| held["thumbprint"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(keys, reported, "every key reported, by the revoked Host");

    // The same read revoked the Host for the memberships the Control Plane's space coordinates:
    // its side recorded it in its own journal, beside the registrations, so it stays revoked
    // across a restart and no membership of it is resumed (D-WP84-2). Stopped, the side opened
    // from the volume holds it, before any read of the revocations.
    let control =
        permguard_host::spaces::space_at(&dir, permguard_core::identifier::Kind::ControlPlane)
            .expect("the space registry reads")
            .expect("the Control Plane's space");
    running.stop();
    let volume = permguard_host::storage::volume::Volume::claim(
        &dir,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("the stopped volume opens");
    let side = permguard_host::membership::Store::open_in(
        Arc::new(
            permguard_host::membership::files::FileMembers::open(&volume, control.plane_id())
                .expect("the Control Plane's side opens"),
        ),
        None,
    )
    .expect("its journal replays");
    assert!(
        side.host_recorded_revoked(
            &permguard_host::secrets::parse_uuid(&host_id).expect("a host_id")
        ),
        "the Control Plane's side keeps the Host revoked"
    );
}
