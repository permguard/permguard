// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Several Planes of one kind on one Host, end to end (`req1-iam-community.md` Host: "two Control
//! Planes on one Host answer on the same address"; Host Space Capabilities, Today and target; Files
//! on the volume; SEC-018, ARCH-010).
//!
//! The all-in-one runs two Control Planes, `control-plane/billing` and `control-plane/payments`,
//! its `controlPlane` section a list with one entry per space, each with its own attestation and
//! listeners. Each answers as its own identifier: a zone created on one is held by it alone, in its
//! own space, with its own audit trails, and a token for one is refused by the other. The Peer API,
//! one listener, shows each space's attestation by the server name asked. On the volume no
//! directory names a resource profile. The same Host on `postgresql-s3` keeps each Control Plane's
//! catalog and trails under its own plane id in the shared state; that test needs both servers,
//! as `permguard_postgres::testing` and `permguard_s3::testing` say. Two Data Planes beside the two
//! Control Planes, one attested by an X.509-SVID, each keep their own side of their memberships
//! in their own space. The Authority Plane beside them groups its root stores under
//! `data/{rights, lists, trust}`.

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

const BILLING: &str = "permguard://localhost/global/local/control-plane/billing";
const PAYMENTS: &str = "permguard://localhost/global/local/control-plane/payments";
const BILLING_DP: &str = "permguard://localhost/global/local/data-plane/billing-dp-01";
const PAYMENTS_DP: &str = "permguard://localhost/global/local/data-plane/payments-dp-01";
const AUTHORITY: &str = "permguard://localhost/global/local/authority-plane";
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

/// The ports of the process.
#[derive(Clone, Copy)]
struct Ports {
    platform: u16,
    authority: u16,
    billing: u16,
    payments: u16,
    peer: u16,
    billing_dp: u16,
    payments_dp: u16,
}

/// A listener over HTTP and gRPC on `port`, serving `cert`.
fn public(port: u16, cert: &str, client_auth: &str) -> String {
    let tls =
        format!("tls: {{ cert: tls/{cert}.pem, key: tls/{cert}.key, client_auth: {client_auth} }}");
    format!(
        "http: {{ enabled: true, addr: 127.0.0.1:{port}, \
         public_url: \"https://localhost:{port}\", {tls} }}\n      \
         grpc: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}"
    )
}

/// Writes the configuration: the Platform and Authority Planes, the Control Planes `control`
/// names, a list with one entry per space, and with `data` two Data Planes beside them, a list
/// too; none on the first start, which provisions the volume. `storage` is the backend's section:
/// none on a volume.
fn configure(dir: &Path, ports: Ports, control: bool, data: Option<&str>, storage: &str) {
    // The Peer API serves the spaces that coordinate memberships: none before the Control Planes.
    let (planes, peer) = match (control, data.is_some()) {
        (true, true) => (
            "[platform, authority, control, data]",
            format!("peer:\n  addr: 127.0.0.1:{}\n", ports.peer),
        ),
        (true, false) => (
            "[platform, authority, control]",
            format!("peer:\n  addr: 127.0.0.1:{}\n", ports.peer),
        ),
        (false, _) => ("[platform, authority]", String::new()),
    };
    // Each Data Plane its own attestation: billing's the attestation `data` gives, payments' a
    // certificate its listener shows.
    let data = data.map_or_else(String::new, |billing| {
        format!(
            "dataPlane:\n\
             \x20 - attestation: {billing}\n\
             \x20   public:\n      {}\n\
             \x20 - attestation: {{ cert: tls/payments-dp-01.pem, key: tls/payments-dp-01.key }}\n\
             \x20   public:\n      {}\n",
            public(ports.billing_dp, "server", "attestation"),
            public(ports.payments_dp, "payments-dp-01", "attestation"),
        )
    });
    let control = if control {
        format!(
            "controlPlane:\n\
             \x20 - attestation: {{ cert: tls/billing.pem, key: tls/billing.key }}\n\
             \x20   public:\n      {}\n\
             \x20 - attestation: {{ cert: tls/payments.pem, key: tls/payments.key }}\n\
             \x20   public:\n      {}\n",
            public(ports.billing, "billing", "attestation"),
            public(ports.payments, "payments", "attestation"),
        )
    } else {
        String::new()
    };
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{host}\n\
             {peer}\
             public:\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
             runtime:\n  planes: {planes}\n\
             {storage}\
             {platform}\
             authorityPlane:\n  public:\n    {authority}\n\
             {control}{data}",
            host = free_port(),
            platform = support::platform(
                ports.platform,
                &format!("https://localhost:{}", ports.authority),
                &support::SHARED
            ),
            authority =
                public(ports.authority, "authority-plane", "none").replace("\n      ", "\n    "),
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

/// Issues the attestation of the Control Plane `identifier` under the volume's local authority,
/// `tls/ca.pem`, to `tls/<stem>.pem` and `.key`, with its own DNS name for the Peer API, which
/// its public listener serves too.
fn attest(dir: &Path, stem: &str, identifier: &str) {
    let tls = dir.join("tls");
    let authority_key = rcgen::KeyPair::from_pem(
        &std::fs::read_to_string(tls.join("ca.key")).expect("the local authority's key"),
    )
    .expect("parses");
    // The local authority as provisioning describes it, signing with its key.
    let mut authority = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    authority.distinguished_name.push(
        rcgen::DnType::CommonName,
        "permguard local development authority",
    );
    let issuer = rcgen::Issuer::new(authority, authority_key);
    let mut params =
        rcgen::CertificateParams::new(vec![format!("{stem}.localhost")]).expect("parameters");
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

/// What one command line answered.
struct Answered {
    status: u8,
    report: serde_json::Value,
    code: String,
    said: String,
}

/// Runs the CLI with `args` as the development administrator, finding the Authority Plane through
/// the Platform Plane, under `-o json`.
fn cli(dir: &Path, ports: Ports, args: &[&str]) -> Answered {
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
        "--tls-cert-file",
        &path("administrator.pem"),
        "--tls-key-file",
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

/// A command toward the Control Plane `identifier` at `port`: the first call after a change of
/// rights may meet the token it revoked, dropped, and the next asks a new one.
fn toward(dir: &Path, ports: Ports, identifier: &str, port: u16, args: &[&str]) -> Answered {
    let endpoint = format!("https://localhost:{port}");
    // Each Control Plane's listener serves its attestation, which names it by its own DNS name
    // beside the identifier the CLI proves (D-883).
    let named = if identifier == LOCAL_CONTROL {
        None
    } else if port == ports.billing {
        Some("billing.localhost")
    } else if port == ports.payments {
        Some("payments.localhost")
    } else {
        None
    };
    let mut line = vec![
        "--control-plane",
        identifier,
        "--control-endpoint",
        &endpoint,
    ];
    if let Some(named) = named {
        line.extend(["--tls-server-name", named]);
    }
    line.extend(args);
    let first = cli(dir, ports, &line);
    if first.status != 0 && first.code == "unauthenticated" {
        return cli(dir, ports, &line);
    }
    first
}

/// Keeps the certificate a server shows, its handshake signature checked for real.
#[derive(Debug, Default)]
struct Shown(Mutex<Option<Vec<u8>>>);

impl rustls::client::danger::ServerCertVerifier for Shown {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.0.lock().expect("held") = Some(end_entity.as_ref().to_vec());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            signed,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The URI SAN of the attestation the Peer API at `port` shows a caller asking `name`.
fn shown(dir: &Path, port: u16, name: &str) -> Option<String> {
    use rustls::pki_types::pem::PemObject as _;
    use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};

    let verifier = Arc::new(Shown::default());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier) as _)
        .with_client_auth_cert(
            CertificateDer::pem_file_iter(dir.join("tls/administrator.pem"))
                .expect("the certificate")
                .collect::<Result<Vec<_>, _>>()
                .expect("reads"),
            rustls::pki_types::PrivateKeyDer::from_pem_file(dir.join("tls/administrator.key"))
                .expect("the key"),
        )
        .expect("a client identity");
    let mut connection = rustls::ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(name.to_owned()).expect("a name"),
    )
    .expect("a connection");
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).expect("connects");
    while connection.is_handshaking() {
        connection.complete_io(&mut tcp).ok()?;
    }
    let der = verifier.0.lock().expect("held").clone()?;
    let (_, parsed) = X509Certificate::from_der(&der).expect("parses");
    parsed
        .subject_alternative_name()
        .expect("reads")
        .expect("names")
        .value
        .general_names
        .iter()
        .find_map(|name| match name {
            GeneralName::URI(uri) => Some((*uri).to_owned()),
            _ => None,
        })
}

/// Every directory below `root`, whatever its depth.
fn directories(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                found.push(path.clone());
                pending.push(path);
            }
        }
    }
    found
}

/// The zones each Control Plane created: billing's, then payments'.
struct Served {
    invoices: String,
    salaries: String,
}

/// Runs two Control Planes on one Host over `dir`, its state where `storage` keeps it, and proves
/// end to end that each answers as its own identifier and serves its own state: one Peer API
/// listener showing each space's attestation by the server name asked, a zone created on each held
/// by it alone, and a token for one refused by the other. Answers the zones, the process stopped.
#[cfg(unix)]
fn two_control_planes(dir: &Path, storage: &str) -> Served {
    let ports = Ports {
        platform: free_port(),
        authority: free_port(),
        billing: free_port(),
        payments: free_port(),
        peer: free_port(),
        billing_dp: free_port(),
        payments_dp: free_port(),
    };
    // The first start provisions the volume and its local authority; each Control Plane is then
    // given an attestation of its own under it, as an operator gives each space its certificate.
    configure(dir, ports, false, None, storage);
    start(dir).stop();
    attest(dir, "billing", BILLING);
    attest(dir, "payments", PAYMENTS);
    configure(dir, ports, true, None, storage);
    let running = start(dir);
    // One Peer API listener, every space: the attestation shown is the space the name asks.
    assert_eq!(
        shown(dir, ports.peer, "billing.localhost").as_deref(),
        Some(BILLING)
    );
    assert_eq!(
        shown(dir, ports.peer, "payments.localhost").as_deref(),
        Some(PAYMENTS)
    );

    // The administrator's rights toward each Control Plane, by its identifier.
    // A change of rights revokes the tokens it changes: the next call meets the one it revoked,
    // dropped, and asks a new one.
    for control in [BILLING, PAYMENTS] {
        let line = [
            "authority",
            "rights",
            "set",
            ADMINISTRATOR,
            "--resource",
            control,
            "--scope",
            "zone-manager@plane/control/*",
        ];
        let mut set = cli(dir, ports, &line);
        if set.status != 0 && set.code == "unauthenticated" {
            set = cli(dir, ports, &line);
        }
        assert_eq!(set.status, 0, "{control}: {}", set.said);
    }

    // A zone on each, through its own listener and a token for it alone.
    let created = toward(
        dir,
        ports,
        BILLING,
        ports.billing,
        &["zones", "create", "invoices"],
    );
    assert_eq!(created.status, 0, "billing: {}", created.said);
    let invoices = created.report["zone"]["id"]
        .as_str()
        .or_else(|| created.report["id"].as_str())
        .expect("the zone's id")
        .to_owned();
    let created = toward(
        dir,
        ports,
        PAYMENTS,
        ports.payments,
        &["zones", "create", "salaries"],
    );
    assert_eq!(created.status, 0, "payments: {}", created.said);
    let salaries = created.report["zone"]["id"]
        .as_str()
        .or_else(|| created.report["id"].as_str())
        .expect("the zone's id")
        .to_owned();

    // Each holds its own zone alone.
    let listed = toward(dir, ports, BILLING, ports.billing, &["zones", "list"]);
    assert_eq!(listed.status, 0, "{}", listed.said);
    let billing_zones = listed.report.to_string();
    assert!(billing_zones.contains(&invoices), "{billing_zones}");
    assert!(!billing_zones.contains(&salaries), "{billing_zones}");
    let listed = toward(dir, ports, PAYMENTS, ports.payments, &["zones", "list"]);
    assert_eq!(listed.status, 0, "{}", listed.said);
    let payments_zones = listed.report.to_string();
    assert!(payments_zones.contains(&salaries), "{payments_zones}");
    assert!(!payments_zones.contains(&invoices), "{payments_zones}");

    // A command for one Control Plane sent to the other's listener reaches nothing: the CLI
    // proves the Plane by the URI SAN of its certificate and refuses in the handshake, before
    // its token, whose audience the other would refuse too, is sent (D-883).
    let crossed = toward(dir, ports, BILLING, ports.payments, &["zones", "list"]);
    assert_ne!(crossed.status, 0, "{}", crossed.report);
    assert_eq!(crossed.code, "identity_mismatch", "{}", crossed.said);
    running.stop();
    Served { invoices, salaries }
}

#[cfg(unix)]
#[test]
fn sec_018_two_control_planes_of_one_host_each_serve_their_own_state() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-several-control-planes-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    let Served { invoices, salaries } = two_control_planes(&dir, "");

    // On the volume: two spaces of one kind in the registry, each with its own data and trails.
    let (billing, billing_data) =
        permguard_host::spaces::testing::registered(&dir, BILLING).expect("billing's space");
    let (payments, payments_data) =
        permguard_host::spaces::testing::registered(&dir, PAYMENTS).expect("payments' space");
    assert_ne!(billing.plane_id(), payments.plane_id());
    let zone = |data: &Path, zone: &str| data.join("tenants/application/zones").join(zone);
    assert!(
        zone(&billing_data, &invoices).is_dir(),
        "billing's zone in its space"
    );
    assert!(!zone(&billing_data, &salaries).exists());
    assert!(
        zone(&payments_data, &salaries).is_dir(),
        "payments' zone in its space"
    );
    assert!(!zone(&payments_data, &invoices).exists());
    for space in [&billing, &payments] {
        let trails = dir.join(space.directory()).join("audit/trails/security");
        assert!(
            std::fs::read_dir(&trails).is_ok_and(|mut held| held.next().is_some()),
            "{}: the space's own security trail",
            space.identifier()
        );
    }
    // Files on the volume (Authority Plane: `spaces/<plane_id>/data/{rights, lists, trust}`;
    // D-613): its root stores are grouped by the decision they record, none at the data's root.
    let (_, authority_data) = permguard_host::spaces::testing::registered(&dir, AUTHORITY)
        .expect("the Authority Plane's space");
    for grouped in [
        "rights",
        "rights/moves",
        "lists",
        "trust/authorities",
        "trust/published",
        "trust/plans",
        "trust/revocations",
        "trust/successions",
    ] {
        assert!(
            authority_data.join(grouped).is_dir(),
            "{grouped} in {}",
            authority_data.display()
        );
    }
    for loose in [
        "authorities",
        "published",
        "plans",
        "revocations",
        "successions",
        "moves",
    ] {
        assert!(
            !authority_data.join(loose).exists(),
            "{loose} at the root of {}",
            authority_data.display()
        );
    }
    // Every Plane's files are under its space: the volume keeps no `data/`, no stream layout
    // marker of a Plane kind beside the spaces (Files on the volume).
    assert!(!dir.join("data").exists(), "the volume keeps no data/");
    // An offline command finds no single Control Plane to guess.
    let several =
        permguard_host::spaces::state_at(&dir, permguard_core::identifier::Kind::ControlPlane)
            .expect_err("several Control Planes");
    assert!(several.contains("several Planes"), "{several}");

    // ARCH-010: the resource profile is a namespace, never a directory of any space.
    let profiled: Vec<_> = directories(&dir.join("spaces"))
        .into_iter()
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name == "profile" || name == "native")
        })
        .collect();
    assert!(profiled.is_empty(), "{profiled:?}");
}

/// The `storage` section of a Host on the test's PostgreSQL schema and its bucket's prefix, and the
/// secrets it names, written to the volume's secret directory, owner-only: the database's password,
/// the bucket's secret, and the key-encryption key that seals the Host's keys in the database.
#[cfg(unix)]
fn shared_storage(
    dir: &Path,
    database: &permguard_postgres::Config,
    bucket: &permguard_s3::Config,
) -> String {
    use std::os::unix::fs::PermissionsExt as _;

    let secrets = dir.join("operations/secrets");
    std::fs::create_dir_all(&secrets).expect("the secret directory");
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).expect("owner-only");
    let mut kek = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut kek).expect("random");
    for (name, value) in [
        (
            "postgres-password",
            database.password.clone().unwrap_or_default().into_bytes(),
        ),
        ("s3-secret", bucket.secret.as_bytes().to_vec()),
        ("kek", kek.to_vec()),
    ] {
        let path = secrets.join(name);
        std::fs::write(&path, value).expect("a secret");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only");
    }
    let (scheme, ca) = match std::env::var("PERMGUARD_TEST_S3_CA") {
        Ok(ca) => ("https", format!("    ca: {ca}\n")),
        Err(_) => ("http", String::new()),
    };
    format!(
        "storage:\n  backend: postgresql-s3\n  postgresql:\n    host: {host}\n    port: {port}\n    \
         database: {name}\n    user: {user}\n    password_ref: postgres-password\n    \
         schema: {schema}\n    tls: disabled\n  s3:\n    endpoint: {scheme}://{s3host}:{s3port}\n    \
         region: {region}\n    bucket: {bucket_name}\n    prefix: {prefix}\n    \
         access_key: {access}\n    secret_ref: s3-secret\n    encryption: none\n{ca}\
         operations:\n  secrets: {{ provider: directory }}\n  keys: {{ custody: file, kek_ref: kek }}\n",
        host = database.host,
        port = database.port,
        name = database.database,
        user = database.user,
        schema = database
            .schema
            .as_deref()
            .expect("a schema of the test's own"),
        s3host = bucket.host,
        s3port = bucket.port,
        region = bucket.region,
        bucket_name = bucket.bucket,
        prefix = bucket.prefix,
        access = bucket.access_key,
    )
}

/// SEC-018 on `postgresql-s3` (`req1-iam-community.md` Instances: every Plane's state in the
/// database, one `plane_id` per Plane; Host Space Capabilities, Today and target: several Planes of
/// one kind, told apart by their plane id): the same two Control Planes, their Host's state in a
/// database and a bucket. Each serves its own state, and the shared state keeps each one's
/// catalog and audit trails under its own plane id, never the other's.
#[cfg(unix)]
#[test]
fn sec_018_two_control_planes_of_one_host_each_serve_their_own_state_on_postgresql_and_s3() {
    let test =
        "sec_018_two_control_planes_of_one_host_each_serve_their_own_state_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (
        permguard_postgres::testing::server(test),
        permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled),
    ) else {
        return;
    };
    let dir = std::env::temp_dir().join(format!(
        "permguard-several-control-planes-shared-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    // A schema of the test's own, migrated before the process starts as every test's schema is,
    // and a prefix of its own: the start the test bounds is the process's, never the database's
    // migration, whose length is the database server's load (D-WP83-10). The process finds the
    // schema at this build's version and changes nothing.
    let schema = permguard_postgres::testing::scratch_with(&server, 2, true);
    let database = permguard_postgres::testing::config(&server, Some(schema.schema.clone()), 2);
    let bucket = permguard_s3::Config {
        prefix: format!("several-{}-{}/", std::process::id(), schema.schema),
        ..bucket
    };
    let storage = shared_storage(&dir, &database, &bucket);
    let Served { invoices, salaries } = two_control_planes(&dir, &storage);

    // The shared state: two spaces of one kind in the registry, each with its own catalog and its
    // own security trail, by its plane id.
    let rows = |statement: &str| -> Vec<(Vec<u8>, String)> {
        schema
            .database
            .write(|unit| {
                Ok(unit
                    .query(statement, &[])?
                    .iter()
                    .map(|row| (row.get(0), row.get(1)))
                    .collect())
            })
            .expect("read")
    };
    let spaces = rows(
        "SELECT plane_id, identifier FROM permguard_spaces WHERE kind = 'control-plane'
         ORDER BY identifier",
    );
    let space = |identifier: &str| {
        spaces
            .iter()
            .find(|(_, held)| held == identifier)
            .map(|(plane_id, _)| plane_id.clone())
            .unwrap_or_else(|| panic!("{identifier} has no space: {spaces:?}"))
    };
    let (billing, payments) = (space(BILLING), space(PAYMENTS));
    assert_ne!(billing, payments);
    let zones = rows("SELECT plane_id, id FROM permguard_zones ORDER BY id");
    assert_eq!(zones.len(), 2, "{zones:?}");
    assert!(
        zones.contains(&(billing.clone(), invoices.clone())),
        "{zones:?}"
    );
    assert!(
        zones.contains(&(payments.clone(), salaries.clone())),
        "{zones:?}"
    );
    let trails =
        rows("SELECT plane_id, resource FROM permguard_audit_trails WHERE class = 'security'");
    for (name, plane_id) in [("billing", &billing), ("payments", &payments)] {
        assert!(
            trails.iter().any(|(held, _)| held == plane_id),
            "{name}: the space's own security trail, under its plane id: {trails:?}"
        );
    }
    // Every Plane's state is in the database: the volume keeps no `data/` and no `spaces/`.
    assert!(!dir.join("data").exists(), "the volume keeps no data/");
    assert!(
        std::fs::read_dir(dir.join("spaces"))
            .map(|mut held| held.next().is_none())
            .unwrap_or(true),
        "no space's state on the volume"
    );
}

/// The start refused under `body`, a configuration whose kind sections are as written, with what
/// the process said.
fn refused(tag: &str, body: &str) -> String {
    let dir = std::env::temp_dir().join(format!(
        "permguard-several-planes-refused-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             public:\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
             {platform}{body}",
            platform = support::platform(free_port(), "https://localhost:8443", &support::SHARED),
        ),
    )
    .expect("the config writes");
    let output = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", &dir)
        .output()
        .expect("the runtime runs");
    assert!(!output.status.success(), "{tag}: the start is refused");
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Configure (`req1-iam-community.md`): a kind's section is a mapping, or a list of mappings for a
/// kind a Host runs several of, the Control Plane and the Data Plane; the Authority Plane, one per
/// partition, takes one mapping; an empty list runs no Plane.
#[test]
fn sec_018_a_list_is_refused_where_a_host_runs_one_plane_of_the_kind() {
    let said = refused(
        "authority",
        "runtime:\n  planes: [platform, authority]\n\
         authorityPlane:\n  - public:\n      http: { enabled: true, addr: 127.0.0.1:0 }\n",
    );
    assert!(said.contains("`authorityPlane` is one mapping"), "{said}");

    let said = refused(
        "empty",
        "runtime:\n  planes: [platform, control]\ncontrolPlane: []\n",
    );
    assert!(
        said.contains("is an empty list, which runs no Plane"),
        "{said}"
    );
}

/// A SPIFFE Workload API answering `svids`, counting the requests it was asked.
#[derive(Clone)]
struct Workload {
    svids: Vec<permguard_client::workload_api::X509Svid>,
    asked: Arc<std::sync::atomic::AtomicUsize>,
}

impl tonic::server::NamedService for Workload {
    const NAME: &'static str = "SpiffeWorkloadAPI";
}

type Answers = std::pin::Pin<
    Box<
        dyn futures_core::Stream<
                Item = Result<permguard_client::workload_api::X509SvidResponse, tonic::Status>,
            > + Send,
    >,
>;

struct Fetch(Vec<permguard_client::workload_api::X509Svid>);

impl tonic::server::ServerStreamingService<permguard_client::workload_api::X509SvidRequest>
    for Fetch
{
    type Response = permguard_client::workload_api::X509SvidResponse;
    type ResponseStream = Answers;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<tonic::Response<Answers>, tonic::Status>>
                + Send,
        >,
    >;

    fn call(
        &mut self,
        _: tonic::Request<permguard_client::workload_api::X509SvidRequest>,
    ) -> Self::Future {
        let svids = self.0.clone();
        Box::pin(async move {
            let answers: Answers = Box::pin(async_stream::stream! {
                yield Ok(permguard_client::workload_api::X509SvidResponse { svids });
            });
            Ok(tonic::Response::new(answers))
        })
    }
}

impl tower::Service<http::Request<tonic::body::Body>> for Workload {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let fetch = Fetch(self.svids.clone());
        Box::pin(async move {
            let codec = tonic_prost::ProstCodec::<
                permguard_client::workload_api::X509SvidResponse,
                permguard_client::workload_api::X509SvidRequest,
            >::default();
            Ok(tonic::server::Grpc::new(codec)
                .server_streaming(fetch, request)
                .await)
        })
    }
}

/// Serves the SVID of `id`, signed by `ca`, on a loopback port: the `tcp://` address of the
/// Workload API, and how many times it was asked.
fn workload_api(
    ca: &permguard_host::x509::testing::Ca,
    id: &str,
) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    let (der, key) = ca.attest(id);
    let service = Workload {
        svids: vec![permguard_client::workload_api::X509Svid {
            spiffe_id: id.to_owned(),
            x509_svid: [der, ca.der()].concat(),
            x509_svid_key: key.serialize_der(),
            bundle: ca.der(),
            hint: String::new(),
        }],
        asked: Arc::default(),
    };
    let asked = Arc::clone(&service.asked);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("bound");
    listener.set_nonblocking(true).expect("nonblocking");
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("a listener");
                let incoming = async_stream::stream! {
                    loop {
                        yield listener.accept().await.map(|(stream, _)| stream);
                    }
                };
                tonic::transport::Server::builder()
                    .add_service(service)
                    .serve_with_incoming(incoming)
                    .await
                    .expect("served");
            });
    });
    (format!("tcp://{address}"), asked)
}

/// `req1-iam-community.md` Host (one Host may run Data Planes of different clusters, each in its
/// own membership with its own Control Plane), Host Space Capabilities (Membership sides),
/// Files on the volume (Memberships), Authority Plane and SPIFFE (One SVID per space,
/// Example step 2); SEC-018: two Data Planes beside two Control Planes on one Host, each in its own
/// space, one of them attested by an X.509-SVID its Workload API gives. The Host starts, the SVID's
/// space taking the identifier the Authority Plane's published mapping gives; each Plane keeps its
/// own side of its memberships under `spaces/<plane_id>/members/`, none at the Host's root.
#[cfg(unix)]
#[test]
fn sec_018_two_data_planes_beside_two_control_planes_each_keep_their_own_side() {
    const SVID: &str = "spiffe://localhost/billing-dp-01";
    let dir = std::env::temp_dir().join(format!(
        "permguard-several-data-planes-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    let ports = Ports {
        platform: free_port(),
        authority: free_port(),
        billing: free_port(),
        payments: free_port(),
        peer: free_port(),
        billing_dp: free_port(),
        payments_dp: free_port(),
    };
    configure(&dir, ports, false, None, "");
    start(&dir).stop();

    // The SPIFFE trust domain that attests billing's Data Plane, a fixed root, mapped at the
    // Authority Plane to its identifier, which the Host holds once published.
    let spire = permguard_host::x509::testing::Ca::new("localhost SPIRE", None);
    std::fs::write(dir.join("spire.pem"), spire.pem()).expect("written");
    std::fs::write(
        dir.join("spire.yml"),
        format!(
            "id: spire\nformat: spiffe\ntrust_domain: localhost\nanchor: {{ file: spire.pem }}\n\
             prefixes:\n  - {BILLING_DP}\n\
             map:\n  - spiffe: \"spiffe://localhost/{{name}}\"\n    \
             permguard: \"permguard://localhost/global/local/data-plane/{{name}}\"\n"
        ),
    )
    .expect("written");
    let running = start(&dir);
    let file = dir.join("spire.yml").display().to_string();
    let set = cli(
        &dir,
        ports,
        &["authority", "attestations", "set", "--file", &file],
    );
    assert_eq!(set.status, 0, "{}", set.said);
    running.stop();

    attest(&dir, "billing", BILLING);
    attest(&dir, "payments", PAYMENTS);
    attest(&dir, "payments-dp-01", PAYMENTS_DP);
    let (socket, asked) = workload_api(&spire, SVID);
    configure(
        &dir,
        ports,
        true,
        Some(&format!(
            "{{ spiffe: {{ socket: \"{socket}\", id: \"{SVID}\" }} }}"
        )),
        "",
    );
    let running = start(&dir);
    assert!(
        asked.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "the Host read billing's SVID from its Workload API"
    );
    // Payments' Data Plane on its own listener, proving its own identifier.
    assert_eq!(
        shown(&dir, ports.payments_dp, "payments-dp-01.localhost").as_deref(),
        Some(PAYMENTS_DP)
    );
    running.stop();

    let spaces: Vec<_> = [BILLING, PAYMENTS, BILLING_DP, PAYMENTS_DP]
        .into_iter()
        .map(|identifier| {
            permguard_host::spaces::testing::registered(&dir, identifier)
                .unwrap_or_else(|error| panic!("{identifier}: {error}"))
                .0
        })
        .collect();
    let mut plane_ids: Vec<_> = spaces
        .iter()
        .map(permguard_host::spaces::Space::plane_id)
        .collect();
    plane_ids.sort_unstable();
    plane_ids.dedup();
    assert_eq!(plane_ids.len(), 4, "four spaces, each its own");
    for space in &spaces {
        assert!(
            dir.join(space.directory()).join("members/FORMAT").is_file(),
            "{}: its own side of its memberships, laid out by its start",
            space.identifier()
        );
    }
    assert!(
        !dir.join("host").join("members").exists(),
        "no side of the memberships at the Host's root"
    );
}

/// The development Control Plane, the one a single `controlPlane` mapping runs.
const LOCAL_CONTROL: &str = "permguard://localhost/global/local/control-plane/local";
const DEVELOPER: &str =
    "permguard://localhost/global/local/authority-plane/tenants/application/identity/developer";

/// A client trusting the volume's local CA, presenting the certificate `stem` provisioning wrote,
/// sending `token` when given.
fn presenting(dir: &Path, stem: &str, token: Option<&str>) -> permguard_client::tls::TlsOptions {
    let tls = dir.join("tls");
    permguard_client::tls::TlsOptions {
        ca_file: Some(tls.join("ca.pem")),
        cert_file: Some(tls.join(format!("{stem}.pem"))),
        key_file: Some(tls.join(format!("{stem}.key"))),
        token: token.map(|token| permguard_client::tls::Credential::new(token.as_bytes().to_vec())),
        ..permguard_client::tls::TlsOptions::default()
    }
}

/// The developer's token for `resource`, asked with its certificate at the Authority Plane.
fn developer_toward(dir: &Path, ports: Ports, resource: &str) -> String {
    permguard_client::authority::client(
        &format!("https://localhost:{}", ports.authority),
        &presenting(dir, "developer", None),
        Box::new(permguard_client::narrate::Silent),
    )
    .expect("the Authority Plane's client")
    .issue_token(&permguard_client::authority::TokenAsk {
        client_id: DEVELOPER.to_owned(),
        resource: Some(resource.to_owned()),
        ..permguard_client::authority::TokenAsk::default()
    })
    .unwrap_or_else(|failure| panic!("the developer's token for {resource}: {}", failure.detail))
    .access_token
}

/// What the Data Plane at `port` answers the developer sending `token`, asking a decision in
/// `zone`/`ledger`: the answer, or the refusal's code and detail.
fn decided(
    dir: &Path,
    port: u16,
    token: &str,
    zone: &str,
    ledger: &str,
) -> Result<serde_json::Value, String> {
    permguard_client::pdp::client(
        &format!("https://localhost:{port}"),
        &presenting(dir, "developer", Some(token)),
        Box::new(permguard_client::narrate::Silent),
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

/// `req1-iam-community.md` Host (one Host runs several Data Planes), Host Space Capabilities
/// ("Two Planes never share keys, signatures, streams or audit trails, even two of the same
/// kind"), SEC-018; D-604, D-WP84-6: one Host runs a Control Plane and two Data Planes,
/// `billing-dp-01` and `payments-dp-01`, each with its own attestation, listener and space. Each
/// decides on its own listener, from its own mirrors, for a token toward itself, which the other
/// refuses before deciding anything.
#[cfg(unix)]
#[test]
fn sec_018_two_data_planes_of_one_host_each_decide_in_their_own_space() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-two-data-planes-serving-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let _scratch = Scratch(dir.clone());
    let ports = Ports {
        platform: free_port(),
        authority: free_port(),
        billing: free_port(),
        payments: free_port(),
        peer: free_port(),
        billing_dp: free_port(),
        payments_dp: free_port(),
    };
    configure(&dir, ports, false, None, "");
    start(&dir).stop();
    attest(&dir, "billing-dp-01", BILLING_DP);
    attest(&dir, "payments-dp-01", PAYMENTS_DP);
    let data_plane = |stem: &str, port: u16| {
        format!(
            "\x20 - attestation: {{ cert: tls/{stem}.pem, key: tls/{stem}.key }}\n\
             \x20   public:\n      {}\n\
             \x20   mirrors: {{ enabled: \"true\", interval: 1s }}\n\
             \x20   decisions: {{ log: {{ enabled: \"true\" }} }}\n",
            public(port, "server", "attestation"),
        )
    };
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{host}\n\
             public:\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
             runtime:\n  planes: [platform, authority, control, data]\n\
             {platform}\
             authorityPlane:\n  public:\n    {authority}\n\
             operations:\n\
             \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
             \x20 secrets: {{ provider: directory }}\n\
             \x20 audit: {{ pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"v1\" }} }}\n\
             controlPlane:\n  public:\n    {control}\n\
             dataPlane:\n{billing}{payments}",
            host = free_port(),
            platform = support::platform(
                ports.platform,
                &format!("https://localhost:{}", ports.authority), &support::SHARED
            ),
            authority =
                public(ports.authority, "authority-plane", "none").replace("\n      ", "\n    "),
            control = public(ports.billing, "control-plane", "attestation").replace("\n      ", "\n    "),
            billing = data_plane("billing-dp-01", ports.billing_dp),
            payments = data_plane("payments-dp-01", ports.payments_dp),
        ),
    )
    .expect("the config writes");
    let running = start(&dir);

    // A zone and a ledger on the Control Plane, made by the administrator.
    let line = [
        "authority",
        "rights",
        "set",
        ADMINISTRATOR,
        "--resource",
        LOCAL_CONTROL,
        "--scope",
        "zone-manager@plane/control/*",
        "--scope",
        "ledger-manager@plane/control/tenant/application/profile/native/*",
    ];
    let mut set = cli(&dir, ports, &line);
    if set.status != 0 && set.code == "unauthenticated" {
        set = cli(&dir, ports, &line);
    }
    assert_eq!(set.status, 0, "{}", set.said);
    let created = toward(
        &dir,
        ports,
        LOCAL_CONTROL,
        ports.billing,
        &["zones", "create", "invoices"],
    );
    assert_eq!(created.status, 0, "{}", created.said);
    let zone = created.report["zone"]["id"]
        .as_str()
        .or_else(|| created.report["id"].as_str())
        .expect("the zone's id")
        .to_owned();
    let created = toward(
        &dir,
        ports,
        LOCAL_CONTROL,
        ports.billing,
        &["ledgers", "create", "main", "--zone", "invoices"],
    );
    assert_eq!(created.status, 0, "{}", created.said);
    let ledger = created.report["ledger"]["id"]
        .as_str()
        .or_else(|| created.report["id"].as_str())
        .expect("the ledger's id")
        .to_owned();

    // Each decides on its own listener, for a token toward itself, from its own mirrors, which
    // hold no head of a ledger just created: answered as any ledger out of scope. The other refuses
    // that token before any decision.
    let for_billing = developer_toward(&dir, ports, BILLING_DP);
    let answered = decided(&dir, ports.billing_dp, &for_billing, &zone, &ledger)
        .expect_err("no mirror of a ledger with no head");
    assert!(answered.starts_with("forbidden"), "{answered}");
    let crossed = decided(&dir, ports.payments_dp, &for_billing, &zone, &ledger)
        .expect_err("a token for billing's Data Plane");
    assert!(crossed.starts_with("unauthenticated"), "{crossed}");
    let for_payments = developer_toward(&dir, ports, PAYMENTS_DP);
    let answered = decided(&dir, ports.payments_dp, &for_payments, &zone, &ledger)
        .expect_err("no mirror of a ledger with no head");
    assert!(answered.starts_with("forbidden"), "{answered}");
    let crossed = decided(&dir, ports.billing_dp, &for_payments, &zone, &ledger)
        .expect_err("a token for payments' Data Plane");
    assert!(crossed.starts_with("unauthenticated"), "{crossed}");
    running.stop();

    // Two spaces, each with its own side, its own data and its own streams.
    let (billing, _) =
        permguard_host::spaces::testing::registered(&dir, BILLING_DP).expect("billing's space");
    let (payments, _) =
        permguard_host::spaces::testing::registered(&dir, PAYMENTS_DP).expect("payments' space");
    assert_ne!(billing.plane_id(), payments.plane_id());
    for space in [&billing, &payments] {
        let root = dir.join(space.directory());
        assert!(
            root.join("members/FORMAT").is_file() && root.join("streams").is_dir(),
            "{}: its own side and streams: {:?}",
            space.identifier(),
            directories(&root)
        );
    }
}
