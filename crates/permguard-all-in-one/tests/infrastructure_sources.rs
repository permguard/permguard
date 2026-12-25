// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The clusters by infrastructure source, end to end (`req1-iam-community.md` The
//! infrastructure's sources, An external PKI, Authority Plane and SPIFFE; D29; SEC-053, SEC-054).
//!
//! Each cluster is three Hosts, each a process on a volume of its own: the trust root, which runs
//! the Platform and Authority Planes on certificates under `platform.anchor`, the development CA
//! of its volume (SEC-050); a Host that runs the Control Plane `billing`; and a Host that runs the
//! Data Plane `billing-dp-01`, which joins it over its Peer API. The Platform Plane names the
//! cluster's `infrastructure.sources`, the infrastructure's prefix identities admit only those,
//! and the two other Hosts prove themselves and their Planes by them alone:
//!
//! | Cluster              | `infrastructure.sources` | The Hosts and Planes                         | The application          |
//! | -------------------- | ------------------------ | -------------------------------------------- | ------------------------ |
//! | SPIFFE only          | `spire`                  | SVIDs of the Workload API                    | an SVID                  |
//! | a private CA only    | `local`                  | certificates of the CA                       | a certificate            |
//! | an external PKI      | `corp-pki`               | certificates its issuing CA names by its own DNS names, with chains | a certificate it names by its own URI |
//! | SPIFFE beside a CA   | `local`, `spire`         | the Control Plane's by the CA, the Data Plane's by SVIDs | an SVID and a certificate |
//!
//! In each, `decision.evaluate` answers an application from the Data Plane's own mirror, its
//! token obtained with a credential its identity admits; a Host proved by a source the
//! infrastructure does not name is refused, at its start when its credential is of a kind no
//! source has, naming the setting (SEC-054), and at `/token` whatever its kind (SEC-053). The
//! external PKI's root stays offline: the issuing CA comes in each chain, each CA's CRL is read
//! from its `url`, a Host certificate it lists is refused, and a CRL past its `nextUpdate` closes
//! every chain through its CA. The PKI knows no Permguard identifier: the Hosts, the Planes and the
//! application are named by its own names, which `corp-pki`'s rules map, and the application gets
//! its decision through the client library and through the command line, neither naming a
//! `client_id`. The command line reaches the Authority Plane with a certificate of the PKI only
//! with its chain.

#![allow(clippy::expect_used)]

mod support;

#[path = "support/workload_api.rs"]
mod workload_api;

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use permguard_host::x509::testing::Ca;
use support::hosts::{self, ADMINISTRATOR, Cli, Credential, PREFIX, Running, Scratch};

/// The test each binary runs an offline command line in ([`hosts::offline_entry`]).
const OFFLINE: &str = "offline_line";
const CONTROL: &str = "permguard://cluster.local/global/default/control-plane/billing";
const DATA: &str = "permguard://cluster.local/global/default/data-plane/billing-dp-01";
/// The platform's applications that ask the Data Plane for decisions.
const ORDERS: &str = "permguard://cluster.local/global/default/application/orders";
const INVOICES: &str = "permguard://cluster.local/global/default/application/invoices";
/// The trust domain of the clusters with SPIFFE.
const TRUST_DOMAIN: &str = "localhost";

#[test]
fn offline_line() {
    hosts::offline_entry();
}

/// How the Hosts and Planes of a cluster, and its applications, prove themselves.
enum Issuer {
    /// The development CA of the trust root's volume, the Identity Source `local`.
    Local,
    /// A SPIFFE trust domain, the Identity Source `spire`: an SVID from a Workload API.
    Spire(Arc<Ca>),
    /// An external PKI, the Identity Source `corp-pki`: the issuing CA below its offline root,
    /// which signs every certificate and comes in each chain.
    Pki(Arc<Ca>),
}

/// The SPIFFE ID the trust domain gives the workload whose Permguard ID is `identifier`, which
/// `spire`'s rules map back: `spiffe://localhost/<kind>/<name>`.
fn spiffe_of(identifier: &str) -> String {
    let path = identifier
        .strip_prefix(&format!("{PREFIX}/"))
        .expect("a workload of the partition");
    format!("spiffe://{TRUST_DOMAIN}/{path}")
}

/// The DNS name the external PKI writes for the workload whose Permguard ID is `identifier`, which
/// `corp-pki`'s rules map back: `<name>.<kind>.localhost.internal`.
fn pki_name(identifier: &str) -> String {
    let path = identifier
        .strip_prefix(&format!("{PREFIX}/"))
        .expect("a workload of the partition");
    let (kind, name) = path.split_once('/').expect("a kind and a name");
    format!("{name}.{kind}.localhost.internal")
}

/// `der`, a certificate, in PEM.
fn pem_of(der: &[u8]) -> String {
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// Writes the certificate `der` and its key below `dir`, as `<stem>.pem` and `<stem>.key`, the
/// key owner-only, and the chain `chain` beside them when given.
fn write_credential(
    dir: &Path,
    stem: &str,
    der: &[u8],
    key: &rcgen::KeyPair,
    chain: Option<&Ca>,
) -> Credential {
    let (certificate, key_path) = (
        dir.join(format!("{stem}.pem")),
        dir.join(format!("{stem}.key")),
    );
    std::fs::write(&certificate, pem_of(der)).expect("written");
    std::fs::write(&key_path, key.serialize_pem()).expect("written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only");
    }
    let chain = chain.map(|issuing| {
        let path = dir.join(format!("{stem}-chain.pem"));
        std::fs::write(&path, issuing.pem()).expect("written");
        path
    });
    Credential {
        certificate,
        key: key_path,
        chain,
    }
}

impl Issuer {
    /// The Identity Source that proves what this issuer issues.
    fn source(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Spire(_) => "spire",
            Self::Pki(_) => "corp-pki",
        }
    }

    /// The subject an exact identity of `identifier` names: its SPIFFE ID for `spire`, the DNS
    /// name the PKI writes for `corp-pki`, its Permguard ID, the SAN URI of the certificate, for
    /// `local`.
    fn subject(&self, identifier: &str) -> String {
        match self {
            Self::Spire(_) => spiffe_of(identifier),
            Self::Pki(_) => pki_name(identifier),
            Self::Local => identifier.to_owned(),
        }
    }

    /// The `credential` block of the space `identifier` of the Host on `volume`, its files
    /// written under `stem` below `tls/`: the trust root's volume `root` holds the CA of `local`.
    fn credential(&self, root: &Path, volume: &Path, stem: &str, identifier: &str) -> String {
        match self {
            Self::Local => {
                hosts::issue_credential(root, volume, stem, identifier);
                format!("{{ cert: tls/{stem}.pem, key: tls/{stem}.key }}")
            }
            Self::Spire(ca) => {
                let id = spiffe_of(identifier);
                let (socket, _) = workload_api::workload_api_of(ca, &[(&id, &["localhost"])]);
                format!("{{ spiffe: {{ socket: \"{socket}\", id: \"{id}\" }} }}")
            }
            Self::Pki(issuing) => {
                let (der, key) = issuing.issue_named(&[], &[&pki_name(identifier), "localhost"]);
                write_credential(&volume.join("tls"), stem, &der, &key, Some(issuing));
                format!(
                    "{{ cert: tls/{stem}.pem, key: tls/{stem}.key, chain: tls/{stem}-chain.pem }}"
                )
            }
        }
    }

    /// The Host's own `credential:` section, its identifier the one of the Host identity
    /// provisioned offline on `volume`; none for `local`, whose certificate provisioning writes
    /// under the CA the volume shares.
    fn host(&self, root: &Path, volume: &Path) -> String {
        if matches!(self, Self::Local) {
            return String::new();
        }
        let host_id = hosts::provisioned_host_id(OFFLINE, volume);
        format!(
            "credential: {}\n",
            self.credential(root, volume, "host", &format!("{PREFIX}/host/{host_id}"))
        )
    }
}

/// What a path of [`Published`] answers at each request: none, `503`.
type Answer = Arc<dyn Fn() -> Option<Vec<u8>> + Send + Sync>;

/// An HTTP endpoint on 127.0.0.1, the address of a PKI's CRLs: each path answered by what its
/// function makes at each request, `503` once it makes nothing.
#[derive(Clone, Default)]
struct Published(Arc<Mutex<BTreeMap<String, Answer>>>);

impl Published {
    /// Serves on a loopback port: its base URL.
    fn serve(&self) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("bound");
        let published = self.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let published = published.clone();
                std::thread::spawn(move || published.answer(stream));
            }
        });
        format!("http://{address}")
    }

    fn answer(&self, mut stream: std::net::TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut asked = Vec::new();
        let mut buffer = [0u8; 1024];
        while !asked.windows(4).any(|end| end == b"\r\n\r\n") {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => return,
                Ok(read) => asked.extend_from_slice(&buffer[..read]),
            }
        }
        let path = String::from_utf8_lossy(&asked)
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_owned();
        let made = self
            .0
            .lock()
            .expect("the paths")
            .get(&path)
            .cloned()
            .and_then(|make| make());
        let head = |status: &str, length: usize| {
            format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/pkix-crl\r\n\
                 content-length: {length}\r\nconnection: close\r\n\r\n"
            )
        };
        let _ = match made {
            Some(body) => stream
                .write_all(head("200 OK", body.len()).as_bytes())
                .and_then(|()| stream.write_all(&body)),
            None => stream.write_all(head("503 Service Unavailable", 0).as_bytes()),
        };
    }

    /// Answers `path` with what `make` makes at each request.
    fn at(&self, path: &str, make: impl Fn() -> Option<Vec<u8>> + Send + Sync + 'static) {
        self.0
            .lock()
            .expect("the paths")
            .insert(path.to_owned(), Arc::new(make));
    }
}

/// How long each CRL the PKI publishes serves: read again by the Authority Plane halfway.
const CRL_LIFE: u64 = 90;

/// A full CRL of `ca`, DER, issued now and serving [`CRL_LIFE`] seconds, listing `revoked`, each
/// a certificate it signed, its number `number`.
fn crl_of(ca: &Ca, revoked: &[Vec<u8>], number: u64) -> Vec<u8> {
    use x509_parser::prelude::FromDer as _;
    let now = permguard_core::time::unix_now();
    let at = |seconds: u64| rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(seconds);
    let revoked_certs = revoked
        .iter()
        .map(|der| {
            let (_, certificate) =
                x509_parser::certificate::X509Certificate::from_der(der).expect("a certificate");
            rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from_slice(certificate.raw_serial()),
                revocation_time: at(now - 60),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            }
        })
        .collect();
    rcgen::CertificateRevocationListParams {
        this_update: at(now - 1),
        next_update: at(now + CRL_LIFE),
        crl_number: rcgen::SerialNumber::from(number),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(&rcgen::Issuer::from_params(&ca.params, &ca.key))
    .expect("signed")
    .der()
    .to_vec()
}

/// One cluster: its trust root, the CLI as its administrator, and where its Planes listen.
struct Cluster {
    scratch: Scratch,
    /// The trust root's volume: its CA is `platform.anchor`, and `local`.
    root: PathBuf,
    platform: u16,
    authority: u16,
    cli: Cli,
    running: Vec<Running>,
}

impl Cluster {
    /// Starts the trust root of a cluster whose Platform Plane names `sources`, `(name, kind)`,
    /// its Authority Plane's trust fetcher reaching this machine when `egress`.
    fn root(tag: &str, sources: &[(&str, &str)], egress: bool) -> Self {
        let scratch = Scratch::new(tag);
        let root = scratch.volume("root");
        let (platform, authority) = (hosts::free_port(), hosts::free_port());
        let named: String = sources
            .iter()
            .map(|(name, kind)| format!("      - {{ name: {name}, kind: {kind} }}\n"))
            .collect();
        std::fs::write(
            root.join("config.yml"),
            format!(
                "{host}authorityPlane:\n  public:\n    {listener}\n{egress}",
                host = hosts::host_config(
                    hosts::free_port(),
                    None,
                    "[platform, authority]",
                    &format!(
                        "{}  infrastructure:\n    sources:\n{named}",
                        support::platform(
                            platform,
                            &format!("https://localhost:{authority}"),
                            &support::SHARED
                        )
                    ),
                ),
                listener = hosts::public(authority, "authority-plane", "none", "    "),
                egress = if egress {
                    "  egress:\n    allow: [\"127.0.0.1/32\"]\n"
                } else {
                    ""
                },
            ),
        )
        .expect("written");
        let running = hosts::start(&root);
        Self {
            cli: Cli {
                first: root.clone(),
                platform,
            },
            scratch,
            root,
            platform,
            authority,
            running: vec![running],
        }
    }

    /// The name of the identity whose identifier is `identifier`, of `administration`.
    fn identity(&self, identifier: &str) -> String {
        let listed = self.cli.ok(&[
            "authority",
            "identities",
            "list",
            "--tenant",
            "administration",
            "--identifier",
            identifier,
        ]);
        listed
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|tenant| tenant["identities"].as_array().cloned().unwrap_or_default())
            .find(|identity| identity["identifier"] == identifier)
            .and_then(|identity| identity["name"].as_str().map(str::to_owned))
            .unwrap_or_else(|| panic!("an identity of {identifier}: {listed}"))
    }

    /// The infrastructure's prefix identities, the Hosts', the Control Planes' and the Data
    /// Planes', admitting `sources` alone: what the bootstrap bundle of such a cluster gives.
    fn infrastructure_admits(&self, sources: &[&str]) {
        for prefix in ["host", "control-plane", "data-plane"] {
            let name = self.identity(&format!("{PREFIX}/{prefix}/"));
            let mut line = vec![
                "authority",
                "identities",
                "update",
                &name,
                "--tenant",
                "administration",
            ];
            for source in sources {
                line.extend(["--source", source]);
            }
            self.cli.ok(&line);
        }
    }

    /// Creates the Identity Source the YAML `source` states, of `administration`, written as
    /// `<name>.yml` beside the files it names below the trust root's volume.
    fn source(&self, name: &str, source: &str) -> hosts::Answered {
        let file = self.root.join(format!("{name}.yml"));
        std::fs::write(&file, source).expect("written");
        self.cli.run(&[
            "authority",
            "identity-sources",
            "create",
            "--file",
            file.to_str().expect("UTF-8"),
            "--tenant",
            "administration",
        ])
    }

    /// `spire`, the trust domain whose fixed root is `ca`, mapping each kind of workload of the
    /// partition by its path.
    fn spire(&self, ca: &Ca) {
        std::fs::write(self.root.join("spire.pem"), ca.pem()).expect("written");
        let rules: String = ["host", "control-plane", "data-plane", "application"]
            .iter()
            .map(|kind| {
                format!(
                    "  - spiffe: \"spiffe://{TRUST_DOMAIN}/{kind}/{{name}}\"\n    \
                     permguard: \"{PREFIX}/{kind}/{{name}}\"\n"
                )
            })
            .collect();
        let created = self.source(
            "spire",
            &format!(
                "name: spire\nkind: spiffe\ntrust_domain: {TRUST_DOMAIN}\n\
                 anchor: {{ file: spire.pem }}\nmap:\n{rules}"
            ),
        );
        assert_eq!(created.status, 0, "{}", created.said);
    }

    /// An application of the platform, `identifier`, admitting `source` with `subject`, given
    /// `evaluator` on every zone of the tenant `application` toward the Data Plane.
    fn application(&self, name: &str, identifier: &str, source: &str, subject: &str) {
        self.cli.ok(&[
            "authority",
            "identities",
            "create",
            name,
            "--tenant",
            "administration",
            "--source",
            source,
            "--subject",
            subject,
        ]);
        self.cli.attach(
            identifier,
            DATA,
            &["evaluator@plane/data/tenant/application/profile/native/*"],
        );
    }

    /// The TLS options of a client of this cluster: the trust root's CA for every listener, which
    /// serves the volume's development certificate, and `credential` shown.
    fn presenting(
        &self,
        credential: &Credential,
        token: Option<&str>,
    ) -> permguard_client::tls::TlsOptions {
        permguard_client::tls::TlsOptions {
            ca_file: Some(self.root.join("tls/ca.pem")),
            cert_file: Some(credential.certificate.clone()),
            key_file: Some(credential.key.clone()),
            chain_file: credential.chain.clone(),
            token: token.map(|token| permguard_client::tls::Secret::new(token.as_bytes().to_vec())),
            ..permguard_client::tls::TlsOptions::default()
        }
    }

    /// The token `credential` obtains at `/token` as `client_id` toward `resource`, or the
    /// refusal's code.
    fn token(
        &self,
        credential: &Credential,
        client_id: &str,
        resource: &str,
    ) -> Result<String, String> {
        permguard_client::authority::client(
            &format!("https://localhost:{}", self.authority),
            &self.presenting(credential, None),
            Box::new(permguard_client::narrate::Silent),
        )
        .expect("the Authority Plane's client")
        .issue_token(&permguard_client::authority::TokenAsk {
            client_id: client_id.to_owned(),
            resource: Some(resource.to_owned()),
            ..permguard_client::authority::TokenAsk::default()
        })
        .map(|answer| answer.access_token)
        .map_err(|failure| failure.reason)
    }

    /// The start of the runtime on `dir`, configured with `config`, refused: what it said.
    fn refused(&self, dir: &Path, config: &str) -> String {
        std::fs::write(dir.join("config.yml"), config).expect("written");
        let mut child = hosts::binary()
            .arg(dir.join("config.yml"))
            .env("PERMGUARD_WORKING_DIR", dir)
            .stdout(std::fs::File::create(dir.join("stdout.log")).expect("a log"))
            .stderr(std::fs::File::create(dir.join("stderr.log")).expect("a log"))
            .spawn()
            .expect("the runtime runs");
        let deadline = Instant::now() + Duration::from_secs(90);
        let status = loop {
            if let Some(status) = child.try_wait().expect("the runtime is waited for") {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the start was never refused:\n{}", hosts::logged(dir));
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        assert!(!status.success(), "the start is refused");
        hosts::logged(dir)
    }

    /// The configuration of a Host that runs only `planes`, `section` its Planes' sections,
    /// `credential` its own `credential:` section, reading the trust root's Platform Plane.
    fn member_config(
        &self,
        peer: Option<u16>,
        planes: &str,
        credential: &str,
        section: &str,
    ) -> String {
        format!(
            "{}{credential}{section}",
            hosts::host_config(
                hosts::free_port(),
                peer,
                planes,
                &hosts::platform_reader(self.platform)
            )
        )
    }

    /// The Control Plane's Host and the Data Plane's Host, proved as `control` and `data` say,
    /// the Data Plane joined to its Control Plane and mirroring the example's policies pushed
    /// into a zone's ledger: the zone and the ledger.
    fn members(&mut self, control: &Issuer, data: &Issuer) -> (String, String, u16) {
        let (control_volume, data_volume) =
            (self.scratch.volume("control"), self.scratch.volume("data"));
        let (peer, control_port, data_port, operations) = (
            hosts::free_port(),
            hosts::free_port(),
            hosts::free_port(),
            hosts::free_port(),
        );
        let logs = [
            self.root.clone(),
            control_volume.clone(),
            data_volume.clone(),
        ];
        let logs: Vec<&Path> = logs.iter().map(PathBuf::as_path).collect();

        // The Control Plane, its Peer API serving its credential to the Hosts that join it, its
        // public listener a certificate of its identifier under the CA the command line trusts,
        // which proves it to the administrator's workspace.
        hosts::share_authority(&self.root, &control_volume);
        let host = control.host(&self.root, &control_volume);
        hosts::issue_credential(&self.root, &control_volume, "billing-listener", CONTROL);
        let section = format!(
            "controlPlane:\n  - credential: {}\n    public:\n      {}\n",
            control.credential(&self.root, &control_volume, "billing", CONTROL),
            hosts::public(control_port, "billing-listener", "credential", "      "),
        );
        std::fs::write(
            control_volume.join("config.yml"),
            format!(
                "{}{host}{section}",
                hosts::host_config(
                    operations,
                    Some(peer),
                    "[control]",
                    &hosts::platform_reader(self.platform)
                )
            ),
        )
        .expect("written");
        self.running.push(hosts::start(&control_volume));

        // The permissions of the specification's table toward the Control Plane: every Host
        // enrolls, the Data Plane is a member of both its trees, and the administrator manages
        // the zones, the ledgers and the memberships.
        self.cli.attach(
            &format!("{PREFIX}/host/"),
            CONTROL,
            &["hosts.enroll@plane/control/*"],
        );
        // A Data Plane's own identity names its one Control Plane, proved by its source.
        self.cli.ok(&[
            "authority",
            "identities",
            "create",
            "billing-dp-01",
            "--tenant",
            "administration",
            "--source",
            data.source(),
            "--subject",
            &data.subject(DATA),
        ]);
        self.cli.attach(
            DATA,
            CONTROL,
            &[
                "data-plane-member@plane/control/tenant/application/profile/native/*",
                "data-plane-member@plane/data/tenant/application/profile/native/*",
            ],
        );
        self.cli.attach(
            ADMINISTRATOR,
            CONTROL,
            &[
                "zone-manager@plane/control/*",
                "ledger-manager@plane/control/tenant/application/profile/native/*",
                "ledger-pusher@plane/control/tenant/application/profile/native/*",
                "membership-manager@plane/control/tenant/application/*",
                "membership.read@plane/control/tenant/application/*",
                "membership-manager@plane/data/tenant/application/*",
                "membership.read@plane/data/tenant/application/*",
            ],
        );

        // A zone and a ledger, the example's policies pushed through a workspace remote named by
        // the Control Plane's identifier and proved at first contact by its credential.
        let mut created = self
            .cli
            .toward(CONTROL, control_port, &["zones", "create", "main"]);
        hosts::wait_until(&logs, "the zone created", || {
            if created.status == 0 || !created.said.contains("503") {
                return true;
            }
            created = self
                .cli
                .toward(CONTROL, control_port, &["zones", "create", "main"]);
            false
        });
        assert_eq!(created.status, 0, "{}", created.said);
        let zone = created.report["zone"]["id"]
            .as_str()
            .or_else(|| created.report["id"].as_str())
            .expect("the zone's id")
            .to_owned();
        let created = self.cli.toward(
            CONTROL,
            control_port,
            &["ledgers", "create", "policies", "--zone", "main"],
        );
        assert_eq!(created.status, 0, "{}", created.said);
        let ledger = created.report["ledger"]["id"]
            .as_str()
            .or_else(|| created.report["id"].as_str())
            .expect("the ledger's id")
            .to_owned();
        let workspace = self.scratch.0.join("workspace");
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/basics");
        copy_tree(&example, &workspace);
        let at = workspace.display().to_string();
        let url = format!("https://localhost:{control_port}");
        let identity = hosts::identity_of(&control_volume);
        self.cli.ok(&["-w", &at, "init"]);
        self.cli.ok(&[
            "-w",
            &at,
            "remote",
            "add",
            "origin",
            CONTROL,
            "--url",
            &url,
            "--identity",
            &identity,
        ]);
        self.cli.ok(&[
            "-w",
            &at,
            "checkout",
            "origin/tenants/application/profile/native/zones/main/ledgers/policies",
        ]);
        self.cli
            .ok(&["-w", &at, "apply", "-m", "the example's policies"]);

        // The Data Plane mirrors the zone over the control tree and holds the zone's keys over
        // the data tree, by the memberships its Host is granted.
        let keys = format!("plane/data/tenant/application/profile/native/zone/{zone}");
        let mirrored = format!("plane/control/tenant/application/profile/native/zone/{zone}/*");
        let tagged = format!("{keys}/ledger/{ledger}");
        for (tree, tasks) in [
            (
                "control",
                vec![(
                    "policy-mirror",
                    "policy.mirror",
                    mirrored.as_str(),
                    "policy",
                )],
            ),
            (
                "data",
                vec![
                    (
                        "zone-pseudonyms",
                        "zone.secrets",
                        &*format!("{keys}/*"),
                        permguard_core::domains::kdf::AUDIT_PSEUDONYM,
                    ),
                    (
                        "ledger-tags",
                        "zone.secrets",
                        tagged.as_str(),
                        permguard_core::domains::kdf::DECISION_COMMITMENT,
                    ),
                ],
            ),
        ] {
            let file = self.scratch.0.join(format!("{tree}-tasks.json"));
            hosts::tasks(&file, &tasks);
            let selector = format!("plane/{tree}/tenant/application/profile/native/*");
            let granted = self.cli.host(
                operations,
                &[
                    "host",
                    "members",
                    "grants",
                    "--space",
                    CONTROL,
                    "create",
                    "--prefix",
                    DATA,
                    "--selector",
                    &selector,
                    "--tasks",
                    file.to_str().expect("UTF-8"),
                    "--approval",
                    "automatic",
                    "--auto-approve-limit",
                    "2",
                    "--expires",
                    "2099-01-01T00:00:00Z",
                ],
            );
            assert_eq!(granted.status, 0, "{tree}: {}", granted.said);
        }

        // The Data Plane's Host, following the Control Plane at its Peer API, its public listener
        // a certificate of its identifier under the CA the command line trusts, as the Control
        // Plane's.
        hosts::share_authority(&self.root, &data_volume);
        let host = data.host(&self.root, &data_volume);
        hosts::issue_credential(&self.root, &data_volume, "billing-dp-01-listener", DATA);
        let section = format!(
            "dataPlane:\n  - credential: {}\n    public:\n      {}\n    \
             control: {{ url: \"https://localhost:{peer}\", identifier: \"{CONTROL}\" }}\n    \
             mirrors: {{ enabled: \"true\", interval: 1s }}\n    \
             decisions: {{ log: {{ enabled: \"true\" }} }}\n",
            data.credential(&self.root, &data_volume, "billing-dp-01", DATA),
            hosts::public(data_port, "billing-dp-01-listener", "credential", "      "),
        );
        std::fs::write(
            data_volume.join("config.yml"),
            self.member_config(None, "[data]", &host, &section),
        )
        .expect("written");
        self.running.push(hosts::start(&data_volume));
        (zone, ledger, data_port)
    }

    /// What the Data Plane on `port` answers the application proved by `credential`, `client_id`
    /// at `/token`, asking the example's permitted request in `zone`/`ledger`, once its mirror
    /// holds the ledger: `decision.evaluate` answered from the Data Plane's own mirror.
    fn decides(
        &self,
        port: u16,
        credential: &Credential,
        client_id: &str,
        zone: &str,
        ledger: &str,
    ) -> serde_json::Value {
        let token = self
            .token(credential, client_id, DATA)
            .unwrap_or_else(|code| panic!("{client_id}'s token toward the Data Plane: {code}"));
        let request = permit(zone, ledger);
        self.answered(|| {
            permguard_client::pdp::client(
                &format!("https://localhost:{port}"),
                &self.presenting(credential, Some(&token)),
                Box::new(permguard_client::narrate::Silent),
            )
            .expect("the Data Plane's client")
            .evaluate(&request)
            .map_err(|failure| format!("{} {}", failure.reason, failure.detail))
        })
    }

    /// What the Data Plane on `port` answers the application proved by `credential` through the
    /// client library's own credential, the certificate, its chain and its key read as an
    /// application gives them, its token obtained at `/token` by the client, which names a
    /// `client_id` only for a certificate with a `permguard://` URI SAN.
    fn decides_through_client(
        &self,
        port: u16,
        credential: &Credential,
        zone: &str,
        ledger: &str,
    ) -> serde_json::Value {
        use permguard_client::token_source::{self, AuthorityPlane, Renewal, TokenSource};
        let mut files = permguard_client::credentials::CertificateCredential::new(
            credential.certificate.clone(),
            credential.key.clone(),
        );
        if let Some(chain) = &credential.chain {
            files = files.with_chain(chain.clone()).expect("a chain file");
        }
        let trusted = permguard_client::tls::TlsOptions {
            ca_file: Some(self.root.join("tls/ca.pem")),
            ..permguard_client::tls::TlsOptions::default()
        };
        let source = Arc::new(
            TokenSource::new(
                AuthorityPlane::at(&format!("https://localhost:{}", self.authority)),
                token_source::Credential::Certificate(files),
                None,
                Renewal::Workload,
                trusted.clone(),
            )
            .expect("the client's token source"),
        );
        let options = permguard_client::tls::TlsOptions {
            authorizer: Some(source.toward(Some(DATA))),
            ..trusted
        };
        let request = permit(zone, ledger);
        self.answered(|| {
            permguard_client::pdp::client(
                &format!("https://localhost:{port}"),
                &options,
                Box::new(permguard_client::narrate::Silent),
            )
            .expect("the Data Plane's client")
            .evaluate(&request)
            .map_err(|failure| format!("{} {}", failure.reason, failure.detail))
        })
    }

    /// What `permguard check` answers the application proved by `credential`, toward the Data
    /// Plane on `port` by its identifier, the example's permitted request in `zone`/`ledger`.
    fn decides_through_cli(
        &self,
        port: u16,
        credential: &Credential,
        zone: &str,
        ledger: &str,
    ) -> serde_json::Value {
        let file = self.scratch.0.join("permit.json");
        std::fs::write(&file, permit(zone, ledger).to_string()).expect("written");
        let workdir = self.scratch.volume("check");
        let endpoint = format!("https://localhost:{port}");
        let line = [
            "-w",
            workdir.to_str().expect("UTF-8"),
            "--data-plane",
            DATA,
            "--data-endpoint",
            &endpoint,
            "check",
            "--ignore-workspace",
            "-f",
            file.to_str().expect("UTF-8"),
        ];
        let mut checked = self.cli.with(credential, true, &line);
        self.answered(|| {
            if checked.status == 0 {
                return Ok(checked.report.clone());
            }
            let said = checked.said.clone();
            checked = self.cli.with(credential, true, &line);
            Err(said)
        })
    }

    /// The decision `decide` answers once the Data Plane's mirror holds the ledger:
    /// `decision.evaluate` answered from the Data Plane's own mirror.
    fn answered(
        &self,
        mut decide: impl FnMut() -> Result<serde_json::Value, String>,
    ) -> serde_json::Value {
        let mut answered = decide();
        let logs = [
            self.root.clone(),
            self.scratch.0.join("control"),
            self.scratch.0.join("data"),
        ];
        let logs: Vec<&Path> = logs.iter().map(PathBuf::as_path).collect();
        hosts::wait_until(&logs, "a decision from the Data Plane's own mirror", || {
            if answered.is_ok() {
                return true;
            }
            answered = decide();
            false
        });
        answered.expect("decided")
    }
}

/// The example's permitted request, asked in `zone`/`ledger`.
fn permit(zone: &str, ledger: &str) -> serde_json::Value {
    let example =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/basics/requests/permit.json");
    let mut request: serde_json::Value =
        serde_json::from_slice(&std::fs::read(example).expect("the example's request"))
            .expect("JSON");
    request["zone"] = serde_json::json!(zone);
    request["ledger"] = serde_json::json!(ledger);
    request
}

/// Copies every file below `from` to `to`.
fn copy_tree(from: &Path, to: &Path) {
    let mut walking = vec![from.to_path_buf()];
    while let Some(at) = walking.pop() {
        for entry in std::fs::read_dir(&at).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walking.push(path);
            } else if let Ok(relative) = path.strip_prefix(from) {
                let target = to.join(relative);
                std::fs::create_dir_all(target.parent().expect("a parent")).expect("created");
                std::fs::copy(&path, target).expect("copied");
            }
        }
    }
}

/// A Host identifier no Host of the cluster holds, for a credential that proves it.
fn stranger_host() -> String {
    format!("{PREFIX}/host/0198f2aa-0000-7000-8000-0000000000ff")
}

/// A space's `credential` as an SVID a Workload API of a trust domain no source names gives:
/// a Host configured so refuses to start where the infrastructure names no `spiffe` source.
fn svid_credential(identifier: &str) -> String {
    let elsewhere = Ca::new("a SPIRE no source names", None);
    let id = spiffe_of(identifier);
    let (socket, _) = workload_api::workload_api_of(&elsewhere, &[(&id, &["localhost"])]);
    format!("credential:\n  spiffe: {{ socket: \"{socket}\", id: \"{id}\" }}\n")
}

/// SEC-054 at the start: what a Host whose `credential` is a certificate where the
/// infrastructure names no `x509` source says, naming the setting and what the platform names.
fn refused_certificate(said: &str, named: &str) {
    assert!(
        said.contains("`credential` is a certificate, of kind `x509`"),
        "{said}"
    );
    assert!(said.contains("infrastructure.sources"), "{said}");
    assert!(said.contains(named), "{said}");
}

/// SEC-054 at the start: what a Host whose `credential` is an SVID where the infrastructure
/// names no `spiffe` source says, naming the setting: at its first start, before it holds a
/// platform record, that no identity of the infrastructure admits the SVID's source; once it
/// holds one, that the record names no source of its kind.
fn refused_svid(said: &str) {
    assert!(said.contains("`credential` is an SVID"), "{said}");
    assert!(said.contains("infrastructure.sources"), "{said}");
}

#[cfg(unix)]
#[test]
fn d29_a_spiffe_only_cluster_proves_its_hosts_by_svids_and_refuses_any_other() {
    let mut cluster = Cluster::root("cluster-spiffe", &[("spire", "spiffe")], false);
    let spire = Ca::new("localhost SPIRE", None);
    cluster.spire(&spire);
    cluster.infrastructure_admits(&["spire"]);

    // An application proved by its SVID.
    let svid = spiffe_of(ORDERS);
    cluster.application("orders", ORDERS, "spire", &svid);
    let (der, key) = spire.issue(&svid);
    let orders = write_credential(&cluster.root.join("tls"), "orders", &der, &key, None);

    let spiffe = Issuer::Spire(Arc::new(spire));
    let (zone, ledger, port) = cluster.members(&spiffe, &spiffe);
    // At `/token` an SVID names its SPIFFE ID as `client_id`.
    let answer = cluster.decides(port, &orders, &svid, &zone, &ledger);
    assert_eq!(answer["decision"], true, "{answer}");

    // SEC-054: a Host started on a certificate is refused, naming the setting.
    let stranger = cluster.scratch.volume("stranger");
    hosts::share_authority(&cluster.root, &stranger);
    let said = cluster.refused(&stranger, &cluster.member_config(None, "[data]", "", ""));
    refused_certificate(&said, "spire (spiffe)");
    // SEC-053: a Host certificate of the CA `local`, active but no infrastructure source, gets no
    // token, whatever the listener let through.
    let host = stranger_host();
    hosts::issue_credential(&cluster.root, &cluster.root, "stranger", &host);
    let tls = cluster.root.join("tls");
    let certificate = Credential {
        certificate: tls.join("stranger.pem"),
        key: tls.join("stranger.key"),
        chain: None,
    };
    assert_eq!(
        cluster.token(&certificate, &host, CONTROL),
        Err("invalid_client".to_owned())
    );
}

#[cfg(unix)]
#[test]
fn d29_a_private_ca_only_cluster_proves_its_hosts_by_certificates_and_refuses_any_other() {
    let mut cluster = Cluster::root("cluster-ca", &[("local", "x509")], false);

    // An application proved by a certificate of the CA.
    cluster.application("orders", ORDERS, "local", ORDERS);
    hosts::issue_credential(&cluster.root, &cluster.root, "orders", ORDERS);
    let tls = cluster.root.join("tls");
    let orders = Credential {
        certificate: tls.join("orders.pem"),
        key: tls.join("orders.key"),
        chain: None,
    };
    let (zone, ledger, port) = cluster.members(&Issuer::Local, &Issuer::Local);
    let answer = cluster.decides(port, &orders, ORDERS, &zone, &ledger);
    assert_eq!(answer["decision"], true, "{answer}");

    // SEC-054: a Host started on an SVID is refused, naming the setting.
    let stranger = cluster.scratch.volume("stranger");
    hosts::share_authority(&cluster.root, &stranger);
    let host = stranger_host();
    let said = cluster.refused(
        &stranger,
        &cluster.member_config(None, "[data]", &svid_credential(&host), ""),
    );
    refused_svid(&said);
    // SEC-053, SEC-054: a CA the Authority Plane holds that is no infrastructure source proves no
    // Host: an identity that covers one and admits it is refused, and its Host certificate gets
    // no token.
    refused_from_another_ca(&cluster, &host);
}

/// A certificate whose chain the sources in force do not prove, revoked, without its
/// intermediates or under a CRL past its `nextUpdate`: refused by the token endpoint's listener,
/// which asks a certificate under the sources (The listener follows, an optimisation), or by
/// `/token`, which decides, `invalid_client` naming no source (SEC-053).
fn refused_by_chain(token: Result<String, String>) {
    match token {
        Err(code) if code == "tls_handshake_failed" || code == "invalid_client" => {}
        other => panic!("refused by its chain: {other:?}"),
    }
}

/// `other-ca`, an `x509` source of `administration` no infrastructure source: an identity of the
/// Host `host` admitting it is refused `infrastructure_mismatch`, and a certificate it issues for
/// `host` gets no token at `/token`, `invalid_client` naming no source (SEC-053, SEC-054).
fn refused_from_another_ca(cluster: &Cluster, host: &str) {
    let other = Ca::new("another CA", None);
    std::fs::write(cluster.root.join("other-ca.pem"), other.pem()).expect("written");
    let created = cluster.source(
        "other-ca",
        "name: other-ca\nkind: x509\nanchor: { file: other-ca.pem }\n",
    );
    assert_eq!(created.status, 0, "{}", created.said);
    let refused = cluster.cli.run(&[
        "authority",
        "identities",
        "create",
        "stranger",
        "--tenant",
        "administration",
        "--source",
        "other-ca",
        "--subject",
        host,
    ]);
    assert_eq!(refused.code, "infrastructure_mismatch", "{}", refused.said);
    let (der, key) = other.issue_server(host, &["localhost"]);
    let certificate = write_credential(&cluster.root.join("tls"), "other-host", &der, &key, None);
    assert_eq!(
        cluster.token(&certificate, host, CONTROL),
        Err("invalid_client".to_owned())
    );
}

#[cfg(unix)]
#[test]
fn d29_an_external_pki_cluster_proves_its_hosts_through_an_intermediate_under_its_crls() {
    // The PKI: an offline root, the issuing CA every certificate comes from, and each CA's CRL
    // published at its address, the issuing CA's listing one Host certificate from the start.
    let root = Arc::new(Ca::root("corp root"));
    let issuing = Arc::new(root.intermediate("corp issuing 1"));
    let host = stranger_host();
    let (revoked, revoked_key) = issuing.issue_server(&host, &["localhost"]);
    let published = Published::default();
    let base = published.serve();
    let numbers = Arc::new(std::sync::atomic::AtomicU64::new(0));
    // When the issuing CA's CRL was last served: the one the Authority Plane holds last.
    let served = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let crl =
        |ca: &Arc<Ca>, listed: Vec<Vec<u8>>, at: Option<Arc<std::sync::atomic::AtomicU64>>| {
            let (ca, numbers) = (Arc::clone(ca), Arc::clone(&numbers));
            move || {
                let number = numbers.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                if let Some(at) = &at {
                    at.store(
                        permguard_core::time::unix_now(),
                        std::sync::atomic::Ordering::SeqCst,
                    );
                }
                Some(crl_of(&ca, &listed, number))
            }
        };
    published.at("/crl/root.crl", crl(&root, Vec::new(), None));
    published.at(
        "/crl/issuing-1.crl",
        crl(&issuing, vec![revoked.clone()], Some(Arc::clone(&served))),
    );

    let mut cluster = Cluster::root("cluster-pki", &[("corp-pki", "x509")], true);
    std::fs::write(cluster.root.join("corp-root.pem"), root.pem()).expect("written");
    // The issuing CA, which signs its CRL: the source verifies that CRL by it, never trusts it as
    // an anchor.
    std::fs::write(cluster.root.join("corp-issuing-1.pem"), issuing.pem()).expect("written");
    // Its rules: the Hosts' and the Planes' certificates carry the DNS names the PKI writes, the
    // applications' a URI of its own, and the people's, and the Hosts' it renews below, their
    // Permguard IDs.
    let rules: String = [
        "host",
        "control-plane",
        "data-plane",
        "authority-plane/tenants/administration/identity",
    ]
    .iter()
    .map(|kind| {
        (
            "uri",
            format!("{PREFIX}/{kind}/{{name}}"),
            format!("{PREFIX}/{kind}/{{name}}"),
        )
    })
    .chain(["host", "control-plane", "data-plane"].iter().map(|kind| {
        (
            "dns",
            format!("{{name}}.{kind}.localhost.internal"),
            format!("{PREFIX}/{kind}/{{name}}"),
        )
    }))
    .chain([(
        "uri",
        "https://id.localhost.internal/app/{name}".to_owned(),
        format!("{PREFIX}/application/{{name}}"),
    )])
    .map(|(form, name, permguard)| {
        format!("  - {form}: \"{name}\"\n    permguard: \"{permguard}\"\n")
    })
    .collect();
    let created = cluster.source(
        "corp-pki",
        &format!(
            "name: corp-pki\nkind: x509\nanchor: {{ file: corp-root.pem }}\ncrl:\n  \
             - {{ url: \"{base}/crl/root.crl\" }}\n  - {{ url: \"{base}/crl/issuing-1.crl\", issuer: {{ file: corp-issuing-1.pem }} }}\n\
             map:\n{rules}"
        ),
    );
    assert_eq!(created.status, 0, "{}", created.said);
    cluster.infrastructure_admits(&["corp-pki"]);

    // An application the PKI names by its own URI, proved by its certificate and its chain.
    let named = "https://id.localhost.internal/app/orders";
    cluster.application("orders", ORDERS, "corp-pki", named);
    let (der, key) = issuing.issue(named);
    let orders = write_credential(
        &cluster.root.join("tls"),
        "orders",
        &der,
        &key,
        Some(&issuing),
    );
    // No token before both CRLs are read: a chain through a CA whose CRL is not held is refused.
    let logs = [cluster.root.clone()];
    let logs: Vec<&Path> = logs.iter().map(PathBuf::as_path).collect();
    hosts::wait_until(&logs, "the PKI's CRLs read", || {
        cluster.token(&orders, ORDERS, DATA).is_ok()
    });

    // The Hosts and the Planes, named by the PKI's DNS names, each Host mapping its own and its
    // Planes' names to their identifiers at start through the published sources.
    let pki = Issuer::Pki(Arc::clone(&issuing));
    let (zone, ledger, port) = cluster.members(&pki, &pki);
    let answer = cluster.decides(port, &orders, ORDERS, &zone, &ledger);
    assert_eq!(answer["decision"], true, "{answer}");
    // The application's certificate names no Permguard ID, and no `client_id` names one: its
    // source's rules map it at `/token`, through the client library and the command line alike.
    let answer = cluster.decides_through_client(port, &orders, &zone, &ledger);
    assert_eq!(answer["decision"], true, "{answer}");
    let answer = cluster.decides_through_cli(port, &orders, &zone, &ledger);
    assert_eq!(answer["decision"], true, "{answer}");
    assert_eq!(answer["evaluated"], true, "{answer}");
    cluster
        .token(&orders, "", DATA)
        .expect("no client_id: corp-pki's rules name it");
    // A `client_id` that is not its Permguard ID, another application's or the PKI's own name,
    // is refused, naming no source.
    for wrong in [INVOICES, named] {
        assert_eq!(
            cluster.token(&orders, wrong, DATA),
            Err("invalid_client".to_owned()),
            "{wrong}"
        );
    }

    // A Host certificate the issuing CA's CRL lists gets no token; another of the same Host
    // does.
    let tls = cluster.root.join("tls");
    let listed = write_credential(&tls, "revoked-host", &revoked, &revoked_key, Some(&issuing));
    refused_by_chain(cluster.token(&listed, &host, CONTROL));
    let (der, key) = issuing.issue_server(&host, &["localhost"]);
    let renewed = write_credential(&tls, "renewed-host", &der, &key, Some(&issuing));
    cluster
        .token(&renewed, &host, CONTROL)
        .expect("a Host certificate the CRL does not list");
    // Without its chain, the same certificate chains to no anchor.
    let unchained = Credential {
        chain: None,
        ..write_credential(&tls, "unchained-host", &der, &key, None)
    };
    refused_by_chain(cluster.token(&unchained, &host, CONTROL));
    // A Host certificate of the development CA, `local`, which the infrastructure no longer
    // names, gets none.
    hosts::issue_credential(&cluster.root, &cluster.root, "local-host", &host);
    let local = Credential {
        certificate: tls.join("local-host.pem"),
        key: tls.join("local-host.key"),
        chain: None,
    };
    assert_eq!(
        cluster.token(&local, &host, CONTROL),
        Err("invalid_client".to_owned()),
        "`local` is held, active, and no source of the Hosts"
    );

    // SEC-054: a Host started on an SVID is refused, naming the setting.
    let stranger = cluster.scratch.volume("stranger");
    hosts::share_authority(&cluster.root, &stranger);
    let said = cluster.refused(
        &stranger,
        &cluster.member_config(None, "[data]", &svid_credential(&host), ""),
    );
    refused_svid(&said);

    // The command line toward the Authority Plane, which requires the intermediates: a person
    // of the PKI reaches it with the certificate and its chain, and not with the certificate
    // alone.
    let person = format!("{PREFIX}/authority-plane/tenants/administration/identity/pki-operator");
    cluster.cli.ok(&[
        "authority",
        "identities",
        "create",
        "pki-operator",
        "--tenant",
        "administration",
        "--source",
        "corp-pki",
        "--subject",
        &person,
    ]);
    let (der, key) = issuing.issue(&person);
    let operator = write_credential(&tls, "pki-operator", &der, &key, Some(&issuing));
    let whoami = cluster.cli.with(&operator, true, &["authority", "whoami"]);
    assert_eq!(whoami.status, 0, "{}", whoami.said);
    assert_eq!(whoami.report["subject"], person, "{}", whoami.report);
    assert_eq!(
        whoami.report["identity_source"]["name"], "corp-pki",
        "{}",
        whoami.report
    );
    let alone = Credential {
        certificate: operator.certificate.clone(),
        key: operator.key.clone(),
        chain: None,
    };
    let refused = cluster.cli.with(&alone, true, &["authority", "whoami"]);
    assert_ne!(refused.status, 0, "{}", refused.printed);
    refused_by_chain(Err(refused.code.clone()));

    // Fresh, or closed: the issuing CA's CRL no longer served, the one held serves until its
    // `nextUpdate`, and past it no token is issued under that CA, the same certificate refused.
    published.at("/crl/issuing-1.crl", || None);
    hosts::wait_until(&logs, "the issuing CA's CRL past its nextUpdate", || {
        cluster.token(&renewed, &host, CONTROL).is_err()
    });
    let closed = permguard_core::time::unix_now();
    let next_update = served.load(std::sync::atomic::Ordering::SeqCst) + CRL_LIFE;
    assert!(
        closed + 2 >= next_update,
        "closed at {closed}, before the nextUpdate {next_update} of the CRL held"
    );
    refused_by_chain(cluster.token(&renewed, &host, CONTROL));
}

#[cfg(unix)]
#[test]
fn d29_a_cluster_of_spiffe_beside_a_ca_proves_its_hosts_by_either_and_refuses_any_other() {
    let mut cluster = Cluster::root(
        "cluster-spiffe-ca",
        &[("local", "x509"), ("spire", "spiffe")],
        false,
    );
    let spire = Ca::new("localhost SPIRE", None);
    cluster.spire(&spire);
    cluster.infrastructure_admits(&["local", "spire"]);

    // Two applications: one proved by its SVID, one by a certificate of the CA.
    let svid = spiffe_of(ORDERS);
    cluster.application("orders", ORDERS, "spire", &svid);
    let (der, key) = spire.issue(&svid);
    let tls = cluster.root.join("tls");
    let orders = write_credential(&tls, "orders", &der, &key, None);
    cluster.application("invoices", INVOICES, "local", INVOICES);
    hosts::issue_credential(&cluster.root, &cluster.root, "invoices", INVOICES);
    let invoices = Credential {
        certificate: tls.join("invoices.pem"),
        key: tls.join("invoices.key"),
        chain: None,
    };

    // The Control Plane's Host on certificates of the CA, the Data Plane's on SVIDs.
    let (zone, ledger, port) = cluster.members(&Issuer::Local, &Issuer::Spire(Arc::new(spire)));
    for (credential, client_id) in [(&orders, svid.as_str()), (&invoices, INVOICES)] {
        let answer = cluster.decides(port, credential, client_id, &zone, &ledger);
        assert_eq!(answer["decision"], true, "{client_id}: {answer}");
    }

    // Both kinds are the infrastructure's, so a Host of either starts; a source it does not name
    // proves no Host at `/token`, whatever its kind.
    refused_from_another_ca(&cluster, &stranger_host());

    // An issuer of JWTs proves people and workloads, never a Host. Its create reads its JWKS once
    // after the commit and says what it found: here nothing, the egress rules keeping the
    // fetcher off this machine, and the source is created all the same.
    let administrator = Credential {
        certificate: tls.join("administrator.pem"),
        key: tls.join("administrator.key"),
        chain: None,
    };
    let file = cluster.root.join("corp-idp.yml");
    std::fs::write(
        &file,
        "name: corp-idp\nkind: oidc\nissuer: https://idp.localhost\n\
         audience: https://localhost/authority/v1/token\n\
         jwks: { url: \"https://127.0.0.1:9/keys\" }\nalgorithms: [ ES256 ]\nmap:\n  \
         - subject: \"user/{name}\"\n    \
         permguard: \"permguard://cluster.local/global/default/authority-plane/tenants/application/identity/{name}\"\n",
    )
    .expect("written");
    let created = cluster.cli.with(
        &administrator,
        false,
        &[
            "authority",
            "identity-sources",
            "create",
            "--file",
            file.to_str().expect("UTF-8"),
            "--tenant",
            "administration",
        ],
    );
    assert_eq!(created.status, 0, "{}", created.said);
    let line = created.printed.trim_end();
    assert!(
        line.starts_with("identity source corp-idp created; revision "),
        "{line}"
    );
    assert!(
        line.contains("; jwks not fetched yet: refused by the egress rules: 127.0.0.1 is loopback"),
        "{line}"
    );
    let got = cluster.cli.ok(&[
        "authority",
        "identity-sources",
        "get",
        "corp-idp",
        "--tenant",
        "administration",
    ]);
    assert_eq!(got["identity_source"]["state"], "active", "{got}");
    assert_eq!(got["jwks"]["fresh"], false, "{got}");
    // The Hosts' identity admitting it is refused: a JWT never proves a Host.
    let hosts_identity = cluster.identity(&format!("{PREFIX}/host/"));
    let refused = cluster.cli.run(&[
        "authority",
        "identities",
        "update",
        &hosts_identity,
        "--tenant",
        "administration",
        "--source",
        "local",
        "--source",
        "spire",
        "--source",
        "corp-idp",
    ]);
    assert_eq!(refused.code, "invalid_argument", "{}", refused.said);
    assert!(
        refused
            .said
            .contains("which a JWT never proves: it admits no `oidc` source"),
        "{}",
        refused.said
    );
}
