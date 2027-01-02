// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the tests of `permguard authority …` share: a real Authority Plane, composed on a Host as
//! a Server composes it and served over TLS, REST and gRPC on one port, its administrator and the
//! CA that proves it, and the command line run against it.
//!
//! Each test target compiles this module and uses part of it.

#![allow(clippy::expect_used, dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::config::SETTING_WORKING_DIR;
use permguard_core::{Config, PlaneContext, ProductIdentity, ServerContext, TlsSettings};
use permguard_host::authz::access_tokens::{TokenAuthenticator, Trust};
use permguard_host::authz::authority::AuthorityTrust;
use permguard_host::authz::{Authorization, PrincipalMapper};
use permguard_host::composition::Host;
use permguard_host_core::storage::volume::Volume;
use serde_json::Value;

/// The issuer every token names: where a Host would reach the Authority Plane.
pub const ISSUER: &str = "https://localhost:8443";
/// The Authority Plane's identifier, the one URI SAN of its credential.
pub const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";
/// The platform's root in its region, where the Planes and the identity pool of the workloads the
/// tests give permissions to are named.
pub const AUTHORITY_PLANE_ROOT: &str = "permguard://cluster.local/global/local-region/platform";
/// The Data Plane the workloads' tokens are asked for.
pub const DATA_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/data-plane/default";
/// The Identity Source of the test's operators' CA, of `administration`.
pub const OPERATORS: &str = "operators";

/// The administrator, as `authority bootstrap` gives one: `authority-admin@plane/authority`.
pub const ADMIN: &str =
    "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/admin";

/// An operator proved by a certificate `acme-ca` issued (`req1-iam-community.md` Example 3).
pub const MARIO: &str =
    "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/mario";

/// The identifier of the workload `name` of the platform's identity pool.
pub fn workload(name: &str) -> String {
    format!("{AUTHORITY_PLANE_ROOT}/identity-pool/default/workload/{name}")
}

/// The Authority Plane's credential under `dir`: a certificate whose one URI SAN is
/// [`AUTHORITY_PLANE`], and its key.
pub fn credential(dir: &Path) -> (PathBuf, PathBuf) {
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    params.subject_alt_names = vec![rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(AUTHORITY_PLANE).expect("a URI"),
    )];
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let certificate = params.self_signed(&key).expect("self-signed");
    let (cert, key_file) = (
        dir.join("authority-plane.pem"),
        dir.join("authority-plane.key"),
    );
    std::fs::write(&cert, certificate.pem()).expect("written");
    std::fs::write(&key_file, key.serialize_pem()).expect("written");
    (cert, key_file)
}

/// A certificate authority of people and workloads: its certificate, what an `x509` Identity
/// Source holds, and the client certificates it issues, each with one URI SAN, the identifier it
/// proves. Permguard holds none of its keys.
pub struct Ca {
    pub params: rcgen::CertificateParams,
    pub key: rcgen::KeyPair,
    pub pem: String,
}

/// A certificate a [`Ca`] issued, written as `<name>.pem` and `<name>.key`, owner-only.
pub struct Issued {
    pub certificate: PathBuf,
    pub key: PathBuf,
    pub der: Vec<u8>,
}

impl Issued {
    pub fn certificate(&self) -> &str {
        self.certificate.to_str().expect("a UTF-8 path")
    }

    pub fn key(&self) -> &str {
        self.key.to_str().expect("a UTF-8 path")
    }

    /// The connection's peer that presented it, as a listener asking a certificate records one.
    pub fn peer(&self) -> permguard_core::PeerIdentity {
        let digest = ring::digest::digest(&ring::digest::SHA256, &self.der);
        let hex: String = digest
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        permguard_core::PeerIdentity::new("CN=client", None, hex, "01")
            .with_chain(vec![self.der.clone()])
    }
}

impl Ca {
    pub fn new(name: &str) -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let pem = params.self_signed(&key).expect("self-signed").pem();
        Self { params, key, pem }
    }

    /// Writes its certificate as `<name>.pem` under `dir`.
    pub fn write(&self, dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(format!("{name}.pem"));
        std::fs::write(&path, &self.pem).expect("written");
        path
    }

    /// A client certificate of `identifier`, its one URI SAN, written as `<name>.pem` and
    /// `<name>.key` under `dir`.
    pub fn issue(&self, dir: &Path, identifier: &str, name: &str) -> Issued {
        let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
        params.subject_alt_names = vec![rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(identifier).expect("a URI"),
        )];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let certificate = params.signed_by(&key, &issuer).expect("signed");
        let (certificate_file, key_file) = (
            dir.join(format!("{name}.pem")),
            dir.join(format!("{name}.key")),
        );
        std::fs::write(&certificate_file, certificate.pem()).expect("written");
        std::fs::write(&key_file, key.serialize_pem()).expect("written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
                .expect("0600");
        }
        Issued {
            certificate: certificate_file,
            key: key_file,
            der: certificate.der().to_vec(),
        }
    }
}

/// The Authority Plane's space on `volume`, recorded in the Host's registry as a start records it.
pub fn authority_space(volume: &Volume) -> permguard_host::spaces::Space {
    let identifier =
        permguard_core::identifier::PermguardId::parse(AUTHORITY_PLANE).expect("an identifier");
    permguard_host::spaces::open(
        &permguard_host::spaces::VolumeSpaces::new(volume),
        std::slice::from_ref(&identifier),
        permguard_core::time::unix_now() * 1000,
    )
    .expect("the spaces open")
    .spaces
    .of(&identifier)
    .cloned()
    .expect("its space")
}

/// The state `authority bootstrap` leaves, written offline through the Authority Plane's stores:
/// the `x509` source [`OPERATORS`] of `administration`, its CA `operators`, and the administrator
/// [`ADMIN`] it proves, given `authority-admin@plane/authority` toward the Authority Plane.
fn seed(volume: &Volume, root: &Path, operators: &Ca) {
    use permguard_authority_plane::identities::{
        self, Assignment, Identity, IdentityState, local::LocalDirectory,
    };
    use permguard_authority_plane::identity_sources::{
        self as sources, IdentitySource, SourceRef, SourceState, local::LocalSources,
    };
    use permguard_authority_plane::ports::{
        IdentitiesChange, IdentityDirectory as _, IdentitySourceRegistry as _,
        IdentitySourcesChange,
    };
    use permguard_authority_plane::subject::Subject;
    use permguard_core::identifier::{Tenant, TenantType};
    // Laid out at version 1 first, as the Authority Plane's first start lays it out.
    permguard_host_core::storage::layout::Layout::open(
        volume,
        permguard_authority_plane::layout::SUBSYSTEM,
    )
    .and_then(|layout| {
        layout.declare(
            permguard_authority_plane::layout::VERSION,
            permguard_core::time::unix_now(),
        )
    })
    .expect("laid out");
    let plane = permguard_host::spaces::state_dir(root, &authority_space(volume))
        .expect("the Authority Plane's directory");
    let options = volume.journal_options(permguard_host_core::storage::journal::Options::default());
    let now = permguard_core::time::unix_now();
    let (table, _) = permguard_authority_plane::state::files::FileTable::<Identity>::of_tenants(
        &plane,
        identities::STORE,
        options,
    )
    .expect("the identities open");
    LocalDirectory::new(table)
        .change(
            None,
            IdentitiesChange {
                written: vec![Identity {
                    tenant: Tenant::Platform,
                    name: "admin".to_owned(),
                    r#type: Some(TenantType::Administration),
                    identifier: Subject::parse(ADMIN).expect("a key"),
                    subject: Some(ADMIN.to_owned()),
                    sources: vec![SourceRef {
                        tenant: Tenant::Platform,
                        name: OPERATORS.to_owned(),
                    }],
                    state: IdentityState::Active,
                    description: "the administrator".to_owned(),
                    assignments: vec![Assignment {
                        id: "0198f2b1-0000-7000-8000-000000000001".to_owned(),
                        resource: Subject::parse(AUTHORITY_PLANE).expect("a destination"),
                        permission: "authority-admin".to_owned(),
                        selector: "plane/authority".to_owned(),
                    }],
                    created_at: now,
                    updated_at: now,
                }],
                removed: Vec::new(),
            },
            "test",
            now,
        )
        .expect("the administrator is seeded");
    let (table, _) =
        permguard_authority_plane::state::files::FileTable::<IdentitySource>::of_tenants(
            &plane,
            sources::STORE,
            options,
        )
        .expect("the Identity Sources open");
    let mut settings = serde_json::Map::new();
    settings.insert(
        "anchor".to_owned(),
        serde_json::json!({ "pem": operators.pem }),
    );
    LocalSources::new(table)
        .change(
            None,
            IdentitySourcesChange {
                written: vec![IdentitySource {
                    tenant: Tenant::Platform,
                    name: OPERATORS.to_owned(),
                    r#type: Some(TenantType::Administration),
                    kind: sources::X509.to_owned(),
                    state: SourceState::Active,
                    settings,
                    material: None,
                }],
                removed: Vec::new(),
            },
            "test",
            now,
        )
        .expect("the operators' source is seeded");
}

pub fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-cli-authority-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("the scratch directory is created");
    path
}

/// A certificate authority, and the credential of the Authority Plane for `localhost` it signed,
/// which its listener serves: the CA's path, the certificate's and its key's. The CA is the
/// platform anchor a Host and the CLI prove the Authority Plane under, and the authority a DNS
/// check trusts.
pub fn pki(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let ca = permguard_host_core::x509::testing::Ca::new("the test's platform anchor", None);
    let (certificate, key) = server_credential(dir, &ca, AUTHORITY_PLANE, "server");
    let path = dir.join("ca.pem");
    std::fs::write(&path, ca.pem()).expect("written");
    (path, certificate, key)
}

/// A server credential of `identifier` for `localhost`, signed by `ca`, written as `<name>.pem`
/// and `<name>.key` under `dir`.
pub fn server_credential(
    dir: &Path,
    ca: &permguard_host_core::x509::testing::Ca,
    identifier: &str,
    name: &str,
) -> (PathBuf, PathBuf) {
    use base64::Engine as _;
    let (der, key) = ca.issue_server(identifier, &["localhost"]);
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64"))
        .collect();
    let (certificate, key_file) = (
        dir.join(format!("{name}.pem")),
        dir.join(format!("{name}.key")),
    );
    std::fs::write(
        &certificate,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        ),
    )
    .expect("written");
    std::fs::write(&key_file, key.serialize_pem()).expect("written");
    (certificate, key_file)
}

/// The Platform Plane alone over TLS on a loopback port, its listener serving `certificate`, its
/// document naming the Authority Plane at `authority`: the address it bound.
pub fn serve_platform(certificate: &Path, key: &Path, authority: u16) -> std::net::SocketAddr {
    let document = platform_document(authority);
    let router = axum::Router::new().route(
        permguard_host::platform::document::WELL_KNOWN_PATH,
        axum::routing::get(move || {
            let document = document.clone();
            async move { document }
        }),
    );
    let settings = TlsSettings::new(certificate, key);
    let (bound, address) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("the plane's runtime starts");
        runtime.block_on(async move {
            let surface =
                permguard_transport::Surface::listener("platform-plane", "127.0.0.1:0", router)
                    .tls(Some(&settings))
                    .readable_by_anyone(vec![
                        permguard_host::platform::document::WELL_KNOWN_PATH.to_owned(),
                    ])
                    .start()
                    .await
                    .expect("the plane binds");
            bound.send(surface.address()).expect("the test waits");
            std::future::pending::<()>().await;
            drop(surface);
        });
    });
    address.recv().expect("the plane started")
}

/// The Platform Plane's document naming the Authority Plane at `port`, issuing as [`ISSUER`]:
/// what the test server serves beside the Authority Plane's routes.
pub fn platform_document(port: u16) -> Vec<u8> {
    permguard_host::platform::document::encode(&platform_record(port)).expect("encoded")
}

fn platform_record(port: u16) -> permguard_core::platform::PlatformRecord {
    use permguard_core::platform::{AuthorityPlane, SharedPlane};
    let id = |path: &str| {
        permguard_core::identifier::PermguardId::parse(&format!("{AUTHORITY_PLANE_ROOT}/{path}"))
            .expect("an identifier")
    };
    let shared = |path: &str| SharedPlane {
        identifier: id(path),
        peer: "https://localhost:5445".to_owned(),
        url: "https://localhost:9443".to_owned(),
        history: Vec::new(),
    };
    permguard_host::platform::document::sealed(
        id("platform-plane"),
        permguard_core::platform::development_infrastructure(),
        AuthorityPlane {
            identifier: id("authority-plane"),
            url: format!("https://localhost:{port}"),
            issuer: ISSUER.to_owned(),
        },
        shared("audit-plane/default"),
        shared("inventory-plane/default"),
    )
    .expect("a document")
}

/// The Authority Plane of a Host over the volume under `dir`, served over TLS on a runtime of its
/// own: the address it bound, the trust the Host verifies its tokens with, and the authenticator
/// its listener runs.
/// Serves the Authority Plane over TLS on a loopback port; when `asking`, its listener asks for a
/// client certificate without requiring one, verified against the anchors of the Authority Plane's
/// `x509` Identity Sources, as a server composes it (`req1-iam-community.md` Who can use mTLS).
pub fn serve(dir: &Path, certificate: &Path, key: &Path, asking: bool) -> Served {
    serve_with(dir, certificate, key, asking, false)
}

/// An Authority Plane served: where it listens, the trust a Host verifies its tokens with, the
/// operators' CA its source [`OPERATORS`] holds, and the administrator's certificate,
/// `administrator.pem` and `administrator.key` under the test's directory.
pub struct Served {
    pub address: std::net::SocketAddr,
    pub trust: Arc<AuthorityTrust>,
    pub operators: Ca,
    pub administrator: Issued,
}

/// [`serve`], under `operations.dual_control` when `dual_control`, added to the `development`
/// profile as a deployment adds it (`assurance.added_controls`).
pub fn serve_with(
    dir: &Path,
    certificate: &Path,
    key: &Path,
    asking: bool,
    dual_control: bool,
) -> Served {
    let added = dual_control.then(|| {
        (
            permguard_core::config::SETTING_ASSURANCE_ADDED_CONTROLS,
            permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL.to_owned(),
        )
    });
    serve_configured(dir, certificate, key, asking, added.into_iter().collect())
}

/// [`serve`], its Host holding the platform record: what an Authority Plane needs to give a Host or
/// a Plane a token, proved by the source `local` the record names.
pub fn serve_hosts(dir: &Path, certificate: &Path, key: &Path) -> Served {
    composed(dir, certificate, key, true, Vec::new(), true)
}

/// [`serve`], its configuration stating the settings `added` too: what the Plane and its listener
/// follow, its `limits` among them.
pub fn serve_configured(
    dir: &Path,
    certificate: &Path,
    key: &Path,
    asking: bool,
    added: Vec<(&'static str, String)>,
) -> Served {
    composed(dir, certificate, key, asking, added, false)
}

fn composed(
    dir: &Path,
    certificate: &Path,
    key: &Path,
    asking: bool,
    added: Vec<(&'static str, String)>,
    holds_platform: bool,
) -> Served {
    let root = dir.join("volume");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let operators = Ca::new("operators");
    let administrator = operators.issue(dir, ADMIN, "administrator");
    seed(&volume, &root, &operators);
    let (own, own_key) = credential(dir);
    let keys = permguard_core::planes::settings::AUTHORITY_CREDENTIAL;
    let identity = Arc::new(
        permguard_host::identity::Identity::provision(
            &volume,
            Arc::new(permguard_host::keys::FileKeyProvider::new(
                permguard_host::identity::directories(&volume)
                    .expect("the identity directory")
                    .1,
            )),
            permguard_host::identity::Suite::Ed25519Sha256V1,
            permguard_core::time::unix_now(),
            permguard_core::time::unix_now() * 1000,
        )
        .expect("provisioned"),
    );
    let time = Arc::new(permguard_host::time::TimeGuard::system(
        Duration::from_secs(30),
    ));
    // The Authority Plane's two rings, bound to the Host identity that presents them.
    let open = |id: &'static str| {
        let ring = Arc::new(
            permguard_host::keys::ring::Ring::open(
                &volume,
                id,
                permguard_host::identity::Suite::Ed25519Sha256V1,
                permguard_host::keys::ring::Policy {
                    publish_ahead: Duration::from_secs(600),
                    rotate_every: Duration::from_secs(3600),
                    retain: Duration::from_secs(7200),
                },
                Arc::clone(&time),
            )
            .expect("the ring opens")
            .with_binder(Arc::clone(&identity) as Arc<dyn permguard_host::keys::ring::Binder>),
        );
        permguard_core::KeyManager::maintain(ring.as_ref()).expect("the ring is maintained");
        ring
    };
    // The Authority Plane's sets, in its space.
    let space = authority_space(&volume);
    let (ring, trust_ring) = (
        open(permguard_host_core::rings::in_space(
            space.plane_id(),
            permguard_host_core::rings::AUTHORITY_TOKENS,
        )),
        open(permguard_host_core::rings::in_space(
            space.plane_id(),
            permguard_host_core::rings::AUTHORITY_TRUST,
        )),
    );
    let presenter = Arc::new(permguard_host::keys::registry::Registry::new(
        Some(Arc::clone(&identity)),
        vec![Arc::clone(&ring), Arc::clone(&trust_ring)],
    ));
    let mutations = Arc::new(
        permguard_host::operations::mutation::Mutations::open_offline(
            &volume,
            permguard_host::membership::registry(),
            "test",
        )
        .expect("the mutation journal opens"),
    );
    let trust = Arc::new(AuthorityTrust::in_memory(Some(ISSUER)));
    let config: &'static Config = Box::leak(Box::new(
        Config::from_layers(
            permguard_core::config::BuildSettings::new(
                "0.0.0-test",
                "2022",
                "Nitro Agility S.r.l.",
            ),
            [
                permguard_server::plane::SETTING_AUTHORITY_HTTP_PUBLIC_URL,
                permguard_server::plane::SETTING_AUTHORITY_HTTP_ADDR,
                permguard_core::config::SETTING_ASSURANCE_PROFILE,
                keys.cert,
                keys.key,
            ],
            permguard_core::config::Layers::new().with_environment(
                vec![
                    (
                        SETTING_WORKING_DIR.to_owned(),
                        root.to_string_lossy().into_owned(),
                    ),
                    // Where its listener is reached: the issuer it signs as.
                    (
                        permguard_server::plane::SETTING_AUTHORITY_HTTP_PUBLIC_URL.to_owned(),
                        ISSUER.to_owned(),
                    ),
                    // `development`, as every profile serves a certificate's token.
                    (
                        permguard_core::config::SETTING_ASSURANCE_PROFILE.to_owned(),
                        "development".to_owned(),
                    ),
                    // A listener of its own, or the Authority Plane is dormant: the test serves its
                    // routes on a listener it binds itself.
                    (
                        permguard_server::plane::SETTING_AUTHORITY_HTTP_ADDR.to_owned(),
                        "127.0.0.1:8443".to_owned(),
                    ),
                    (keys.cert.to_owned(), own.to_string_lossy().into_owned()),
                    (keys.key.to_owned(), own_key.to_string_lossy().into_owned()),
                ]
                .into_iter()
                .chain(
                    added
                        .into_iter()
                        .map(|(setting, value)| (setting.to_owned(), value)),
                ),
            ),
        )
        .expect("the configuration builds"),
    ));
    let module = permguard_authority_plane_server::module();
    let registration = Host::builder()
        .space_ring(
            space.plane_id(),
            permguard_host::composition::AUTHORITY_TOKENS,
            ring,
        )
        .space_ring(
            space.plane_id(),
            permguard_host::composition::AUTHORITY_TRUST,
            trust_ring,
        )
        .presenter(presenter)
        .host_id(identity.host_id())
        .mutations(mutations)
        .authorization(Arc::new(Authorization::closed()))
        .authority_trust(Arc::clone(&trust))
        .volume(&volume)
        .space(permguard_authority_plane::PLANE, space)
        .time(Arc::clone(&time))
        .build()
        .register(module.declaration(config))
        .expect("the Authority Plane registers");
    std::mem::forget(volume);
    let handed = |context: ServerContext<'static>| {
        if !holds_platform {
            return context;
        }
        let record = platform_record(8443);
        let held = permguard_host::platform::HeldPlatform::in_memory(record.platform().clone());
        held.offer(record);
        context.with_extension(Arc::new(held))
    };
    let server: &'static ServerContext<'static> = Box::leak(Box::new(handed(
        ServerContext::new(
            ProductIdentity::new(
                "permguard-authority-plane",
                "Permguard",
                "tagline",
                "about",
                "",
            ),
            config,
            Box::leak(Box::new(permguard_std::storage::MemoryStorage::new())),
            Box::leak(Box::new(permguard_std::audit::RecordingAuditSink::new())),
        )
        .with_plane_handles("authority", Arc::new(registration)),
    )));
    let context = PlaneContext::new(server, "authority");
    // Behind the admission layer every binary puts in front of a Plane's routes: a route its
    // contract closes is asked only with standing under it, as on a shipped server (BUG-0333).
    // Beside them, the Platform Plane's document naming this Authority Plane, at the address it
    // binds: the one place the CLI reads where the Authority Plane is.
    let document: Arc<std::sync::OnceLock<Vec<u8>>> = Arc::default();
    let served = Arc::clone(&document);
    let router = permguard_server::plane::admission::admitted(
        module
            .http_routes(&context)
            .merge(module.grpc_routes(&context)),
        module.description(),
        &permguard_server::plane::admission::Stated::of(module.as_ref())
            .expect("the contracts read"),
        Arc::new(Authorization::closed()),
    )
    .expect("every route is stated")
    .route(
        permguard_host::platform::document::WELL_KNOWN_PATH,
        axum::routing::get(move || {
            let served = Arc::clone(&served);
            async move { served.get().cloned().unwrap_or_default() }
        }),
    );
    let authenticator = Arc::new(TokenAuthenticator {
        dpop: std::sync::Arc::new(permguard_host::authz::dpop::Replica::new(
            Default::default(),
            permguard_core::Metrics::none(),
            0,
        )),
        trust: Arc::clone(&trust) as Arc<dyn Trust>,
        inner: Arc::new(PrincipalMapper::empty()),
        time,
    });
    let token_paths = module.client_authentication_paths();
    let mut open_paths = module.open_paths();
    open_paths.push(permguard_host::platform::document::WELL_KNOWN_PATH.to_owned());
    let client_trust = if asking {
        Some(
            module
                .client_trust(&context)
                .expect("the Authority Plane's trust"),
        )
    } else {
        None
    };
    let settings = TlsSettings::new(certificate, key);
    let (bound, address) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the plane's runtime starts");
        runtime.block_on(async move {
            let surface =
                permguard_transport::Surface::listener("authority-plane", "127.0.0.1:0", router)
                    .tls(Some(&settings))
                    .limits(config.limits())
                    .authenticator(Some(authenticator))
                    // Tokens for the Authority Plane: its identifier, from its credential.
                    .serving(vec![
                        permguard_core::identifier::PermguardId::parse(AUTHORITY_PLANE)
                            .expect("an identifier"),
                    ])
                    .client_authentication(token_paths)
                    .readable_by_anyone(open_paths)
                    .client_trust(client_trust)
                    .start()
                    .await
                    .expect("the plane binds");
            document
                .set(platform_document(surface.address().port()))
                .expect("set once");
            bound.send(surface.address()).expect("the test waits");
            std::future::pending::<()>().await;
            drop(surface);
        });
    });
    Served {
        address: address.recv().expect("the plane started"),
        trust,
        operators,
        administrator,
    }
}

/// The CLI, without the `PERMGUARD_*` variables of the shell running the tests, its home and its
/// token cache under `workdir`.
pub fn cli(workdir: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
        .current_dir(workdir)
        .env("HOME", workdir)
        .env("PERMGUARD_CONFIG", workdir.join("cli-config.yml"))
        .args(args)
        .output()
        .expect("the CLI runs")
}

/// The `jti` a token's claims name, read without verifying.
pub fn jti_of(token: &str) -> String {
    use base64::Engine as _;
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1).expect("a payload"))
        .expect("base64url");
    serde_json::from_slice::<Value>(&claims).expect("JSON")["jti"]
        .as_str()
        .expect("a jti")
        .to_owned()
}

/// Whether `output` printed a private key or a token: what it must never do.
fn printed_a_secret(output: &Output) -> bool {
    let printed = String::from_utf8_lossy(&output.stdout).into_owned()
        + String::from_utf8_lossy(&output.stderr).as_ref();
    printed.contains("PRIVATE KEY") || printed_a_jwt(&printed)
}

/// Whether `printed` holds a JWT: three base64url segments joined by dots, the first a JSON
/// object's (`eyJ`). A bare `eyJ` is not enough: a certificate's base64 holds it by chance.
pub fn printed_a_jwt(printed: &str) -> bool {
    let url_safe = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    printed.match_indices("eyJ").any(|(at, _)| {
        let run: String = printed[at..]
            .chars()
            .take_while(|&c| url_safe(c) || c == '.')
            .collect();
        let segments: Vec<&str> = run.split('.').collect();
        segments.len() >= 3 && segments[..2].iter().all(|segment| segment.len() >= 4)
    })
}

/// The CLI under `-o json` with `issued` as its credential, finding the Authority Plane through
/// the Platform Plane at `endpoint`, the planes' authority `ca`.
pub fn as_holder(dir: &Path, endpoint: &str, ca: &str, issued: &Issued, args: &[&str]) -> Output {
    let mut full = vec!["-o", "json"];
    full.extend_from_slice(args);
    in_terminal(dir, endpoint, ca, issued, &full)
}

/// [`as_holder`], printing for a person: the terminal's output.
pub fn in_terminal(dir: &Path, endpoint: &str, ca: &str, issued: &Issued, args: &[&str]) -> Output {
    let mut full = vec![
        "--platform-endpoint",
        endpoint,
        "--tls-ca-file",
        ca,
        "--credential-cert",
        issued.certificate(),
        "--credential-key",
        issued.key(),
    ];
    full.extend_from_slice(args);
    let output = cli(dir, &full);
    assert!(!printed_a_secret(&output), "{args:?}: {output:?}");
    output
}

/// What a command that succeeded answered.
pub fn answered(output: &Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice::<Value>(&output.stdout).expect("the CLI answers JSON")
}

/// What a command that was refused said: its JSON refusal.
pub fn refusal(output: &Output) -> Value {
    assert!(!output.status.success(), "{output:?}");
    serde_json::from_slice::<Value>(&output.stderr).expect("a JSON refusal")
}
