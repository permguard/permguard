// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority …` against a real Authority Plane, composed on a Host as a Server composes
//! it and served over TLS, REST and gRPC on one port. Its administrator, `admin`, is a person of
//! `administration` proved by a certificate of the test's operators' CA, the `x509` Identity
//! Source `operators`, as `authority bootstrap` gives one: it manages Identity Sources, identities
//! and their permissions over either transport; a workload it registers proves itself with a
//! certificate the CA issued, Permguard making and keeping no credential of it, obtains a token
//! for the destination it asks, carrying what its permissions give there, which the Host verifies
//! until the token is revoked; and a workload its permissions do not give the administration is
//! refused it.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{Actor, Authenticator as _, ListenerProfile, Presented, Resource};
use permguard_core::config::SETTING_WORKING_DIR;
use permguard_core::{Config, PlaneContext, ProductIdentity, ServerContext, TlsSettings};
use permguard_host::authz::access_tokens::{TokenAuthenticator, Trust};
use permguard_host::authz::authority::AuthorityTrust;
use permguard_host::authz::{Authorization, PrincipalMapper};
use permguard_host::composition::Host;
use permguard_host_core::storage::volume::Volume;
use serde_json::Value;

/// The issuer every token names: where a Host would reach the Authority Plane.
const ISSUER: &str = "https://localhost:8443";
/// The Authority Plane's identifier, the one URI SAN of its credential.
const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";
/// The platform's root in its region, where the Planes and the identity pool of the workloads the
/// tests give permissions to are named.
const AUTHORITY_PLANE_ROOT: &str = "permguard://cluster.local/global/local-region/platform";
/// The Data Plane the workloads' tokens are asked for.
const DATA_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/data-plane/default";
/// The Identity Source of the test's operators' CA, of `administration`.
const OPERATORS: &str = "operators";

/// The administrator, as `authority bootstrap` gives one: `authority-admin@plane/authority`.
const ADMIN: &str =
    "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/admin";

/// An operator proved by a certificate `acme-ca` issued (`req1-iam-community.md` Example 3).
const MARIO: &str =
    "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/mario";

/// The identifier of the workload `name` of the platform's identity pool.
fn workload(name: &str) -> String {
    format!("{AUTHORITY_PLANE_ROOT}/identity-pool/default/workload/{name}")
}

/// The Authority Plane's credential under `dir`: a certificate whose one URI SAN is
/// [`AUTHORITY_PLANE`], and its key.
fn credential(dir: &Path) -> (PathBuf, PathBuf) {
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
struct Ca {
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
    pem: String,
}

/// A certificate a [`Ca`] issued, written as `<name>.pem` and `<name>.key`, owner-only.
struct Issued {
    certificate: PathBuf,
    key: PathBuf,
    der: Vec<u8>,
}

impl Issued {
    fn certificate(&self) -> &str {
        self.certificate.to_str().expect("a UTF-8 path")
    }

    fn key(&self) -> &str {
        self.key.to_str().expect("a UTF-8 path")
    }

    /// The connection's peer that presented it, as a listener asking a certificate records one.
    fn peer(&self) -> permguard_core::PeerIdentity {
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
    fn new(name: &str) -> Self {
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
    fn write(&self, dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(format!("{name}.pem"));
        std::fs::write(&path, &self.pem).expect("written");
        path
    }

    /// A client certificate of `identifier`, its one URI SAN, written as `<name>.pem` and
    /// `<name>.key` under `dir`.
    fn issue(&self, dir: &Path, identifier: &str, name: &str) -> Issued {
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
fn authority_space(volume: &Volume) -> permguard_host::spaces::Space {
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

fn scratch(tag: &str) -> PathBuf {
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
fn pki(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let ca = permguard_host_core::x509::testing::Ca::new("the test's platform anchor", None);
    let (certificate, key) = server_credential(dir, &ca, AUTHORITY_PLANE, "server");
    let path = dir.join("ca.pem");
    std::fs::write(&path, ca.pem()).expect("written");
    (path, certificate, key)
}

/// A server credential of `identifier` for `localhost`, signed by `ca`, written as `<name>.pem`
/// and `<name>.key` under `dir`.
fn server_credential(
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
fn serve_platform(certificate: &Path, key: &Path, authority: u16) -> std::net::SocketAddr {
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
fn platform_document(port: u16) -> Vec<u8> {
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
    let record = permguard_host::platform::document::sealed(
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
    .expect("a document");
    permguard_host::platform::document::encode(&record).expect("encoded")
}

/// The Authority Plane of a Host over the volume under `dir`, served over TLS on a runtime of its
/// own: the address it bound, the trust the Host verifies its tokens with, and the authenticator
/// its listener runs.
/// Serves the Authority Plane over TLS on a loopback port; when `asking`, its listener asks for a
/// client certificate without requiring one, verified against the anchors of the Authority Plane's
/// `x509` Identity Sources, as a server composes it (`req1-iam-community.md` Who can use mTLS).
fn serve(dir: &Path, certificate: &Path, key: &Path, asking: bool) -> Served {
    serve_with(dir, certificate, key, asking, false)
}

/// An Authority Plane served: where it listens, the trust a Host verifies its tokens with, the
/// operators' CA its source [`OPERATORS`] holds, and the administrator's certificate,
/// `administrator.pem` and `administrator.key` under the test's directory.
struct Served {
    address: std::net::SocketAddr,
    trust: Arc<AuthorityTrust>,
    operators: Ca,
    administrator: Issued,
}

/// [`serve`], under `operations.dual_control` when `dual_control`, added to the `development`
/// profile as a deployment adds it (`assurance.added_controls`).
fn serve_with(
    dir: &Path,
    certificate: &Path,
    key: &Path,
    asking: bool,
    dual_control: bool,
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
                .chain(dual_control.then(|| {
                    (
                        permguard_core::config::SETTING_ASSURANCE_ADDED_CONTROLS.to_owned(),
                        permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL.to_owned(),
                    )
                })),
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
    let server: &'static ServerContext<'static> = Box::leak(Box::new(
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
    ));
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
fn cli(workdir: &Path, args: &[&str]) -> Output {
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
fn jti_of(token: &str) -> String {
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
fn printed_a_jwt(printed: &str) -> bool {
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

#[test]
fn a_jwt_is_found_and_a_certificate_s_chance_ey_j_is_not() {
    assert!(printed_a_jwt(
        "token: eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl\n"
    ));
    assert!(printed_a_jwt("eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."));
    assert!(!printed_a_jwt(
        "MIIBszCCAVmgAwIBAgIUeyJ+q/9z...\n-----END CERTIFICATE-----"
    ));
    assert!(!printed_a_jwt("a sentence with eyJ in it."));
}

/// The CLI under `-o json` with `issued` as its credential, finding the Authority Plane through
/// the Platform Plane at `endpoint`, the planes' authority `ca`.
fn as_holder(dir: &Path, endpoint: &str, ca: &str, issued: &Issued, args: &[&str]) -> Output {
    let mut full = vec!["-o", "json"];
    full.extend_from_slice(args);
    in_terminal(dir, endpoint, ca, issued, &full)
}

/// [`as_holder`], printing for a person: the terminal's output.
fn in_terminal(dir: &Path, endpoint: &str, ca: &str, issued: &Issued, args: &[&str]) -> Output {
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
fn answered(output: &Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice::<Value>(&output.stdout).expect("the CLI answers JSON")
}

/// What a command that was refused said: its JSON refusal.
fn refusal(output: &Output) -> Value {
    assert!(!output.status.success(), "{output:?}");
    serde_json::from_slice::<Value>(&output.stderr).expect("a JSON refusal")
}

/// BUG-0487: a Host verifying the tokens in another process fetches the key set with no
/// certificate and no token, from the Authority Plane its platform record names, whose listener asks
/// for a certificate without requiring one; every other route still refuses such a caller.
#[test]
fn a_verifier_elsewhere_holds_the_key_set_of_the_listener_that_asks_a_certificate() {
    let dir = scratch("asking");
    let (ca, certificate, key) = pki(&dir);
    let address = serve(&dir, &certificate, &key, true).address;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    // A Host elsewhere, its platform record naming this Authority Plane, proved under the anchor.
    let remote = Arc::new(AuthorityTrust::in_memory(Some(ISSUER)));
    let platform = Arc::new(permguard_host::platform::HeldPlatform::in_memory(
        permguard_core::identifier::PermguardId::parse(&format!(
            "{AUTHORITY_PLANE_ROOT}/platform-plane"
        ))
        .expect("an identifier"),
    ));
    platform.offer(
        permguard_host::platform::document::decode(&platform_document(address.port()))
            .expect("a document"),
    );
    runtime.block_on(async {
        let _refreshing = permguard_outbound::authority_refresh::drive(
            Arc::clone(&remote),
            permguard_outbound::authority_refresh::Source {
                platform,
                url: format!("https://localhost:{}", address.port()),
                anchor: Arc::new(
                    permguard_host::authz::server::PlatformAnchor::read(&ca).expect("the anchor"),
                ),
                platform_refresh: Duration::from_secs(300),
                refresh: Duration::from_secs(30),
                fetch_authority: true,
            },
            permguard_outbound::authority_refresh::Observing {
                health: permguard_core::server::Health::default(),
                metrics: permguard_core::Metrics::default(),
                time: Arc::new(permguard_host::time::TimeGuard::system(
                    Duration::from_secs(30),
                )),
            },
        )
        .expect("the refresh starts");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while remote.anchor().is_none() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    assert!(remote.anchor().is_some(), "the key set is held");

    // Anybody without a certificate or a token is refused anything else.
    let output = cli(
        &dir,
        &[
            "--platform-endpoint",
            &format!("https://localhost:{}", address.port()),
            "--tls-ca-file",
            ca.to_str().expect("a UTF-8 path"),
            "authority",
            "tokens",
            "list",
        ],
    );
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("present a certificate or a token"),
        "{output:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `req1-iam-community.md` Who can use mTLS, Accept or refuse: the Authority Plane's own listener
/// asks for a client certificate without requiring one, so a certificate reaches its API with
/// nothing else, its token bound to it, while a token given bound to a key, which travels with a
/// DPoP proof to listeners without mutual TLS only, is refused before anything is sent, saying
/// what works there (D-374).
#[test]
fn a_certificate_reaches_the_authority_plane_whose_listener_asks_one_and_a_key_bound_token_does_not()
 {
    use base64::Engine as _;
    let dir = scratch("asking-key");
    let (ca, certificate, key) = pki(&dir);
    let served = serve(&dir, &certificate, &key, true);
    let endpoint = format!("https://localhost:{}", served.address.port());
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let whoami = answered(&as_holder(
        &dir,
        &endpoint,
        &ca,
        &served.administrator,
        &["authority", "whoami"],
    ));
    assert_eq!(whoami["subject"], ADMIN, "{whoami}");
    assert_eq!(whoami["identity_source"]["name"], OPERATORS, "{whoami}");
    assert_eq!(
        whoami["identity_source"]["method"], "tls_client_auth",
        "{whoami}"
    );

    let encode = |value: serde_json::Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
    };
    let token = format!(
        "{}.{}.c2lnbmF0dXJl",
        encode(serde_json::json!({ "alg": "EdDSA", "typ": "at+jwt" })),
        encode(serde_json::json!({
            "jti": "j-1",
            "sub": ADMIN,
            "aud": AUTHORITY_PLANE,
            "iss": ISSUER,
            "exp": 4_000_000_000_u64,
            "cnf": { "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" },
        }))
    );
    let file = dir.join("given.jwt");
    std::fs::write(&file, &token).expect("written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("0600");
    }
    let given = cli(
        &dir,
        &[
            "-o",
            "json",
            "--platform-endpoint",
            &endpoint,
            "--tls-ca-file",
            &ca,
            "--token-file",
            file.to_str().expect("a UTF-8 path"),
            "--token-key-file",
            served.administrator.key(),
            "authority",
            "whoami",
        ],
    );
    assert_eq!(given.status.code(), Some(64), "{given:?}");
    let refused = refusal(&given);
    assert_eq!(
        refused["code"], "tls_client_certificate_required",
        "{refused}"
    );
    assert!(
        refused["message"].as_str().unwrap_or_default().contains(
            "asks for a client certificate, and this client sends a token bound to a key"
        ),
        "{refused}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// BUG-0494: an Authority Plane reached under a name its certificate does not carry is checked
/// against `--authority-tls-server-name`, its own, for the token and the `authority` commands
/// alike; the planes' `--tls-server-name` is never applied to it.
#[test]
fn the_authority_plane_is_checked_against_its_own_server_name() {
    let dir = scratch("server-name");
    let (ca, certificate, key) = pki(&dir);
    let served = serve(&dir, &certificate, &key, true);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    // The Authority Plane is reached over https alone.
    {
        let scheme = "https";
        // The certificate names `localhost`; the address is reached by its IP.
        let endpoint = format!("{scheme}://127.0.0.1:{}", served.address.port());
        let run = |extra: &[&str]| {
            let mut args = extra.to_vec();
            args.extend_from_slice(&["authority", "identities", "list"]);
            as_holder(&dir, &endpoint, &ca, &served.administrator, &args)
        };
        let named = answered(&run(&["--authority-tls-server-name", "localhost"]));
        assert!(
            named.to_string().contains(ADMIN),
            "{scheme}: the administrator is listed: {named}"
        );
        for unnamed in [&[][..], &["--tls-server-name", "localhost"][..]] {
            let refused = run(unnamed);
            assert_eq!(
                refused.status.code(),
                Some(64),
                "{scheme} {unnamed:?}: {refused:?}"
            );
            let failure = refusal(&refused);
            assert_eq!(
                failure["code"], "tls_handshake_failed",
                "{scheme}: {failure}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// SEC-021, the Authority Plane proved before any credential is sent (`req1-iam-community.md` Who
/// the server is; audit G-3): under `auth.client.platform_anchor` the CLI reads the Platform Plane
/// only from a server proved to be `auth.client.platform`, and asks its tokens only of a server
/// proved to be the Authority Plane the document names. One proved as another identifier, under
/// the same anchor and with the same DNS name, is refused at the handshake, its discovery never
/// read and no token asked of it; a Platform Plane that proves another identifier is refused the
/// same way.
#[test]
fn sec_021_under_the_anchor_the_authority_plane_is_proved_before_any_credential() {
    let dir = scratch("anchored");
    let ca = permguard_host_core::x509::testing::Ca::new("the test's platform anchor", None);
    let anchor = dir.join("ca.pem");
    std::fs::write(&anchor, ca.pem()).expect("written");
    let anchor = anchor.to_str().expect("a UTF-8 path").to_owned();
    let platform = format!("{AUTHORITY_PLANE_ROOT}/platform-plane");
    let (platform_cert, platform_key) = server_credential(&dir, &ca, &platform, "platform-plane");

    for (identifier, proved) in [
        (AUTHORITY_PLANE.to_owned(), true),
        (
            format!("{AUTHORITY_PLANE_ROOT}/control-plane/billing"),
            false,
        ),
    ] {
        let at = dir.join(if proved { "proved" } else { "impostor" });
        std::fs::create_dir_all(&at).expect("a directory");
        let (certificate, key) = server_credential(&at, &ca, &identifier, "server");
        let served = serve(&at, &certificate, &key, true);
        let platform_at = serve_platform(&platform_cert, &platform_key, served.address.port());
        let output = cli(
            &at,
            &[
                "-o",
                "json",
                "--platform-endpoint",
                &format!("https://localhost:{}", platform_at.port()),
                "--platform",
                &platform,
                "--platform-anchor",
                &anchor,
                "--credential-cert",
                served.administrator.certificate(),
                "--credential-key",
                served.administrator.key(),
                "authority",
                "identities",
                "list",
            ],
        );
        if proved {
            assert!(output.status.success(), "{output:?}");
            continue;
        }
        assert_eq!(output.status.code(), Some(64), "{output:?}");
        let failure = refusal(&output);
        assert_eq!(failure["code"], "tls_handshake_failed", "{failure}");
        assert!(
            !at.join("tokens").exists(),
            "no token was asked of the impostor: {:?}",
            std::fs::read_dir(&at).map(|entries| entries.count())
        );
    }

    // The Platform Plane at the address proves another identifier: refused before anything.
    let (elsewhere, elsewhere_key) = server_credential(&dir, &ca, AUTHORITY_PLANE, "elsewhere");
    let impostor = serve_platform(&elsewhere, &elsewhere_key, 8443);
    let output = cli(
        &dir,
        &[
            "-o",
            "json",
            "--platform-endpoint",
            &format!("https://localhost:{}", impostor.port()),
            "--platform",
            &platform,
            "--platform-anchor",
            &anchor,
            "platform",
            "show",
        ],
    );
    assert_eq!(output.status.code(), Some(64), "{output:?}");
    let failure = refusal(&output);
    assert_eq!(failure["code"], "tls_handshake_failed", "{failure}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `permguard platform show` prints the Platform Plane's document, as it reads it, under the
/// anchor: the infrastructure's sources, the Authority Plane it names, its issuer, and the Audit
/// and Inventory Planes.
#[test]
fn platform_show_prints_the_document_the_platform_plane_publishes() {
    let dir = scratch("platform-show");
    let ca = permguard_host_core::x509::testing::Ca::new("the test's platform anchor", None);
    let anchor = dir.join("ca.pem");
    std::fs::write(&anchor, ca.pem()).expect("written");
    let platform = format!("{AUTHORITY_PLANE_ROOT}/platform-plane");
    let (certificate, key) = server_credential(&dir, &ca, &platform, "platform-plane");
    let at = serve_platform(&certificate, &key, 8443);
    let output = cli(
        &dir,
        &[
            "-o",
            "json",
            "--platform-endpoint",
            &format!("https://localhost:{}", at.port()),
            "--platform",
            &platform,
            "--platform-anchor",
            anchor.to_str().expect("a UTF-8 path"),
            "platform",
            "show",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let shown: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(shown["platform"], platform, "{shown}");
    assert_eq!(shown["authority"]["identifier"], AUTHORITY_PLANE, "{shown}");
    assert_eq!(shown["authority"]["issuer"], ISSUER, "{shown}");
    assert_eq!(
        shown["audit"]["identifier"],
        format!("{AUTHORITY_PLANE_ROOT}/audit-plane/default"),
        "{shown}"
    );
    assert_eq!(
        shown["infrastructure"]["sources"],
        serde_json::json!([{ "name": "local", "kind": "x509" }]),
        "{shown}"
    );
    assert!(
        shown["digest"]
            .as_str()
            .is_some_and(|digest| digest.starts_with("sha256:")),
        "{shown}"
    );
    let terminal = cli(
        &dir,
        &[
            "--platform-endpoint",
            &format!("https://localhost:{}", at.port()),
            "--platform",
            &platform,
            "--platform-anchor",
            anchor.to_str().expect("a UTF-8 path"),
            "platform",
            "show",
        ],
    );
    let printed = String::from_utf8_lossy(&terminal.stdout);
    assert!(
        printed.contains(&format!("authority:  {AUTHORITY_PLANE}")),
        "{printed}"
    );
    assert!(printed.contains("sources:    local (x509)"), "{printed}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `req1-iam-community.md` Manage identities and permissions, A tenant's workloads, CLI: the
/// `authority` commands over the Authority Plane's REST API, as its administrator proved by a
/// certificate. An identity is made, read, explained and deleted, every change answering its
/// revision and revocations; the catalogue is read. A workload is registered with no credential
/// made for it, its certificate the operators' CA's; it obtains a token for the destination it
/// asks, carrying what its permissions give there, which the Host verifies with the certificate
/// it is bound to until it is revoked, and a token toward the Authority Plane that reads only its
/// own identity; a suspension ends its tokens for good; and it goes with its identity.
#[test]
fn the_authority_commands_manage_a_workload_whose_token_the_host_verifies_until_revoked() {
    let dir = scratch("commands");
    let (ca, certificate, key) = pki(&dir);
    let served = serve(&dir, &certificate, &key, true);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    // The Data Plane the tokens are asked for: the audience its listener answers as.
    let audiences =
        [permguard_core::identifier::PermguardId::parse(DATA_PLANE).expect("an identifier")];
    fn on<'a>(
        peer: &'a permguard_core::PeerIdentity,
        token: Option<&'a str>,
        audiences: &'a [permguard_core::identifier::PermguardId],
    ) -> Presented<'a> {
        Presented::new(Some(peer), token).on(ListenerProfile::Credential, audiences)
    }
    let verifier = TokenAuthenticator {
        dpop: std::sync::Arc::new(permguard_host::authz::dpop::Replica::new(
            Default::default(),
            permguard_core::Metrics::none(),
            0,
        )),
        trust: Arc::clone(&served.trust) as Arc<dyn Trust>,
        inner: Arc::new(PrincipalMapper::empty()),
        time: Arc::new(permguard_host::time::TimeGuard::system(
            Duration::from_secs(30),
        )),
    };

    // The Authority Plane is reached over https alone.
    let scheme = "https";
    let endpoint = format!("{scheme}://localhost:{}", served.address.port());
    let as_admin = |args: &[&str]| {
        answered(&as_holder(
            &dir,
            &endpoint,
            &ca,
            &served.administrator,
            args,
        ))
    };
    let name = format!("billing-{scheme}");
    let identifier = workload(&name);

    // An identity and the catalogue, over this transport (Manage identities and permissions):
    // one made, given a permission, read, explained and removed, every change answering its
    // revision and revocations.
    let orders =
        format!("{AUTHORITY_PLANE_ROOT}/identity-pool/default/application/orders-{scheme}");
    let dataplanes = format!("{AUTHORITY_PLANE_ROOT}/data-plane/");
    let zone_permission = "evaluator@plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
    let created = as_admin(&[
        "authority",
        "identities",
        "create",
        "orders",
        "--type",
        "administration",
        "--source",
        OPERATORS,
        "--subject",
        &orders,
    ]);
    assert_eq!(created["answer"]["state"], "committed", "{created}");
    assert_eq!(
        created["identity"]["identifier"],
        orders.as_str(),
        "{created}"
    );
    let attached = as_admin(&[
        "authority",
        "identities",
        "permissions",
        "attach",
        "orders",
        "--resource",
        &dataplanes,
        "--permission",
        zone_permission,
    ]);
    assert_eq!(attached["answer"]["state"], "committed", "{attached}");
    assert_eq!(
        attached["assignments"][0]["assignment"], zone_permission,
        "{attached}"
    );
    let got = as_admin(&["authority", "identities", "get", "orders"]);
    assert_eq!(
        got["permissions"][0]["assignments"][0]["assignment"], zone_permission,
        "{got}"
    );
    let explained = as_admin(&[
        "authority",
        "identities",
        "explain",
        "orders",
        "--resource",
        &format!("{AUTHORITY_PLANE_ROOT}/data-plane/billing-dp-01"),
    ]);
    assert_eq!(explained["destination"], dataplanes.as_str(), "{explained}");
    let catalogue = as_admin(&["authority", "permissions", "list"]);
    assert!(
        catalogue.as_array().is_some_and(|listed| listed.len() > 10),
        "{catalogue}"
    );
    let removed = as_admin(&["authority", "identities", "delete", "orders"]);
    assert_eq!(removed["changes"][0]["action"], "removed", "{removed}");
    let unknown = as_holder(
        &dir,
        &endpoint,
        &ca,
        &served.administrator,
        &["authority", "permissions", "get", "root"],
    );
    assert_eq!(
        refusal(&unknown)["code"],
        "permission_unknown",
        "{unknown:?}"
    );

    // The workload: its identity made with no credential, its permissions attached.
    let created = as_admin(&[
        "authority",
        "identities",
        "create",
        &name,
        "--type",
        "administration",
        "--source",
        OPERATORS,
        "--subject",
        &identifier,
    ]);
    assert_eq!(created["identity"]["name"], name.as_str(), "{created}");
    assert_eq!(
        created["identity"]["identifier"],
        identifier.as_str(),
        "{created}"
    );
    assert_eq!(created["answer"]["state"], "committed", "{created}");
    assert_eq!(created["answer"]["propagation"], "bounded", "{created}");
    for (resource, permission) in [
        (AUTHORITY_PLANE, "auditor@plane/authority"),
        (dataplanes.as_str(), "evaluator@plane/data/*"),
    ] {
        as_admin(&[
            "authority",
            "identities",
            "permissions",
            "attach",
            &name,
            "--resource",
            resource,
            "--permission",
            permission,
        ]);
    }
    let admin = as_admin(&["authority", "identities", "get", "admin"]);
    assert_eq!(admin["name"], "admin", "{admin}");
    // Its certificate: the operators' CA's, which Permguard never sees the key of.
    let holder = served.operators.issue(&dir, &identifier, &name);
    let as_workload = |args: &[&str]| as_holder(&dir, &endpoint, &ca, &holder, args);
    let peer = holder.peer();

    // The workload obtains its token for a Data Plane, bound to its certificate, and the Host
    // verifies it with that certificate within what its permissions give there.
    let token_file = dir.join(format!("{name}.jwt"));
    answered(&as_workload(&[
        "authority",
        "token",
        "--resource",
        DATA_PLANE,
        "--out",
        token_file.to_str().expect("a UTF-8 path"),
    ]));
    let token = std::fs::read_to_string(&token_file).expect("the token is written");
    let Actor::Authenticated(context) = verifier
        .authenticate(&on(&peer, Some(token.trim()), &audiences))
        .expect("the Host verifies the token")
    else {
        panic!("{scheme}: authenticated");
    };
    assert_eq!(context.authorization_principal().to_string(), identifier);
    let grant = context.token().expect("a token's bearer");
    assert!(grant.permits(
        "decision.evaluate",
        &Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Platform,
            permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
            permguard_core::identifier::LedgerId::from_bytes([0x0b; 16])
        )
    ));
    assert!(!grant.permits("catalog.read", &Resource::plane("control")));
    // The same identifier in a certificate of another CA: one the Authority Plane holds as the
    // source `acme-ca`, which the workload's identity does not admit.
    let acme = Ca::new("acme-ca");
    let acme_file = authority_yaml(&dir, "acme-ca", &acme.write(&dir, "acme-ca"));
    as_admin(&[
        "authority",
        "identity-sources",
        "create",
        "--file",
        acme_file.to_str().expect("a UTF-8 path"),
        "--type",
        "administration",
    ]);
    let elsewhere = acme.issue(&dir, &identifier, "elsewhere");
    assert!(
        verifier
            .authenticate(&on(&elsewhere.peer(), Some(token.trim()), &audiences))
            .is_err(),
        "{scheme}: a token bound to a certificate is refused beside another"
    );

    // Its permissions give it no administration: the listing is refused, naming who, what and
    // where, and a denial has no class.
    let listed = as_admin(&["authority", "identities", "list"]);
    assert!(listed.to_string().contains(&identifier), "{listed}");
    let denied = refusal(&as_workload(&["authority", "identities", "list"]));
    assert_eq!(denied["code"], "forbidden", "{denied}");
    assert!(denied.get("class").is_none(), "{denied}");
    assert_eq!(
        denied["message"],
        format!(
            "the token of `{identifier}` carries no scope for `identities.read` on the resource \
             asked"
        ),
        "{denied}"
    );

    // A certificate of a source its identity does not admit is refused `invalid_client`, naming no
    // source and every cause it covers (SEC-053); refused past the budget a minute gives, each
    // stays `invalid_client`, and the certificate its source vouches for obtains its token after
    // them (BUG-0334).
    let unaccepted = refusal(&as_holder(
        &dir,
        &endpoint,
        &ca,
        &elsewhere,
        &["authority", "whoami"],
    ));
    assert_eq!(unaccepted["code"], "invalid_client", "{unaccepted}");
    assert_eq!(
        unaccepted["message"],
        format!(
            "the Authority Plane did not accept the credential of {identifier}: the certificate \
             chains to no active Identity Source its identity admits, is outside its dates, or is \
             revoked"
        ),
        "{unaccepted}"
    );
    for attempt in 0..61 {
        let refused = refusal(&as_holder(
            &dir,
            &endpoint,
            &ca,
            &elsewhere,
            &["authority", "whoami"],
        ));
        assert_eq!(
            refused["code"], "invalid_client",
            "{scheme}: attempt {attempt}: {refused}"
        );
    }

    // `whoami` names the token in use, never shows it.
    let whoami = || answered(&as_workload(&["authority", "whoami"]));
    let kept = whoami();
    assert_eq!(kept["subject"], identifier.as_str(), "{kept}");
    assert_eq!(kept["tenant"]["id"], "platform", "{kept}");
    assert_eq!(kept["tenant"]["type"], "administration", "{kept}");
    assert_eq!(kept["client_id"], identifier.as_str(), "{kept}");
    assert_eq!(kept["identity_source"]["name"], OPERATORS, "{kept}");
    assert_eq!(
        kept["identity_source"]["method"], "tls_client_auth",
        "{kept}"
    );
    assert_eq!(kept["resource"], AUTHORITY_PLANE, "{kept}");
    assert_eq!(kept["token_from"], "client", "{kept}");
    assert_eq!(
        kept["authorization_details"][0]["selector"], "plane/authority",
        "{kept}"
    );
    // From its own identity, read without `identities.read`: the permissions that give those
    // elements.
    assert_eq!(kept["identity"], identifier.as_str(), "{kept}");
    assert_eq!(kept["permissions"][0], "auditor@plane/authority", "{kept}");
    assert!(
        kept["expires_in"].as_u64().is_some_and(|left| left > 60),
        "{kept}"
    );
    let kept_in = PathBuf::from(kept["kept_in"].as_str().expect("where it is kept"));
    assert!(kept_in.is_file(), "{scheme}: {kept}");
    // Beside the configuration file the command reads, `PERMGUARD_CONFIG` here, not under the
    // home directory's own (BUG-0338).
    assert_eq!(
        kept_in.parent(),
        Some(dir.join("tokens").as_path()),
        "{kept}"
    );
    assert!(
        !dir.join(".permguard").join("cli").join("tokens").exists(),
        "{scheme}"
    );
    let kept_jti = kept["jti"].as_str().expect("a jti").to_owned();

    // `req1-iam-community.md` CLI (`authority whoami`): `--resource` asks the token toward that
    // destination and prints its subject, tenant, source, destination, elements and operations,
    // and, from its own identity, the permissions that give them; a token toward one destination
    // is kept apart from the Authority Plane's.
    let toward = answered(&as_workload(&[
        "authority",
        "whoami",
        "--resource",
        DATA_PLANE,
    ]));
    assert_eq!(toward["subject"], identifier.as_str(), "{toward}");
    assert_eq!(toward["tenant"]["type"], "administration", "{toward}");
    assert_eq!(toward["resource"], DATA_PLANE, "{toward}");
    assert_eq!(
        toward["authorization_details"],
        serde_json::json!([{
            "type": "https://permguard.com/authorization-details/scope",
            "selector": "plane/data/*",
            "actions": ["decision.evaluate"],
        }]),
        "{toward}"
    );
    assert_eq!(
        toward["operations"],
        serde_json::json!(["decision.evaluate"]),
        "{toward}"
    );
    assert_eq!(
        toward["permissions"],
        serde_json::json!(["evaluator@plane/data/*"]),
        "{toward}"
    );
    assert_ne!(toward["kept_in"], kept["kept_in"], "{toward}");
    let mut terminal = vec![
        "--platform-endpoint",
        &endpoint,
        "--tls-ca-file",
        &ca,
        "--credential-cert",
        holder.certificate(),
        "--credential-key",
        holder.key(),
        "authority",
        "whoami",
        "--resource",
        DATA_PLANE,
    ];
    let printed = cli(&dir, &terminal);
    let printed = String::from_utf8_lossy(&printed.stdout).into_owned();
    for line in [
        format!("sub:         {identifier}"),
        "tenant:      platform, type administration".to_owned(),
        format!("source:      {OPERATORS}, tls_client_auth"),
        format!("resource:    {DATA_PLANE}"),
        "permissions: evaluator@plane/data/*".to_owned(),
        "operations:  decision.evaluate".to_owned(),
    ] {
        assert!(printed.contains(&line), "{scheme}: `{line}` in {printed}");
    }
    terminal.truncate(terminal.len() - 2);
    let printed = cli(&dir, &terminal);
    let printed = String::from_utf8_lossy(&printed.stdout).into_owned();
    assert!(
        printed.contains(&format!("resource:    {AUTHORITY_PLANE}"))
            && printed.contains("permissions: auditor@plane/authority"),
        "{scheme}: {printed}"
    );

    // Its own bearer revokes it, without `tokens.revoke`, and it is kept no more.
    let revoked = answered(&as_workload(&["authority", "token", "revoke"]));
    assert_eq!(revoked["token"]["jti"], kept_jti.as_str(), "{revoked}");
    assert_eq!(revoked["token"]["status"], "invalid", "{revoked}");
    assert_eq!(revoked["answer"]["tokens_revoked"], 1, "{revoked}");
    assert!(!kept_in.exists(), "{scheme}: a revoked token is not kept");

    // The next command obtains another; forgetting drops it, once.
    let renewed = whoami();
    assert_ne!(renewed["jti"], kept_jti.as_str(), "{renewed}");
    // Another token's `jti` stays `tokens.revoke`'s: refused, and nothing about that token
    // is told (BUG-0333 AC4). The kept token asks, so no token is obtained.
    let other = jti_of(token.trim());
    let foreign = as_workload(&["authority", "tokens", "revoke", &other]);
    assert!(!foreign.status.success(), "{scheme}: {foreign:?}");
    let foreign_said = String::from_utf8_lossy(&foreign.stderr).into_owned();
    assert!(
        foreign_said.contains("forbidden"),
        "{scheme}: {foreign_said}"
    );
    assert!(!foreign_said.contains(&other), "{scheme}: {foreign_said}");
    for forgotten in [true, false] {
        let output = answered(&as_workload(&["authority", "token", "forget"]));
        assert_eq!(output["forgotten"], forgotten, "{output}");
    }
    let nothing = answered(&as_workload(&["authority", "token", "revoke"]));
    assert!(nothing["revoked"].is_null(), "{nothing}");

    // A kept token revoked elsewhere is refused, the refusal drops it, and the call is sent
    // once more with a new token (D-WP41-3): what answers is that token's permissions, which give
    // this workload no `identities.read`.
    let again = whoami();
    let again_jti = again["jti"].as_str().expect("a jti").to_owned();
    as_admin(&["authority", "tokens", "revoke", &again_jti]);
    let refused = refusal(&as_workload(&["authority", "identities", "list"]));
    assert_eq!(refused["code"], "forbidden", "{refused}");
    assert!(kept_in.exists(), "{scheme}: the new token is kept");
    let renewed = whoami();
    let renewed_jti = renewed["jti"].as_str().expect("a jti").to_owned();
    assert_ne!(renewed_jti, again_jti);

    // The token the CLI keeps revoked by a change elsewhere: the next command meets `the
    // access token is not valid`, drops it, asks a new one once, and succeeds (D-WP41-3).
    as_admin(&["authority", "tokens", "revoke", &renewed_jti]);
    let succeeded = whoami();
    assert_ne!(succeeded["jti"], renewed_jti.as_str(), "{succeeded}");

    // Listed by its identity, never shown; revoked by its `jti`, and the Host refuses it.
    // Seven: the one written to the file, the one the refused call obtained and its own bearer
    // revoked, the one `whoami --resource` asked toward the Data Plane, the one forgotten,
    // the one revoked elsewhere, the one the refused call obtained again, revoked in turn, and
    // the one `whoami` obtained once it was refused.
    let listed = as_admin(&["authority", "tokens", "list", "--identity", &name]);
    let tokens = listed.as_array().expect("a list of tokens");
    assert_eq!(tokens.len(), 7, "{listed}");
    let jti = jti_of(token.trim());
    assert!(
        tokens.iter().any(|listed| listed["jti"] == jti.as_str()),
        "{listed}"
    );
    as_admin(&["authority", "tokens", "revoke", &jti]);
    assert!(
        verifier
            .authenticate(&on(&peer, Some(token.trim()), &audiences))
            .is_err(),
        "{scheme}: a revoked token is refused at once on this Host"
    );
    let invalid = as_admin(&["authority", "tokens", "list", "--status", "invalid"]);
    assert!(invalid.to_string().contains(&jti), "{invalid}");

    let obtain = |tag: &str| {
        let file = dir.join(format!("{name}-{tag}.jwt"));
        answered(&as_workload(&[
            "authority",
            "token",
            "--resource",
            DATA_PLANE,
            "--out",
            file.to_str().expect("a UTF-8 path"),
        ]));
        std::fs::read_to_string(&file)
            .expect("the token is written")
            .trim()
            .to_owned()
    };
    let verifies = |token: &str| {
        verifier
            .authenticate(&on(&peer, Some(token), &audiences))
            .is_ok()
    };

    // A suspension's tokens end for good: resuming obtains new ones and never brings the
    // old back (BUG-0340).
    let before = obtain("before-suspension");
    assert!(verifies(&before), "{scheme}");
    as_admin(&["authority", "identities", "suspend", &name]);
    assert!(!verifies(&before), "{scheme}: suspended");
    as_admin(&["authority", "identities", "resume", &name]);
    assert!(
        !verifies(&before),
        "{scheme}: still refused after the resume"
    );
    assert!(
        verifies(&obtain("after-resume")),
        "{scheme}: a new token serves"
    );

    // The workload goes with its identity, and its certificate obtains nothing more.
    as_admin(&["authority", "identities", "delete", &name]);
    let gone = as_holder(
        &dir,
        &endpoint,
        &ca,
        &served.administrator,
        &["authority", "identities", "get", &name],
    );
    assert_eq!(refusal(&gone)["code"], "not_found", "{gone:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `authority identities` over REST (Manage identities and permissions): a removal that widens is
/// refused `assignment_widening` naming what would apply, passes with `--allow-widen`; a moved
/// Data Plane gets its new Control Plane only through `--barrier`; and the identities exported are
/// applied back, with `--dry-run` applying nothing, `--prune` removing what the file lacks, and an
/// export moved on refused.
#[test]
fn the_identities_commands_widen_cross_a_barrier_export_and_apply() {
    let dir = scratch("identities");
    let (ca, certificate, key) = pki(&dir);
    let served = serve(&dir, &certificate, &key, true);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let zone = "0198f2aa-0000-7000-8000-000000000010";
    let dataplanes = format!("{AUTHORITY_PLANE_ROOT}/data-plane/");
    let billing = format!("{AUTHORITY_PLANE_ROOT}/control-plane/billing");
    let payments = format!("{AUTHORITY_PLANE_ROOT}/control-plane/payments");
    let applications = format!("{AUTHORITY_PLANE_ROOT}/identity-pool/default/application/");
    let native = "evaluator@plane/data/tenant/platform/profile/native/*";
    let member =
        format!("data-plane-member@plane/control/tenant/platform/profile/native/zone/{zone}/*");
    let platform_source =
        format!("{AUTHORITY_PLANE_ROOT}/identity-pool/default/identity-source/{OPERATORS}");
    // The Authority Plane is reached over https alone.
    let scheme = "https";
    let endpoint = format!("{scheme}://localhost:{}", served.address.port());
    let run = |args: &[&str]| as_holder(&dir, &endpoint, &ca, &served.administrator, args);
    let ok = |args: &[&str]| answered(&run(args));
    let refused = |args: &[&str]| {
        let output = run(args);
        assert!(!output.status.success(), "{scheme} {args:?}: {output:?}");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let attach = |name: &str, resource: &str, permission: &str| {
        ok(&[
            "authority",
            "identities",
            "permissions",
            "attach",
            name,
            "--resource",
            resource,
            "--permission",
            permission,
        ])
    };

    // Widening: every application of the tenant reads billing's ledgers, invoices did not.
    let invoices = format!("{applications}invoices-{scheme}");
    ok(&[
        "authority",
        "identities",
        "create",
        "applications",
        "--type",
        "application",
        "--source",
        &platform_source,
        "--identifier",
        &applications,
    ]);
    attach("applications", &dataplanes, native);
    attach(
        "applications",
        &billing,
        "ledger-reader@plane/control/tenant/platform/profile/native/*",
    );
    ok(&[
        "authority",
        "identities",
        "create",
        "invoices",
        "--type",
        "application",
        "--source",
        &platform_source,
        "--subject",
        &invoices,
    ]);
    attach("invoices", &dataplanes, native);
    let delete = ["authority", "identities", "delete", "invoices"];
    let widening = refused(&delete);
    assert!(
        widening.contains("assignment_widening"),
        "{scheme}: {widening}"
    );
    assert!(widening.contains(&billing), "{scheme}: {widening}");
    let mut widen = delete.to_vec();
    widen.push("--allow-widen");
    let widened = ok(&widen);
    let toward_billing = widened["changes"]
        .as_array()
        .expect("changes")
        .iter()
        .find(|change| change["resource"] == billing.as_str())
        .unwrap_or_else(|| panic!("{scheme}: billing, before and after: {widened}"))
        .clone();
    assert_eq!(
        toward_billing["replaced_by"],
        applications.as_str(),
        "{widened}"
    );

    // A Data Plane moved: its new Control Plane only through a barrier that holds.
    let dp = format!("{AUTHORITY_PLANE_ROOT}/data-plane/billing-dp-{scheme}");
    let dp_name = format!("billing-dp-{scheme}");
    ok(&[
        "authority",
        "identities",
        "create",
        &dp_name,
        "--source",
        OPERATORS,
        "--subject",
        &dp,
    ]);
    attach(&dp_name, &billing, &member);
    ok(&[
        "authority",
        "identities",
        "permissions",
        "detach",
        &dp_name,
        "--resource",
        &billing,
    ]);
    let to_payments = [
        "authority",
        "identities",
        "permissions",
        "attach",
        &dp_name,
        "--resource",
        &payments,
        "--permission",
        &member,
    ];
    let unmet = refused(&to_payments);
    assert!(unmet.contains("barrier_unmet"), "{scheme}: {unmet}");
    let mut early = to_payments.to_vec();
    early.extend(["--barrier", "expired", "--expire-after", "600"]);
    let early = refused(&early);
    assert!(early.contains("barrier_unmet"), "{scheme}: {early}");
    let mut stopped = to_payments.to_vec();
    stopped.extend(["--barrier", "stopped"]);
    let moved = ok(&stopped);
    assert_eq!(moved["answer"]["state"], "committed", "{moved}");

    // One assignment detached by its id: the one the move attached.
    let listed = ok(&["authority", "identities", "permissions", "list", &dp_name]);
    let id = listed["permissions"][0]["assignments"][0]["id"]
        .as_str()
        .expect("the assignment's id")
        .to_owned();
    let detached = ok(&[
        "authority",
        "identities",
        "permissions",
        "detach",
        &dp_name,
        &id,
    ]);
    assert_eq!(detached["answer"]["state"], "committed", "{detached}");
    let listed = ok(&["authority", "identities", "permissions", "list", &dp_name]);
    assert!(
        listed["permissions"].as_array().is_some_and(Vec::is_empty),
        "{listed}"
    );
    ok(&stopped);

    // Exported, applied back: a dry run applies nothing, `--prune` removes what the file lacks.
    let file = dir.join(format!("identities-{scheme}.yaml"));
    let exported = ok(&[
        "authority",
        "identities",
        "export",
        "--out",
        file.to_str().expect("a UTF-8 path"),
    ]);
    assert!(
        exported["identities"]
            .as_u64()
            .is_some_and(|identities| identities > 1),
        "{exported}"
    );
    let text = std::fs::read_to_string(&file).expect("the export is written");
    assert!(text.contains("version: 1"), "{text}");
    let dry = ok(&[
        "authority",
        "identities",
        "apply",
        "--file",
        file.to_str().expect("a UTF-8 path"),
        "--prune",
        "--dry-run",
    ]);
    assert_eq!(dry["answer"]["state"], "dry_run", "{dry}");
    assert!(
        dry["changes"].as_array().is_some_and(Vec::is_empty),
        "{dry}"
    );
    let mut document: serde_json::Value =
        serde_norway::from_str(&text).expect("the export reads back");
    document["identities"]
        .as_array_mut()
        .expect("identities")
        .retain(|identity| identity["identifier"] != dp.as_str());
    let pruned_file = dir.join(format!("identities-{scheme}-pruned.yaml"));
    std::fs::write(
        &pruned_file,
        serde_norway::to_string(&document).expect("YAML"),
    )
    .expect("written");
    let pruned = ok(&[
        "authority",
        "identities",
        "apply",
        "--file",
        pruned_file.to_str().expect("a UTF-8 path"),
        "--prune",
    ]);
    assert!(
        pruned["changes"].as_array().is_some_and(|changes| {
            !changes.is_empty()
                && changes.iter().all(|change| {
                    change["identifier"] == dp.as_str() && change["action"] == "removed"
                })
        }),
        "{scheme}: {pruned}"
    );
    let gone = refused(&["authority", "identities", "get", &dp_name]);
    assert!(gone.contains("not_found"), "{scheme}: {gone}");
    let moved_on = refused(&[
        "authority",
        "identities",
        "apply",
        "--file",
        file.to_str().expect("a UTF-8 path"),
    ]);
    assert!(
        moved_on.contains("revision_conflict"),
        "{scheme}: {moved_on}"
    );
    // A file of another tenant is refused before anything is sent.
    let other = refused(&[
        "authority",
        "identities",
        "apply",
        "--file",
        file.to_str().expect("a UTF-8 path"),
        "--tenant",
        "2000000000000077",
    ]);
    assert!(
        other.contains("holds the identities of `platform`, not of `2000000000000077`"),
        "{other}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The bootstrap bundle under `dir`, named `<file>.yaml`: the `x509` source `localhost-ca` whose
/// CA is `ca`, and the person `name` of `identifier` it proves, given `authority-admin` toward the
/// Authority Plane.
fn bundle(dir: &Path, file: &str, ca: &Path, name: &str, identifier: &str) -> PathBuf {
    let path = dir.join(format!("{file}.yaml"));
    let pem = serde_json::to_string(&std::fs::read_to_string(ca).expect("the CA reads"))
        .expect("a JSON string");
    std::fs::write(
        &path,
        format!(
            "version: 1\ntenant: platform\nidentity_sources:\n  - name: localhost-ca\n    \
             type: administration\n    kind: x509\n    anchor: {{ pem: {pem} }}\nidentities:\n  - name: {name}\n    \
             type: administration\n    identifier: {identifier}\n    subject: {identifier}\n    sources: [ localhost-ca ]\n    \
             permissions:\n      - resource: {AUTHORITY_PLANE}\n        assignments: [ \
             \"authority-admin@plane/authority\" ]\n"
        ),
    )
    .expect("written");
    path
}

/// `authority bootstrap --volume --file`, offline (Manage identities and permissions,
/// `bootstrap`; SEC-061): the bootstrap bundle, its first administrator and the Identity Source
/// that proves him, applied inside the Authority Plane's own namespace read from its credential,
/// never another trust domain's identifier nor a workload as its administrator, and never a
/// retired source.
#[test]
fn bootstrap_applies_the_bundle_offline_inside_its_namespace() {
    use permguard_authority_plane::identity_sources::local::LocalSources;
    use permguard_authority_plane::identity_sources::{IdentitySource, SourceRef, SourceState};
    use permguard_authority_plane::ports::{IdentitySourceRegistry as _, IdentitySourcesChange};
    use permguard_authority_plane::state::Table as _;

    let dir = scratch("bootstrap");
    let root = dir.join("volume");
    let open_state = || {
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        // Laid out at version 1, as the Authority Plane's first start lays it out.
        permguard_host_core::storage::layout::Layout::open(
            &volume,
            permguard_authority_plane::layout::SUBSYSTEM,
        )
        .and_then(|layout| layout.declare(permguard_authority_plane::layout::VERSION, 1))
        .expect("laid out");
        let plane = permguard_host::spaces::state_dir(&root, &authority_space(&volume))
            .expect("the Authority Plane's directory");
        let options =
            volume.journal_options(permguard_host_core::storage::journal::Options::default());
        (volume, plane, options)
    };
    // The Host the Authority Plane runs on, whose records the bootstrap writes.
    let (host_id, volume_id) = {
        let (volume, _, _) = open_state();
        let identity = permguard_host::identity::Identity::provision(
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
        .expect("provisioned");
        (identity.host_id(), volume.id())
    };
    // The credential provisioning left on the volume names the Authority Plane.
    let (certificate, _) = credential(&dir);
    let development = root.join(permguard_host::credential::AUTHORITY_PLANE.development.0);
    std::fs::create_dir_all(development.parent().expect("a directory")).expect("created");
    std::fs::copy(&certificate, &development).expect("copied");
    let (ca, _, _) = pki(&dir);
    let bootstrap = |file: &Path| {
        cli(
            &dir,
            &[
                "-o",
                "json",
                "authority",
                "bootstrap",
                "--file",
                file.to_str().expect("a UTF-8 path"),
                "--volume",
                root.to_str().expect("a UTF-8 path"),
            ],
        )
    };
    let mario = format!("{AUTHORITY_PLANE_ROOT}/identity-pool/default/identity/mario");
    let elsewhere = bootstrap(&bundle(
        &dir,
        "elsewhere",
        &ca,
        "mario",
        "permguard://pluto.com/global/local/platform/identity-pool/default/identity/mario",
    ));
    assert_eq!(elsewhere.status.code(), Some(64), "{elsewhere:?}");
    assert!(
        String::from_utf8_lossy(&elsewhere.stderr).contains("subject_outside_source"),
        "{elsewhere:?}"
    );
    let ops = bootstrap(&bundle(&dir, "workload", &ca, "ops", &workload("ops")));
    assert_eq!(ops.status.code(), Some(64), "{ops:?}");
    assert!(
        String::from_utf8_lossy(&ops.stderr).contains("invalid_argument"),
        "{ops:?}"
    );
    let mario_bundle = bundle(&dir, "mario", &ca, "mario", &mario);
    let given = bootstrap(&mario_bundle);
    assert!(given.status.success(), "{given:?}");
    let given: Value = serde_json::from_slice(&given.stdout).expect("JSON");
    assert_eq!(
        given["sources"],
        serde_json::json!(["platform/localhost-ca"]),
        "{given}"
    );
    assert_eq!(given["identities"], serde_json::json!(["mario"]), "{given}");
    // Run again, for a person: what it applied and the revision it left, one line each.
    let again = cli(
        &dir,
        &[
            "authority",
            "bootstrap",
            "--file",
            mario_bundle.to_str().expect("a UTF-8 path"),
            "--volume",
            root.to_str().expect("a UTF-8 path"),
        ],
    );
    assert!(again.status.success(), "{again:?}");
    let again = String::from_utf8_lossy(&again.stdout).into_owned();
    let revision = again
        .strip_prefix("sources:     platform/localhost-ca\nidentities:  mario\nrevision:    ")
        .and_then(|rest| rest.strip_suffix('\n'))
        .and_then(|revision| revision.parse::<u64>().ok())
        .unwrap_or_else(|| panic!("the bootstrap's lines: {again}"));
    assert!(
        revision >= given["revision"].as_u64().expect("a revision"),
        "{again}"
    );
    // Its security records are the Host's, stamped with its `host_id`, so the Audit Plane takes
    // them in the trails the Host ships, never the volume's id in its place.
    let mut trails = Vec::new();
    let mut walk = vec![root.join("spaces")];
    while let Some(at) = walk.pop() {
        for entry in std::fs::read_dir(&at).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                walk.push(path);
            } else if path
                .extension()
                .is_some_and(|extension| extension == "cborseq")
                && path
                    .components()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|pair| pair[0].as_os_str() == "audit" && pair[1].as_os_str() == "trails")
            {
                trails.push(std::fs::read(&path).expect("a trail's day"));
            }
        }
    }
    let holds = |bytes: &[u8], id: &[u8; 16]| bytes.windows(id.len()).any(|window| window == id);
    assert!(!trails.is_empty(), "the bootstrap wrote no security record");
    for day in &trails {
        assert!(
            holds(day, host_id.as_bytes()),
            "a record names no host_id {host_id:02x?}"
        );
        assert!(
            !holds(day, &volume_id),
            "a record names the volume {volume_id:02x?}"
        );
    }

    // What it wrote is the Authority Plane's state; a retired source is never set again.
    let (volume, plane, options) = open_state();
    let (identities, _) = permguard_authority_plane::state::files::FileTable::<
        permguard_authority_plane::identities::Identity,
    >::of_tenants(
        &plane,
        permguard_authority_plane::identities::STORE,
        options,
    )
    .expect("the identities open");
    let held = identities
        .get("platform/mario")
        .expect("read")
        .expect("mario's identity");
    assert_eq!(held.identifier.to_string(), mario);
    assert_eq!(held.subject.as_deref(), Some(mario.as_str()));
    assert_eq!(
        held.sources
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["platform/localhost-ca"]
    );
    assert_eq!(
        held.assignments
            .iter()
            .map(|assignment| (
                assignment.resource.to_string(),
                format!("{}@{}", assignment.permission, assignment.selector)
            ))
            .collect::<Vec<_>>(),
        [(
            AUTHORITY_PLANE.to_owned(),
            "authority-admin@plane/authority".to_owned()
        )]
    );
    let (table, _) =
        permguard_authority_plane::state::files::FileTable::<IdentitySource>::of_tenants(
            &plane,
            permguard_authority_plane::identity_sources::STORE,
            options,
        )
        .expect("the Identity Sources open");
    let sources = LocalSources::new(table);
    let held = sources
        .get(&SourceRef {
            tenant: permguard_core::identifier::Tenant::Platform,
            name: "localhost-ca".to_owned(),
        })
        .expect("read")
        .expect("the source set");
    assert_eq!(held.state, SourceState::Active);
    sources
        .change(
            None,
            IdentitySourcesChange {
                written: vec![IdentitySource {
                    state: SourceState::Retired,
                    ..held
                }],
                removed: Vec::new(),
            },
            "test",
            permguard_core::time::unix_now(),
        )
        .expect("retired");
    drop((identities, sources, volume));
    let retired = bootstrap(&mario_bundle);
    assert!(!retired.status.success(), "{retired:?}");
    assert!(
        String::from_utf8_lossy(&retired.stderr).contains("retired"),
        "{retired:?}"
    );
    // A file that is no bundle is refused before the volume is touched.
    let wrong = dir.join("wrong.yaml");
    std::fs::write(&wrong, "version: 1\ntenant: administration\nzones: []\n").expect("written");
    let refused = bootstrap(&wrong);
    assert_eq!(refused.status.code(), Some(64), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("wrong.yaml"),
        "{refused:?}"
    );
}

/// `authority bootstrap --volume --server-config`, as the chart's notes run it (Manage identities
/// and permissions, `bootstrap`; The infrastructure's sources, The trust root): the Authority
/// Plane's credential is the one its configuration names, not one provisioning left on the
/// volume, so its identifier is read from that credential, and `platform.anchor` from that
/// configuration, which the source `anchor` must hold exactly; `--volume` alone names no
/// identifier.
#[test]
fn bootstrap_on_a_volume_reads_the_configured_credential_and_platform_anchor() {
    let dir = scratch("bootstrap-configured");
    let root = dir.join("volume");
    {
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        permguard_host_core::storage::layout::Layout::open(
            &volume,
            permguard_authority_plane::layout::SUBSYSTEM,
        )
        .and_then(|layout| layout.declare(permguard_authority_plane::layout::VERSION, 1))
        .expect("laid out");
        permguard_host::spaces::state_dir(&root, &authority_space(&volume))
            .expect("the Authority Plane's directory");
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
        .expect("provisioned");
    }
    // The platform's anchor, and the Authority Plane's credential it signed, mounted beside the
    // configuration as the chart mounts them; the people's authority is another CA.
    let platform = dir.join("platform");
    let other = dir.join("other");
    for folder in [&platform, &other] {
        std::fs::create_dir_all(folder).expect("a folder");
    }
    let (anchor, certificate, key) = pki(&platform);
    let (another, _, _) = pki(&other);
    let (people, _, _) = pki(&dir);
    let config = dir.join("server.yml");
    std::fs::write(
        &config,
        format!(
            "development_mode: true\nassurance:\n  profile: development\nworking_dir: {}\n\
             authorityPlane:\n  credential:\n    cert: {}\n    key: {}\nplatform:\n  anchor: {}\n  \
             identifier: {AUTHORITY_PLANE_ROOT}/platform-plane\n  url: https://localhost:11443\n",
            root.display(),
            certificate.display(),
            key.display(),
            anchor.display()
        ),
    )
    .expect("written");
    let pem = |ca: &Path| {
        serde_json::to_string(&std::fs::read_to_string(ca).expect("the CA reads"))
            .expect("a JSON string")
    };
    let mario = format!("{AUTHORITY_PLANE_ROOT}/identity-pool/default/identity/mario");
    // The bundle of the chart's trust root: `anchor`, holding `ca`, beside the people's source.
    let bundle = |file: &str, ca: &Path| {
        let path = dir.join(format!("{file}.yaml"));
        std::fs::write(
            &path,
            format!(
                "version: 1\ntenant: platform\nidentity_sources:\n  - name: anchor\n    \
                 type: administration\n    kind: x509\n    anchor: {{ pem: {} }}\n  - name: \
                 localhost-ca\n    type: administration\n    kind: x509\n    \
                 anchor: {{ pem: {} }}\nidentities:\n  - name: mario\n    type: administration\n    \
                 identifier: {mario}\n    \
                 subject: {mario}\n    sources: [ localhost-ca ]\n    permissions:\n      - \
                 resource: {AUTHORITY_PLANE}\n        assignments: [ \
                 \"authority-admin@plane/authority\" ]\n",
                pem(ca),
                pem(&people)
            ),
        )
        .expect("written");
        path
    };
    let bootstrap = |file: &Path, configured: bool| {
        let mut args = vec![
            "-o",
            "json",
            "authority",
            "bootstrap",
            "--file",
            file.to_str().expect("a UTF-8 path"),
            "--volume",
            root.to_str().expect("a UTF-8 path"),
        ];
        if configured {
            args.extend(["--server-config", config.to_str().expect("a UTF-8 path")]);
        }
        cli(&dir, &args)
    };
    let anchored = bundle("anchored", &anchor);

    let alone = bootstrap(&anchored, false);
    assert_eq!(alone.status.code(), Some(64), "{alone:?}");
    assert!(
        String::from_utf8_lossy(&alone.stderr)
            .contains("the Authority Plane's identifier is read from its credential"),
        "{alone:?}"
    );
    assert!(
        String::from_utf8_lossy(&alone.stderr)
            .contains("name its configuration with --server-config <file>"),
        "{alone:?}"
    );

    let mismatched = bootstrap(&bundle("mismatched", &another), true);
    assert_eq!(mismatched.status.code(), Some(64), "{mismatched:?}");
    assert!(
        String::from_utf8_lossy(&mismatched.stderr).contains("infrastructure_mismatch"),
        "{mismatched:?}"
    );

    let given = bootstrap(&anchored, true);
    assert!(given.status.success(), "{given:?}");
    let given: Value = serde_json::from_slice(&given.stdout).expect("JSON");
    assert_eq!(
        given["sources"],
        serde_json::json!(["platform/anchor", "platform/localhost-ca"]),
        "{given}"
    );
    assert_eq!(given["identities"], serde_json::json!(["mario"]), "{given}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The first administrator of a server on `postgresql-s3` is made in the tables of its Authority
/// Plane: a configuration that leaves the Plane out, or gives it no listener, serves none, and the
/// command is refused as usage before the database, which does not answer here, is asked.
#[test]
fn bootstrap_on_a_backend_needs_a_configuration_that_serves_the_authority_plane() {
    let dir = scratch("bootstrap-unserved");
    let (_, certificate, key) = pki(&dir);
    let config = dir.join("server.yml");
    let bundle = dir.join("bundle.yaml");
    std::fs::write(
        &bundle,
        "version: 1\ntenant: platform\nidentity_sources: []\nidentities: []\n",
    )
    .expect("written");
    let secrets = dir.join("secrets");
    std::fs::create_dir_all(&secrets).expect("the secrets");
    std::fs::write(secrets.join("s3-secret"), b"unused").expect("the secret");
    let bootstrap = |planes: &str, listener: &str| {
        std::fs::write(
            &config,
            format!(
                "development_mode: true\nassurance:\n  profile: development\n\
                 runtime:\n  planes: [{planes}]\n\
                 authorityPlane:\n  credential:\n    cert: {}\n    key: {}\n{listener}\
                 storage:\n  backend: postgresql-s3\n  postgresql:\n    host: 127.0.0.1\n    \
                 port: 1\n    database: permguard\n    user: permguard\n  s3:\n    \
                 endpoint: https://127.0.0.1:1\n    region: eu-west-1\n    bucket: permguard\n    \
                 access_key: AKIA\n    secret_ref: s3-secret\n\
                 operations:\n  secrets:\n    provider: directory\n    directory: {}\n  \
                 keys:\n    custody: file\n    kek_ref: host-kek\n",
                certificate.display(),
                key.display(),
                secrets.display(),
            ),
        )
        .expect("written");
        cli(
            &dir,
            &[
                "authority",
                "bootstrap",
                "--file",
                bundle.to_str().expect("a UTF-8 path"),
                "--server-config",
                config.to_str().expect("a UTF-8 path"),
            ],
        )
    };
    let listener = "  public:\n    http:\n      addr: 127.0.0.1:8443\n";
    for (planes, listener) in [("control", listener), ("authority, control", "")] {
        let refused = bootstrap(planes, listener);
        let said = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(64), "{planes}: {said}");
        assert!(
            said.contains("the Authority Plane, which the configuration does not serve"),
            "{planes}: {said}"
        );
    }
    let asked = bootstrap("authority, control", listener);
    let said = String::from_utf8_lossy(&asked.stderr);
    assert!(
        said.contains("opening the `postgresql-s3` storage backend"),
        "served, it goes to the database: {said}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `acme-ca`, an authority of the operators' certificates, and the certificate it issued to
/// [`MARIO`], its one URI SAN his identifier.
fn acme_ca(dir: &Path) -> (PathBuf, Issued) {
    let acme = Ca::new("acme-ca");
    (acme.write(dir, "acme-ca"), acme.issue(dir, MARIO, "mario"))
}

/// `req1-iam-community.md` Example 3 and CL CLI ("Use `credential.cert`, `credential.key` and
/// `credential.key_ref` as the credential at the token endpoint"): the administrator registers
/// `acme-ca` as an Identity Source and mario's identity proved by it, with no credential made for
/// him; with `--credential-cert` and `--credential-key` alone, the CLI obtains mario's token from
/// the Authority Plane with his certificate, bound to it by `cnf.x5t#S256` on a listener that asks
/// for a certificate, and the call made with it succeeds: `authority whoami` prints the operator,
/// proved by `acme-ca` with `tls_client_auth`, and his permissions, at the Authority Plane the
/// Platform Plane names.
#[test]
fn example_3_a_certificate_obtains_a_token_bound_to_it_and_the_call_succeeds() {
    use base64::Engine as _;
    let dir = scratch("certificate");
    let (ca, certificate, key) = pki(&dir);
    let served = serve(&dir, &certificate, &key, true);
    let (acme, mario) = acme_ca(&dir);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let scheme = "https";
    let endpoint = format!("{scheme}://localhost:{}", served.address.port());

    // Once, as the administrator: the Authority Plane trusts acme-ca for its operators, and mario
    // is an identity it proves.
    let as_admin = |args: &[&str]| {
        answered(&as_holder(
            &dir,
            &endpoint,
            &ca,
            &served.administrator,
            args,
        ))
    };
    let file = authority_yaml(&dir, "acme-ca", &acme);
    let created = as_admin(&[
        "authority",
        "identity-sources",
        "create",
        "--file",
        file.to_str().expect("a UTF-8 path"),
        "--type",
        "administration",
    ]);
    assert_eq!(created["identity_source"]["state"], "active", "{created}");
    let identity = as_admin(&[
        "authority",
        "identities",
        "create",
        "mario",
        "--type",
        "administration",
        "--source",
        "acme-ca",
        "--subject",
        MARIO,
    ]);
    assert_eq!(identity["identity"]["identifier"], MARIO, "{identity}");
    assert!(
        !identity.to_string().contains("BEGIN"),
        "no credential: {identity}"
    );
    as_admin(&[
        "authority",
        "identities",
        "permissions",
        "attach",
        "mario",
        "--resource",
        AUTHORITY_PLANE,
        "--permission",
        "auditor@plane/authority",
    ]);

    let thumbprint = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(ring::digest::digest(&ring::digest::SHA256, &mario.der));
    // The Authority Plane is reached over https alone, where the Platform Plane names it.
    let as_mario = |args: &[&str]| answered(&as_holder(&dir, &endpoint, &ca, &mario, args));
    let file = dir.join(format!("mario-{scheme}.jwt"));
    as_mario(&[
        "authority",
        "token",
        "--out",
        file.to_str().expect("a UTF-8 path"),
    ]);
    let token = std::fs::read_to_string(&file).expect("the token is written");
    let claims = permguard_host_core::token::claims_of(token.trim()).expect("the claims read");
    assert_eq!(claims["sub"], MARIO, "{scheme}: {claims}");
    assert_eq!(claims["aud"], AUTHORITY_PLANE, "{scheme}: {claims}");
    assert_eq!(
        claims["cnf"],
        serde_json::json!({ "x5t#S256": thumbprint }),
        "{scheme}: bound to the certificate it was asked with: {claims}"
    );

    let whoami = as_mario(&["authority", "whoami"]);
    assert_eq!(whoami["subject"], MARIO, "{scheme}: {whoami}");
    assert_eq!(whoami["identity_source"]["name"], "acme-ca", "{whoami}");
    assert_eq!(
        whoami["identity_source"]["method"], "tls_client_auth",
        "{whoami}"
    );
    assert_eq!(whoami["resource"], AUTHORITY_PLANE, "{whoami}");
    assert_eq!(
        whoami["permissions"],
        serde_json::json!(["auditor@plane/authority"]),
        "{scheme}: his permissions, read from his own identity with the bound token: {whoami}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `req1-iam-community.md` CLI (`authority whoami`: the permissions read from the caller's own
/// identity): an identity that cannot be read fails the command, with why, its status the
/// Authority Plane's absence; nothing is printed as if the answer were whole. The Platform Plane
/// answers, naming an Authority Plane that does not.
#[test]
fn whoami_fails_when_its_own_identity_cannot_be_read() {
    use base64::Engine as _;
    let dir = scratch("whoami-unread");
    let encode = |value: serde_json::Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
    };
    let subject = "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing";
    let token = format!(
        "{}.{}.c2lnbmF0dXJl",
        encode(serde_json::json!({ "alg": "EdDSA", "typ": "at+jwt" })),
        encode(serde_json::json!({
            "jti": "j-1",
            "sub": subject,
            "aud": "permguard://cluster.local/global/local-region/platform/authority-plane",
            "iss": ISSUER,
            "exp": 4_000_000_000_u64,
        }))
    );
    let file = dir.join("token");
    std::fs::write(&file, &token).expect("written");
    // The private key of its `cnf.jkt`, given with it.
    let token_key = dir.join("token.key");
    std::fs::write(
        &token_key,
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("a key")
            .serialize_pem(),
    )
    .expect("written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for path in [&file, &token_key] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("0600");
        }
    }
    // An Authority Plane that does not answer: nothing listens on the port, reserved for this test.
    let closed = permguard_conformance::ports::free_port().expect("a free loopback port");
    let (ca, certificate, key) = pki(&dir);
    let platform = serve_platform(&certificate, &key, closed);
    let output = cli(
        &dir,
        &[
            "-o",
            "json",
            "--token-file",
            file.to_str().expect("a UTF-8 path"),
            "--token-key-file",
            token_key.to_str().expect("a UTF-8 path"),
            "--platform-endpoint",
            &format!("https://localhost:{}", platform.port()),
            "--tls-ca-file",
            ca.to_str().expect("a UTF-8 path"),
            "authority",
            "whoami",
        ],
    );
    assert_eq!(output.status.code(), Some(69), "{output:?}");
    assert!(output.stdout.is_empty(), "no partial answer: {output:?}");
    let failure: serde_json::Value =
        serde_json::from_slice(&output.stderr).expect("a JSON failure");
    assert!(
        failure["message"]
            .as_str()
            .unwrap_or_default()
            .contains(&format!("the permissions of {subject}")),
        "{failure}"
    );
}

/// The administrator's token, asked with its certificate by the client library, as a Host's
/// would be: what the library's calls over gRPC carry, bound to that certificate, which the
/// connection shows beside it.
fn admin_token(endpoint: &str, ca: &str, administrator: &Issued) -> String {
    use permguard_client::TlsOptions;
    use permguard_client::authority::TokenAsk;
    use permguard_peer_client::narrate::Silent;
    permguard_client::authority::client(
        endpoint,
        &TlsOptions {
            ca_file: Some(PathBuf::from(ca)),
            cert_file: Some(administrator.certificate.clone()),
            key_file: Some(administrator.key.clone()),
            ..TlsOptions::default()
        },
        Box::new(Silent),
    )
    .expect("the Authority Plane's client")
    .issue_token(&TokenAsk {
        client_id: ADMIN.to_owned(),
        ..TokenAsk::default()
    })
    .unwrap_or_else(|failure| panic!("the administrator's token: {}", failure.detail))
    .access_token
}

/// The client library over `scheme`, `https` for REST and `grpcs` for gRPC, with the
/// administrator's token bound to its certificate.
fn managing(
    scheme: &str,
    served: &Served,
    ca: &str,
) -> Box<dyn permguard_client::authority::Management + Send + Sync> {
    let port = served.address.port();
    let token = admin_token(
        &format!("https://localhost:{port}"),
        ca,
        &served.administrator,
    );
    permguard_client::authority::management(
        &format!("{scheme}://localhost:{port}"),
        &permguard_client::TlsOptions {
            ca_file: Some(PathBuf::from(ca)),
            cert_file: Some(served.administrator.certificate.clone()),
            key_file: Some(served.administrator.key.clone()),
            token: Some(permguard_peer_client::tls::Secret::new(token.into_bytes())),
            ..permguard_client::TlsOptions::default()
        },
        Box::new(permguard_peer_client::narrate::Silent),
    )
    .expect("the Authority Plane's management")
}

/// `req1-iam-community.md` Revocation, Host compromised: the client reads the revocations and
/// revokes a Host over REST and over gRPC, the same calls and the same answers; a key sent again
/// answers what it did, and a second revocation is refused.
#[test]
fn the_client_reads_the_revocations_and_revokes_a_host_over_both_transports() {
    let dir = scratch("client-revocations");
    let (ca, certificate, key) = pki(&dir);
    let served = serve(&dir, &certificate, &key, true);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let transports = ["https", "grpcs"].map(|scheme| managing(scheme, &served, &ca));
    for (at, client) in transports.iter().enumerate() {
        let host = format!("{AUTHORITY_PLANE_ROOT}/host/01a26437-4af8-7cdf-a862-9ef8d58f9ab{at}");
        let asked = format!("revoke-{at}");
        let revoked = client.revoke_host(&asked, &host).expect("revoked");
        assert_eq!(revoked.revocation.revoked, "host");
        assert_eq!(
            revoked.revocation.identifier.as_deref(),
            Some(host.as_str())
        );
        assert_eq!(revoked.answer.state, "committed");
        assert_eq!(
            client.revoke_host(&asked, &host).expect("the same change"),
            revoked
        );
        let again = client
            .revoke_host(&format!("again-{at}"), &host)
            .expect_err("revoked already");
        assert_eq!(again.reason, "conflict", "{again:?}");
        // Either transport reads what either wrote.
        for reading in &transports {
            let listed = reading.revocations(None).expect("listed");
            assert_eq!(listed.revision, revoked.answer.revision);
            assert_eq!(listed.revocations.len(), at + 1);
            assert!(listed.revocations.contains(&revoked.revocation));
            assert_eq!(listed.next_page_token, "");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An `x509` Identity Source file, as `identity-sources create --file` reads it: its name and its
/// anchor `anchor`, a file the CLI reads.
fn authority_yaml(dir: &Path, name: &str, anchor: &Path) -> PathBuf {
    let file = dir.join(format!("{name}.yml"));
    std::fs::write(
        &file,
        format!(
            "name: {name}\nkind: x509\nanchor: {{ file: {} }}\n",
            anchor.display()
        ),
    )
    .expect("written");
    file
}

/// `req1-iam-community.md` Manage identities and permissions, Register the CA as an Identity
/// Source, CLI: every `authority` command prints, for a person, the form the specification writes
/// (the `TENANT … REVISION` tables, the `identity: … revoked:` lines, `identity source … updated;
/// revision …`), and under `-o json` the Authority Plane's answer, read back here to check what the
/// terminal said; an export prints nothing but its file, and a refusal reads as every refusal of
/// the CLI does.
#[test]
fn every_authority_command_prints_its_terminal_form_and_its_answer_as_json() {
    let dir = scratch("terminal");
    let (ca, certificate, key) = pki(&dir);
    let served = serve(&dir, &certificate, &key, true);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let (acme, _) = acme_ca(&dir);
    let endpoint = format!("https://localhost:{}", served.address.port());
    let json = |args: &[&str]| {
        answered(&as_holder(
            &dir,
            &endpoint,
            &ca,
            &served.administrator,
            args,
        ))
    };
    let terminal = |args: &[&str]| {
        let output = in_terminal(&dir, &endpoint, &ca, &served.administrator, args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).expect("text")
    };
    let path = |file: &Path| file.to_str().expect("a UTF-8 path").to_owned();
    // Every `identity-sources` command acts on the sources of one type of `platform`'s, and
    // `identities create` gives the identity its type.
    fn with<'a>(args: &[&'a str]) -> Vec<&'a str> {
        if args.get(1) == Some(&"identity-sources") || args.get(2) == Some(&"create") {
            [args, &["--type", "administration"][..]].concat()
        } else {
            args.to_vec()
        }
    }
    let source_revision = || {
        json(&with(&["authority", "identity-sources", "get", "acme-ca"]))["revision"]
            .as_u64()
            .expect("a revision")
    };
    let identities_revision = || {
        json(&with(&["authority", "identities", "get", "orders"]))["revision"]
            .as_u64()
            .expect("a revision")
    };
    // The words of a table's line, as a person reads its columns.
    let row = |printed: &str, first: &str| -> Vec<String> {
        printed
            .lines()
            .find(|line| line.split_whitespace().next() == Some(first))
            .unwrap_or_else(|| panic!("no line of {first}: {printed}"))
            .split_whitespace()
            .map(str::to_owned)
            .collect()
    };

    // identity-sources create: the specification's one line.
    let acme_file = path(&authority_yaml(&dir, "acme-ca", &acme));
    let created = terminal(&with(&[
        "authority",
        "identity-sources",
        "create",
        "--file",
        &acme_file,
    ]));
    assert_eq!(
        created,
        format!(
            "identity source acme-ca created; revision {}; tokens revoked: 0\n",
            source_revision()
        )
    );
    // A refusal, as every refusal of the CLI: its message, its code in parentheses.
    let elsewhere = dir.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).expect("a folder");
    let refused = in_terminal(
        &dir,
        &endpoint,
        &ca,
        &served.administrator,
        &with(&[
            "authority",
            "identity-sources",
            "create",
            "--file",
            &path(&authority_yaml(
                &elsewhere,
                "acme-ca",
                &served.operators.write(&dir, "other"),
            )),
        ]),
    );
    assert_eq!(refused.status.code(), Some(64), "{refused:?}");
    let said = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(
        said.starts_with("error: ") && said.ends_with(" (conflict)\n"),
        "{said}"
    );
    assert!(refused.stdout.is_empty(), "{refused:?}");

    // identity-sources list: the tenant and its revision, then the table; the operators' source
    // admitted by the administrator, acme-ca by no identity yet.
    let anchor = {
        let pem = std::fs::read_to_string(&acme).expect("the anchor");
        let der = permguard_host_core::x509::pem_certificates(&pem).expect("a certificate");
        permguard_host_core::x509::sha256_hex(&der[0])
    };
    let listed_json = json(&with(&["authority", "identity-sources", "list"]));
    let listed = terminal(&with(&["authority", "identity-sources", "list"]));
    let revision = source_revision();
    assert!(
        listed.starts_with(&format!("TENANT platform  REVISION {revision}\n")),
        "{listed}"
    );
    assert_eq!(
        row(&listed, "NAME"),
        [
            "NAME",
            "TYPE",
            "KIND",
            "STATE",
            "TRUST",
            "RULES",
            "IDENTITIES"
        ],
        "{listed}"
    );
    assert_eq!(
        row(&listed, "acme-ca"),
        [
            "acme-ca".to_owned(),
            "administration".to_owned(),
            "x509".to_owned(),
            "active".to_owned(),
            format!("sha256:{}…", &anchor[..4]),
            "-".to_owned(),
            "0".to_owned()
        ],
        "{listed}"
    );
    assert_eq!(row(&listed, OPERATORS)[6], "1", "{listed}");
    let operators = listed_json
        .as_array()
        .expect("the sources")
        .iter()
        .find(|source| source["name"] == OPERATORS)
        .expect("the operators' source");
    assert_eq!(operators["identities"], 1, "{listed_json}");
    // Without --type, both types of `platform`'s the caller manages, under the tenant's revision.
    let every = terminal(&["authority", "identity-sources", "list"]);
    assert!(
        every.contains(&format!("TENANT platform  REVISION {revision}\n")),
        "{every}"
    );
    assert_eq!(
        json(&["authority", "identity-sources", "list"]),
        listed_json,
        "-o json prints the sources the Authority Plane listed"
    );

    // identity-sources get: every setting, the rules counted, the identities that admit it.
    let got_json = json(&with(&["authority", "identity-sources", "get", "acme-ca"]));
    assert_eq!(got_json["identities"], 0, "{got_json}");
    assert_eq!(got_json["identity_source"]["kind"], "x509", "{got_json}");
    assert_eq!(
        terminal(&with(&["authority", "identity-sources", "get", "acme-ca"])),
        format!(
            "name:          acme-ca\n\
             type:          administration\n\
             kind:          x509\n\
             state:         active\n\
             anchor:        sha256:{anchor}\n\
             rules:         -\n\
             identities:    0\n"
        )
    );

    // disable, enable: one line each, the revision each raised.
    for (verb, done) in [("disable", "disabled"), ("enable", "enabled")] {
        let said = terminal(&with(&["authority", "identity-sources", verb, "acme-ca"]));
        assert_eq!(
            said,
            format!(
                "identity source acme-ca {done}; revision {}; tokens revoked: 0\n",
                source_revision()
            )
        );
    }
    // update: the specification's line.
    let updated = terminal(&with(&[
        "authority",
        "identity-sources",
        "update",
        "--file",
        &acme_file,
    ]));
    assert_eq!(
        updated,
        format!(
            "identity source acme-ca updated; revision {}; tokens revoked: 0\n",
            source_revision()
        )
    );

    // export prints nothing, its file the answer; -o json says what it wrote.
    let sources_file = dir.join("administration-sources.yaml");
    let exported = terminal(&with(&[
        "authority",
        "identity-sources",
        "export",
        "--out",
        &path(&sources_file),
    ]));
    assert_eq!(exported, "", "an export prints nothing");
    assert!(
        std::fs::read_to_string(&sources_file)
            .expect("the file")
            .contains("acme-ca")
    );
    let again = dir.join("administration-sources-again.yaml");
    let summary = json(&with(&[
        "authority",
        "identity-sources",
        "export",
        "--out",
        &path(&again),
    ]));
    assert_eq!(summary["tenant"], "platform", "{summary}");
    assert_eq!(summary["type"], "administration", "{summary}");
    assert_eq!(summary["revision"], source_revision(), "{summary}");
    // apply --dry-run of what it exported: no change, nothing applied.
    let applied = terminal(&with(&[
        "authority",
        "identity-sources",
        "apply",
        "--file",
        &path(&sources_file),
        "--dry-run",
    ]));
    assert_eq!(applied, "no change\nnothing applied (--dry-run)\n");
    let applied = json(&with(&[
        "authority",
        "identity-sources",
        "apply",
        "--file",
        &path(&sources_file),
        "--dry-run",
    ]));
    assert_eq!(applied["answer"]["state"], "dry_run", "{applied}");

    // identities create: one line, the identities' revision it raised.
    let orders = format!("{AUTHORITY_PLANE_ROOT}/identity-pool/default/application/orders");
    let dataplanes = format!("{AUTHORITY_PLANE_ROOT}/data-plane/");
    let zone = "evaluator@plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
    let created = terminal(&with(&[
        "authority",
        "identities",
        "create",
        "orders",
        "--source",
        "acme-ca",
        "--subject",
        &orders,
    ]));
    assert_eq!(
        created,
        format!(
            "identity orders created; revision {}; tokens revoked: 0\n",
            identities_revision()
        )
    );

    // permissions attach: the specification's lines, each assignment with its id.
    let attached = terminal(&with(&[
        "authority",
        "identities",
        "permissions",
        "attach",
        "orders",
        "--resource",
        &dataplanes,
        "--permission",
        zone,
    ]));
    let assignments = json(&with(&[
        "authority",
        "identities",
        "permissions",
        "list",
        "orders",
    ]));
    let id = assignments["permissions"][0]["assignments"][0]["id"]
        .as_str()
        .expect("an id")
        .to_owned();
    let revision = identities_revision();
    assert_eq!(
        attached,
        format!(
            "identity:     orders  {orders}\n\
             resource:     {dataplanes}\n\
             assignments:  {id}  {zone}\n\
             operations:   decision.evaluate\n\
             revision:     {revision}\n\
             revoked:      0 tokens\n"
        )
    );
    // permissions list, get: the assignments by destination, each with its id.
    let by_destination = format!(
        "resource:     {dataplanes}\n\
         assignments:  {id}  {zone}\n\
         revision:     {revision}\n"
    );
    assert_eq!(
        terminal(&with(&[
            "authority",
            "identities",
            "permissions",
            "list",
            "orders"
        ])),
        format!("identity:     orders  {orders}\n{by_destination}")
    );
    let got = json(&with(&["authority", "identities", "get", "orders"]));
    assert_eq!(got["sources"], serde_json::json!(["acme-ca"]), "{got}");
    assert_eq!(
        terminal(&with(&["authority", "identities", "get", "orders"])),
        format!(
            "identity:     orders  {orders}\n\
             type:         administration\n\
             subject:      {orders}\n\
             sources:      acme-ca\n\
             state:        active\n\
             {by_destination}"
        )
    );

    // list --identifier: the tenant, its revision, the longest match marked.
    let data_plane = format!("{AUTHORITY_PLANE_ROOT}/data-plane/billing-dp-01");
    let listed = terminal(&with(&[
        "authority",
        "identities",
        "list",
        "--identifier",
        &orders,
    ]));
    assert!(
        listed.starts_with(&format!("TENANT platform  REVISION {revision}\n")),
        "{listed}"
    );
    assert_eq!(
        row(&listed, "NAME"),
        [
            "NAME",
            "TYPE",
            "IDENTIFIER",
            "SOURCES",
            "STATE",
            "ASSIGNMENTS"
        ],
        "{listed}"
    );
    assert_eq!(
        row(&listed, "orders"),
        [
            "orders",
            "administration",
            &orders,
            "acme-ca",
            "active",
            "1",
            "longest",
            "match"
        ],
        "{listed}"
    );
    let listed = json(&with(&[
        "authority",
        "identities",
        "list",
        "--identifier",
        &orders,
    ]));
    assert_eq!(
        listed[0]["identities"][0]["longest_match"], true,
        "{listed}"
    );

    // explain: the longest destination, the permissions, their operations.
    assert_eq!(
        terminal(&with(&[
            "authority",
            "identities",
            "explain",
            "orders",
            "--resource",
            &data_plane,
        ])),
        format!(
            "identity:     orders  {orders}\n\
             type:         administration\n\
             destination:  {dataplanes}  longest destination\n\
             permissions:  {zone}\n\
             operations:   decision.evaluate\n"
        )
    );
    let explained = json(&with(&[
        "authority",
        "identities",
        "explain",
        "orders",
        "--resource",
        &data_plane,
    ]));
    assert_eq!(explained["destination"], dataplanes.as_str(), "{explained}");

    // update, suspend, resume: one line each.
    for (args, done) in [
        (
            &["update", "orders", "--description", "the orders service"][..],
            "updated",
        ),
        (&["suspend", "orders"][..], "suspended"),
        (&["resume", "orders"][..], "resumed"),
    ] {
        let said = terminal(&with(&[&["authority", "identities"][..], args].concat()));
        assert_eq!(
            said,
            format!(
                "identity orders {done}; revision {}; tokens revoked: 0\n",
                identities_revision()
            )
        );
    }

    // export prints nothing; apply --dry-run of it: no change, nothing applied.
    let identities_file = dir.join("administration-identities.yaml");
    assert_eq!(
        terminal(&with(&[
            "authority",
            "identities",
            "export",
            "--out",
            &path(&identities_file),
        ])),
        ""
    );
    assert_eq!(
        terminal(&with(&[
            "authority",
            "identities",
            "apply",
            "--file",
            &path(&identities_file),
            "--dry-run",
        ])),
        "no change\nnothing applied (--dry-run)\n"
    );

    // permissions detach: a line the destination it removes, then the outcome.
    let detached = terminal(&with(&[
        "authority",
        "identities",
        "permissions",
        "detach",
        "orders",
        "--resource",
        &dataplanes,
    ]));
    assert_eq!(
        detached,
        format!(
            "- orders  {orders}  →  {dataplanes}  evaluator@…\n\
             assignments of orders detached; revision {}; tokens revoked: 0\n",
            identities_revision()
        )
    );

    // The catalogue: its version, a permission a line; one permission; its holders.
    let catalogue = json(&["authority", "permissions", "list"]);
    let listed = terminal(&["authority", "permissions", "list"]);
    assert!(listed.starts_with("VERSION 1.0\n"), "{listed}");
    assert_eq!(
        row(&listed, "NAME"),
        ["NAME", "CLASS", "OPERATIONS"],
        "{listed}"
    );
    assert_eq!(
        row(&listed, "evaluator"),
        ["evaluator", "zone", "decision.evaluate"]
    );
    assert_eq!(
        listed.lines().count(),
        catalogue.as_array().expect("the catalogue").len() + 2,
        "{listed}"
    );
    let evaluator = json(&["authority", "permissions", "get", "evaluator"]);
    assert_eq!(
        terminal(&["authority", "permissions", "get", "evaluator"]),
        format!(
            "name:        evaluator\n\
             class:       zone\n\
             operations:  decision.evaluate\n\
             description: {}\n",
            evaluator["description"].as_str().expect("what it is for")
        )
    );
    let holders = terminal(&["authority", "permissions", "holders", "authority-admin"]);
    assert!(
        holders.starts_with("PERMISSION authority-admin\n"),
        "{holders}"
    );
    assert_eq!(
        row(&holders, "platform"),
        [
            "platform",
            "admin",
            ADMIN,
            AUTHORITY_PLANE,
            "authority-admin@plane/authority"
        ],
        "{holders}"
    );
    let holders = json(&["authority", "permissions", "holders", "authority-admin"]);
    assert_eq!(holders[0]["identifier"], ADMIN, "{holders}");

    // delete: the outcome.
    assert_eq!(
        terminal(&with(&["authority", "identities", "delete", "orders"])),
        format!(
            "identity orders deleted; revision {}; tokens revoked: 0\n",
            json(&["authority", "identities", "list"])[0]["revision"]
        )
    );

    // tokens list: a token a line, never the token; tokens revoke: one line.
    let tokens = json(&["authority", "tokens", "list"]);
    let token = tokens
        .as_array()
        .expect("the tokens")
        .iter()
        .find(|token| token["subject"] == ADMIN && token["status"] == "valid")
        .expect("the administrator's token");
    let jti = token["jti"].as_str().expect("a jti").to_owned();
    let listed = terminal(&["authority", "tokens", "list"]);
    assert_eq!(
        row(&listed, "JTI"),
        ["JTI", "SUBJECT", "AUDIENCE", "SOURCE", "STATUS", "EXPIRES"],
        "{listed}"
    );
    assert_eq!(
        row(&listed, &jti),
        [
            jti.as_str(),
            ADMIN,
            AUTHORITY_PLANE,
            token["identity_source"].as_str().expect("its source"),
            "valid",
            token["expires_at"].as_str().expect("its expiry")
        ],
        "{listed}"
    );
    let revoked = terminal(&["authority", "tokens", "revoke", &jti]);
    assert!(
        revoked.starts_with(&format!("token {jti} revoked; revision "))
            && revoked.ends_with("; tokens revoked: 1\n"),
        "{revoked}"
    );
    // The kept token revoked, the next command asks another, which -o json revokes.
    let tokens = json(&["authority", "tokens", "list", "--status", "valid"]);
    let next = tokens
        .as_array()
        .expect("the tokens")
        .iter()
        .find(|token| token["subject"] == ADMIN)
        .expect("the administrator's next token")["jti"]
        .as_str()
        .expect("a jti")
        .to_owned();
    assert_ne!(next, jti);
    let revoked = json(&["authority", "tokens", "revoke", &next]);
    assert_eq!(revoked["token"]["jti"], next.as_str(), "{revoked}");
    assert_eq!(revoked["token"]["status"], "invalid", "{revoked}");

    // token forget: what it did to the kept token, in one line.
    terminal(&["authority", "whoami"]);
    let forgotten = terminal(&["authority", "token", "forget"]);
    assert!(
        forgotten.starts_with("the token kept in ")
            && forgotten.ends_with(" is forgotten: it stays valid until it expires\n"),
        "{forgotten}"
    );
    let again = terminal(&["authority", "token", "forget"]);
    assert!(
        again.starts_with("no token is kept in ") && again.ends_with(": nothing to forget\n"),
        "{again}"
    );
    let again = json(&["authority", "token", "forget"]);
    assert_eq!(again["forgotten"], false, "{again}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `req1-iam-community.md` Register the CA as an Identity Source (states, a tenant's source,
/// export and `--prune`), CL CLI (`authority identity-sources …`), the Identity Sources' API: the
/// family through the CLI over REST, and the same routes over gRPC through the client library,
/// each answering what it changed: a source created, listed, read, disabled, enabled; refused when
/// a tenant's maps outside its tenant; exported to a new file and applied back, a dry run changing
/// nothing; retired, but never the one that proves the last administrator; a retired source never
/// brought back by an apply; `revision_conflict` answered by its code; and `--prune` retiring what
/// a file lacks.
#[test]
fn the_identity_sources_commands_create_disable_retire_export_and_apply_over_both_transports() {
    use permguard_authority_contract::management::IdentitySource;
    use permguard_client::authority::{ApplyTerms, SourceTerms};
    let dir = scratch("identity-sources");
    let (ca, certificate, key) = pki(&dir);
    let served = serve(&dir, &certificate, &key, true);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let (acme, _) = acme_ca(&dir);
    let endpoint = format!("https://localhost:{}", served.address.port());
    let run = |args: &[&str]| as_holder(&dir, &endpoint, &ca, &served.administrator, args);
    let ok = |args: &[&str]| answered(&run(args));
    let refused = |args: &[&str], code: &str| {
        let output = run(args);
        assert!(!output.status.success(), "{args:?}: {output:?}");
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(said.contains(code), "{args:?}: {said}");
    };
    let path = |file: &Path| file.to_str().expect("a UTF-8 path").to_owned();
    // Every `identity-sources` command acts on the sources of one type of `platform`'s; the
    // identities' commands take none.
    fn with_type<'a>(args: &[&'a str]) -> Vec<&'a str> {
        let mut line = args.to_vec();
        if args.get(1) == Some(&"identity-sources") {
            line.extend_from_slice(&["--type", "administration"]);
        }
        line
    }

    // Over REST, through the CLI: the operators' CA beside a root of the whole company.
    let root = Ca::new("acme root");
    let root_pem = root.write(&dir, "acme-root");
    let created = ok(&with_type(&[
        "authority",
        "identity-sources",
        "create",
        "--file",
        &path(&authority_yaml(&dir, "acme-root", &root_pem)),
    ]));
    assert_eq!(created["answer"]["state"], "committed", "{created}");
    let created = ok(&with_type(&[
        "authority",
        "identity-sources",
        "create",
        "--file",
        &path(&authority_yaml(&dir, "acme-ca", &acme)),
    ]));
    assert_eq!(created["identity_source"]["state"], "active", "{created}");
    // The same request again is a success that changes nothing, the tenant's revision kept;
    // another source under the name, `conflict`.
    let again = ok(&with_type(&[
        "authority",
        "identity-sources",
        "create",
        "--file",
        &path(&authority_yaml(&dir, "acme-ca", &acme)),
    ]));
    assert_eq!(
        again["identity_source"], created["identity_source"],
        "{again}"
    );
    assert_eq!(
        again["answer"]["revision"], created["answer"]["revision"],
        "no revision raised: {again}"
    );
    assert_eq!(again["answer"]["tokens_revoked"], 0, "{again}");
    let revision = again["answer"]["revision"].as_u64().expect("a revision");
    refused(
        &with_type(&[
            "authority",
            "identity-sources",
            "create",
            "--file",
            &path(&authority_yaml(&dir, "acme-ca", &root_pem)),
        ]),
        "conflict",
    );
    let listed = ok(&["authority", "identity-sources", "list"]);
    let names: Vec<(&str, &str)> = listed
        .as_array()
        .expect("the sources")
        .iter()
        .filter_map(|source| Some((source["tenant"].as_str()?, source["name"].as_str()?)))
        .collect();
    for name in ["acme-ca", "acme-root", OPERATORS] {
        assert!(names.contains(&("platform", name)), "{listed}");
    }
    let got = ok(&with_type(&[
        "authority",
        "identity-sources",
        "get",
        "acme-ca",
    ]));
    assert_eq!(got["identity_source"]["kind"], "x509", "{got}");
    assert!(
        got["identity_source"]["anchor"]["pem"]
            .as_str()
            .is_some_and(|pem| pem.contains("BEGIN CERTIFICATE")),
        "the certificate, never its path: {got}"
    );
    assert_eq!(got["revision"], revision, "{got}");

    // A change made against a revision moved on is refused; disabled and enabled again.
    refused(
        &with_type(&[
            "authority",
            "identity-sources",
            "disable",
            "acme-ca",
            "--expected-revision",
            &(revision - 1).to_string(),
        ]),
        "revision_conflict",
    );
    let disabled = ok(&with_type(&[
        "authority",
        "identity-sources",
        "disable",
        "acme-ca",
        "--expected-revision",
        &revision.to_string(),
    ]));
    assert_eq!(
        disabled["identity_source"]["state"], "disabled",
        "{disabled}"
    );
    let got = ok(&with_type(&[
        "authority",
        "identity-sources",
        "get",
        "acme-ca",
    ]));
    assert_eq!(got["identity_source"]["state"], "disabled", "{got}");
    let enabled = ok(&with_type(&[
        "authority",
        "identity-sources",
        "enable",
        "acme-ca",
    ]));
    assert_eq!(enabled["identity_source"]["state"], "active", "{enabled}");

    // A tenant's source maps only inside its tenant.
    let corporate = dir.join("corporate-ca.yml");
    std::fs::write(
        &corporate,
        format!(
            "name: corporate-ca\nkind: x509\nanchor: {{ file: {} }}\nmap:\n  - {{ dns: \
             \"{{name}}.corp.example\", permguard: \"{AUTHORITY_PLANE_ROOT}/data-plane/{{name}}\" }}\n",
            root_pem.display()
        ),
    )
    .expect("written");
    refused(
        &[
            "authority",
            "identity-sources",
            "create",
            "--file",
            &path(&corporate),
            "--type",
            "application",
        ],
        "identity_source_forbidden",
    );

    // Exported to a new file, never over one; applied back: a dry run changes nothing.
    let exported_file = dir.join("administration-sources.yaml");
    let exported = ok(&with_type(&[
        "authority",
        "identity-sources",
        "export",
        "--out",
        &path(&exported_file),
    ]));
    assert_eq!(exported["identity_sources"], 3, "{exported}");
    assert_eq!(exported["tenant"], "platform", "{exported}");
    assert_eq!(exported["type"], "administration", "{exported}");
    let again = run(&with_type(&[
        "authority",
        "identity-sources",
        "export",
        "--out",
        &path(&exported_file),
    ]));
    assert_eq!(again.status.code(), Some(64), "{again:?}");
    let dry = ok(&with_type(&[
        "authority",
        "identity-sources",
        "apply",
        "--file",
        &path(&exported_file),
        "--dry-run",
    ]));
    assert_eq!(dry["answer"]["state"], "dry_run", "{dry}");
    assert!(
        dry["changes"].as_array().is_some_and(Vec::is_empty),
        "{dry}"
    );

    // The bootstrap bundle holds both parts, without `revision` (The contract of an Authority
    // Plane): each `apply` reads its own part and leaves the other; a file without its part, or
    // with any other field, is refused before anything is sent.
    let identities_file = dir.join("administration-identities.yaml");
    ok(&with_type(&[
        "authority",
        "identities",
        "export",
        "--out",
        &path(&identities_file),
    ]));
    let yaml = |file: &Path| -> Value {
        serde_norway::from_str(&std::fs::read_to_string(file).expect("the export reads"))
            .expect("YAML")
    };
    let mut bundle = yaml(&exported_file);
    bundle["identities"] = yaml(&identities_file)["identities"].clone();
    bundle
        .as_object_mut()
        .expect("a document")
        .remove("revision");
    let bundle_file = dir.join("bootstrap.yaml");
    std::fs::write(
        &bundle_file,
        serde_norway::to_string(&bundle).expect("YAML"),
    )
    .expect("written");
    for part in ["identity-sources", "identities"] {
        let dry = ok(&with_type(&[
            "authority",
            part,
            "apply",
            "--file",
            &path(&bundle_file),
            "--dry-run",
        ]));
        assert_eq!(dry["answer"]["state"], "dry_run", "{part}: {dry}");
        assert!(
            dry["changes"].as_array().is_some_and(Vec::is_empty),
            "{part}: {dry}"
        );
    }
    let without = run(&with_type(&[
        "authority",
        "identity-sources",
        "apply",
        "--file",
        &path(&identities_file),
    ]));
    assert_eq!(without.status.code(), Some(64), "{without:?}");
    assert!(
        String::from_utf8_lossy(&without.stderr).contains("no `identity_sources`"),
        "{without:?}"
    );
    bundle["identity_source"] = serde_json::json!([]);
    std::fs::write(
        &bundle_file,
        serde_norway::to_string(&bundle).expect("YAML"),
    )
    .expect("written");
    for part in ["identity-sources", "identities"] {
        let unknown = run(&with_type(&[
            "authority",
            part,
            "apply",
            "--file",
            &path(&bundle_file),
        ]));
        assert_eq!(unknown.status.code(), Some(64), "{part}: {unknown:?}");
        assert!(
            String::from_utf8_lossy(&unknown.stderr).contains("unknown field `identity_source`"),
            "{part}: {unknown:?}"
        );
    }

    // The source that proves the last administrator is never retired: `bootstrap` is the way
    // back. Another is, for good.
    refused(
        &with_type(&["authority", "identity-sources", "retire", OPERATORS]),
        "admin_lockout",
    );
    let retired = ok(&with_type(&[
        "authority",
        "identity-sources",
        "retire",
        "acme-ca",
    ]));
    assert_eq!(retired["identity_source"]["state"], "retired", "{retired}");
    refused(
        &with_type(&["authority", "identity-sources", "enable", "acme-ca"]),
        "retired",
    );

    // The export of before, applied back: a retired source is never brought back.
    refused(
        &with_type(&[
            "authority",
            "identity-sources",
            "apply",
            "--file",
            &path(&exported_file),
        ]),
        "apply never brings it back",
    );

    // Over gRPC, through the client library: the same calls, the same answers.
    let token = admin_token(&endpoint, &ca, &served.administrator);
    let grpc = permguard_client::authority::management(
        &format!("grpcs://localhost:{}", served.address.port()),
        &permguard_client::TlsOptions {
            ca_file: Some(PathBuf::from(&ca)),
            cert_file: Some(served.administrator.certificate.clone()),
            key_file: Some(served.administrator.key.clone()),
            token: Some(permguard_peer_client::tls::Secret::new(token.into_bytes())),
            ..permguard_client::TlsOptions::default()
        },
        Box::new(permguard_peer_client::narrate::Silent),
    )
    .expect("the Authority Plane over gRPC");
    let listed = grpc
        .identity_sources("platform", Some("administration"), None)
        .expect("listed over gRPC");
    let states: Vec<(&str, Option<&str>)> = listed
        .identity_sources
        .iter()
        .map(|source| {
            (
                source.identity_source.name.as_str(),
                source.identity_source.state.as_deref(),
            )
        })
        .collect();
    assert!(states.contains(&("acme-ca", Some("retired"))), "{states:?}");
    assert!(
        states.contains(&("acme-root", Some("active"))),
        "{states:?}"
    );
    // The identities that admit each source, as REST counts them: the administrator, the
    // operators' source.
    let admitting = |name: &str| {
        listed
            .identity_sources
            .iter()
            .find(|source| source.identity_source.name == name)
            .map(|source| source.identities)
    };
    assert_eq!(admitting(OPERATORS), Some(1), "{listed:?}");
    assert_eq!(admitting("acme-root"), Some(0), "{listed:?}");
    assert_eq!(
        grpc.identity_source("platform", OPERATORS)
            .expect("got over gRPC")
            .identities,
        1
    );
    let mut settings = serde_json::Map::new();
    settings.insert(
        "anchor".to_owned(),
        serde_json::json!({ "pem": Ca::new("acme grpc").pem }),
    );
    let narrow = IdentitySource {
        name: "acme-grpc".to_owned(),
        r#type: Some("administration".to_owned()),
        kind: "x509".to_owned(),
        state: None,
        settings,
    };
    let set = grpc
        .create_identity_source("grpc-set-1", "platform", &narrow, &SourceTerms::default())
        .expect("created over gRPC");
    assert_eq!(set.answer.state, "committed");
    let got = grpc
        .identity_source("platform", "acme-grpc")
        .expect("got over gRPC");
    // A source is held and answered in the one form its certificates are written in, whatever
    // line ends the writer used: the test CA's, `\r\n` on Windows.
    let mut held = narrow.settings.clone();
    permguard_authority_plane::identity_sources::armoured_again(&mut held).expect("PEM");
    assert_eq!(got.identity_source.settings["anchor"], held["anchor"]);
    let disabled = grpc
        .set_identity_source_enabled(
            "grpc-disable-1",
            "platform",
            "acme-grpc",
            false,
            &SourceTerms::default(),
        )
        .expect("disabled over gRPC");
    assert_eq!(disabled.identity_source.state.as_deref(), Some("disabled"));
    let stale = grpc
        .set_identity_source_enabled(
            "grpc-enable-1",
            "platform",
            "acme-grpc",
            true,
            &SourceTerms {
                expected_revision: Some(got.revision),
                ..SourceTerms::default()
            },
        )
        .expect_err("a revision moved on");
    assert_eq!(stale.reason, "revision_conflict", "{}", stale.detail);
    let mut outside = serde_json::Map::new();
    outside.insert("anchor".to_owned(), serde_json::json!({ "pem": root.pem }));
    outside.insert(
        "map".to_owned(),
        serde_json::json!([{
            "dns": "{name}.corp.example",
            "permguard": format!("{AUTHORITY_PLANE_ROOT}/data-plane/{{name}}"),
        }]),
    );
    let forbidden = grpc
        .create_identity_source(
            "grpc-set-2",
            "platform",
            &IdentitySource {
                name: "corporate-ca".to_owned(),
                r#type: Some("application".to_owned()),
                kind: "x509".to_owned(),
                state: None,
                settings: outside,
            },
            &SourceTerms::default(),
        )
        .expect_err("an `application` source maps nothing outside its tenant's pool");
    assert_eq!(
        forbidden.reason, "identity_source_forbidden",
        "{}",
        forbidden.detail
    );
    let document = grpc
        .export_identity_sources("platform", Some("administration"))
        .expect("exported over gRPC");
    assert_eq!(document.tenant, "platform");
    assert_eq!(document.r#type.as_deref(), Some("administration"));
    let mut pruned = document.clone();
    pruned
        .identity_sources
        .retain(|source| source.name != "acme-grpc");
    let applied = grpc
        .apply_identity_sources(
            "grpc-apply-1",
            &pruned,
            &ApplyTerms {
                prune: true,
                ..ApplyTerms::default()
            },
        )
        .expect("applied over gRPC");
    assert!(
        applied
            .changes
            .iter()
            .any(|change| change.name == "acme-grpc" && change.action == "retired"),
        "{applied:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `req1-iam-community.md` CLI, D-014: every `identity-sources` command of `platform` but `list`
/// names the type of its sources with `--type`, refused for a tenant named by an Account ID; a
/// command acts only on the sources of that type, so `get`, `disable` and `apply --prune` never
/// reach the other type's, and `list` without it shows both.
#[test]
fn the_identity_sources_commands_act_on_the_sources_of_one_type() {
    let dir = scratch("identity-sources-typed");
    let (ca, certificate, key) = pki(&dir);
    let served = serve(&dir, &certificate, &key, true);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let endpoint = format!("https://localhost:{}", served.address.port());
    let run = |args: &[&str]| as_holder(&dir, &endpoint, &ca, &served.administrator, args);
    let ok = |args: &[&str]| answered(&run(args));
    let refused = |args: &[&str], code: &str| {
        let output = run(args);
        assert_eq!(output.status.code(), Some(64), "{args:?}: {output:?}");
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(said.contains(code), "{args:?}: {said}");
        said
    };
    let path = |file: &Path| file.to_str().expect("a UTF-8 path").to_owned();

    // `--type` is required for `platform`, the tenant when left out, and refused for the tenant
    // of an Account ID, before anything is sent.
    let said = refused(
        &["authority", "identity-sources", "get", OPERATORS],
        "usage",
    );
    assert!(said.contains("--type"), "{said}");
    let said = refused(
        &[
            "authority",
            "identity-sources",
            "get",
            OPERATORS,
            "--tenant",
            "2000000000000077",
            "--type",
            "administration",
        ],
        "usage",
    );
    assert!(said.contains("carry no type"), "{said}");
    let said = refused(
        &[
            "authority",
            "identity-sources",
            "get",
            OPERATORS,
            "--tenant",
            "administration",
        ],
        "usage",
    );
    assert!(said.contains("is not a tenant"), "{said}");

    // A source of type `application` beside the operators' source of type `administration`.
    let partners = Ca::new("partners");
    let partners_pem = partners.write(&dir, "partners");
    let created = ok(&[
        "authority",
        "identity-sources",
        "create",
        "--file",
        &path(&authority_yaml(&dir, "partners", &partners_pem)),
        "--type",
        "application",
    ]);
    assert_eq!(
        created["identity_source"]["type"], "application",
        "{created}"
    );
    let got = ok(&[
        "authority",
        "identity-sources",
        "get",
        "partners",
        "--type",
        "application",
    ]);
    assert_eq!(got["identity_source"]["type"], "application", "{got}");

    // Another type's source is none of this type's: not found, and left as it was.
    for verb in ["get", "disable", "retire"] {
        refused(
            &[
                "authority",
                "identity-sources",
                verb,
                "partners",
                "--type",
                "administration",
            ],
            "not_found",
        );
    }
    let typed = |listed: &Value| -> Vec<(String, String)> {
        let mut found: Vec<(String, String)> = listed
            .as_array()
            .expect("the sources")
            .iter()
            .map(|source| {
                (
                    source["name"].as_str().expect("a name").to_owned(),
                    source["type"].as_str().expect("a type").to_owned(),
                )
            })
            .collect();
        found.sort();
        found
    };
    let pair = |name: &str, kind: &str| (name.to_owned(), kind.to_owned());
    assert_eq!(
        typed(&ok(&["authority", "identity-sources", "list"])),
        [
            pair(OPERATORS, "administration"),
            pair("partners", "application")
        ],
        "without --type, both types"
    );
    assert_eq!(
        typed(&ok(&[
            "authority",
            "identity-sources",
            "list",
            "--type",
            "application"
        ])),
        [pair("partners", "application")]
    );

    // The administration sources exported and applied back with --prune: the application source,
    // in no file of that type, is neither changed nor retired.
    let exported = dir.join("administration-sources.yaml");
    let summary = ok(&[
        "authority",
        "identity-sources",
        "export",
        "--type",
        "administration",
        "--out",
        &path(&exported),
    ]);
    assert_eq!(summary["type"], "administration", "{summary}");
    let applied = ok(&[
        "authority",
        "identity-sources",
        "apply",
        "--type",
        "administration",
        "--file",
        &path(&exported),
        "--prune",
    ]);
    assert!(
        applied["changes"].as_array().is_some_and(Vec::is_empty),
        "{applied}"
    );
    let partners_now = ok(&[
        "authority",
        "identity-sources",
        "get",
        "partners",
        "--type",
        "application",
    ]);
    assert_eq!(
        partners_now["identity_source"]["state"], "active",
        "{partners_now}"
    );
    // A file of one type is never applied as the other's.
    let said = refused(
        &[
            "authority",
            "identity-sources",
            "apply",
            "--type",
            "application",
            "--file",
            &path(&exported),
        ],
        "usage",
    );
    assert!(said.contains("administration"), "{said}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// D-875 (settled), D-196; `req1-iam-community.md` Manage identities and permissions (dual
/// control): under `operations.dual_control` a change of the Identity Sources is planned and
/// refused `plan_approvals_missing` naming its plan; `authority plans get` shows it, its planner
/// may not approve it, another principal holding the change's operation does with `authority
/// plans approve`, and the planner runs the same change with `--plan`, once.
#[test]
fn d_875_a_dual_controlled_change_runs_once_another_principal_approved_its_plan() {
    let dir = scratch("plans");
    let (ca, certificate, key) = pki(&dir);
    let served = serve_with(&dir, &certificate, &key, true, true);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let (acme, _) = acme_ca(&dir);
    let endpoint = format!("https://localhost:{}", served.address.port());
    let as_admin = |args: &[&str]| as_holder(&dir, &endpoint, &ca, &served.administrator, args);

    // A second person of the administration, holding the administration of its sources.
    let approver_identifier =
        format!("{AUTHORITY_PLANE_ROOT}/identity-pool/default/identity/approver");
    answered(&as_admin(&[
        "authority",
        "identities",
        "create",
        "approver",
        "--type",
        "administration",
        "--source",
        OPERATORS,
        "--subject",
        &approver_identifier,
    ]));
    answered(&as_admin(&[
        "authority",
        "identities",
        "permissions",
        "attach",
        "approver",
        "--resource",
        AUTHORITY_PLANE,
        "--permission",
        "authority-admin@plane/authority",
    ]));
    let approver = served
        .operators
        .issue(&dir, &approver_identifier, "approver");

    // The change, planned and refused, naming its plan.
    let file = authority_yaml(&dir, "acme-ca", &acme);
    let file = file.to_str().expect("a UTF-8 path");
    let change = [
        "authority",
        "identity-sources",
        "create",
        "--file",
        file,
        "--type",
        "administration",
    ];
    let refused = refusal(&as_admin(&change));
    assert_eq!(refused["code"], "plan_approvals_missing", "{refused}");
    let message = refused["message"].as_str().expect("a message");
    let plan = message
        .split("plan ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect("the plan named")
        .to_owned();
    let listed = answered(&as_admin(&[
        "authority",
        "identity-sources",
        "list",
        "--type",
        "administration",
    ]));
    assert!(
        !listed.to_string().contains("acme-ca"),
        "nothing applied: {listed}"
    );
    let got = answered(&as_admin(&["authority", "plans", "get", &plan]));
    assert_eq!(got["plan_id"], plan.as_str(), "{got}");
    // In the terminal: the change the plan holds, its planner and its approvals.
    let text = |value: &Value| value.as_str().expect("a text").to_owned();
    let shown = in_terminal(
        &dir,
        &endpoint,
        &ca,
        &served.administrator,
        &["authority", "plans", "get", &plan],
    );
    assert!(shown.status.success(), "{shown:?}");
    assert_eq!(
        String::from_utf8_lossy(&shown.stdout),
        format!(
            "plan:        {plan}\n\
             status:      {}\n\
             operation:   {}, approved with {}\n\
             resource:    {}\n\
             target:      {}\n\
             change:      {}\n\
             planner:     {}\n\
             expires:     {}\n\
             approvals:   0 of {}\n",
            text(&got["status"]),
            text(&got["operation"]),
            text(&got["approved_with"]),
            text(&got["resource"]),
            text(&got["target"]),
            got["request"],
            text(&got["principal"]),
            text(&got["expires"]),
            got["approvals_required"],
        )
    );

    // Its planner may not approve it; another principal does, once; then it runs, once.
    let own = as_admin(&["authority", "plans", "approve", &plan]);
    assert!(!own.status.success(), "{own:?}");
    let mut planned = change.to_vec();
    planned.extend(["--plan", &plan]);
    let early = as_admin(&planned);
    assert!(!early.status.success(), "no approval yet: {early:?}");
    let approved = in_terminal(
        &dir,
        &endpoint,
        &ca,
        &approver,
        &["authority", "plans", "approve", &plan],
    );
    assert!(approved.status.success(), "{approved:?}");
    let got = answered(&as_admin(&["authority", "plans", "get", &plan]));
    let approval = &got["approvals"][0];
    assert!(
        String::from_utf8_lossy(&approved.stdout).contains(&format!(
            "approvals:   1 of {}\n             {} at {}\n",
            got["approvals_required"],
            text(&approval["principal"]),
            text(&approval["approved_at"])
        )),
        "{approved:?}"
    );
    let ran = answered(&as_admin(&planned));
    assert_eq!(ran["answer"]["state"], "committed", "{ran}");
    assert_eq!(ran["identity_source"]["name"], "acme-ca", "{ran}");
    let twice = as_admin(&planned);
    assert!(
        String::from_utf8_lossy(&twice.stderr).contains("plan_expired"),
        "a plan runs once: {twice:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `req1-iam-community.md` CL CLI (`auth.client.scope`: "narrows the scopes of the destination's
/// token, never widens them"): a workload whose permissions give two operations toward the Data
/// Planes gets, with `auth.client.scope` set to one, a token holding that one alone; asked an
/// operation its permissions do not give, no token, `invalid_scope`; with the setting reset, both.
#[test]
fn the_client_scope_narrows_the_token_and_never_widens_it() {
    let dir = scratch("scope");
    let (ca, certificate, key) = pki(&dir);
    let served = serve(&dir, &certificate, &key, true);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let endpoint = format!("https://localhost:{}", served.address.port());
    let run = |issued: &Issued, args: &[&str]| {
        let mut full = vec![
            "-o",
            "json",
            "--platform-endpoint",
            &endpoint,
            "--authority-tls-ca-file",
            &ca,
            "--credential-cert",
            issued.certificate(),
            "--credential-key",
            issued.key(),
        ];
        full.extend_from_slice(args);
        cli(&dir, &full)
    };
    let scoped = workload("scoped");
    answered(&run(
        &served.administrator,
        &[
            "authority",
            "identities",
            "create",
            "scoped",
            "--type",
            "administration",
            "--source",
            OPERATORS,
            "--subject",
            &scoped,
        ],
    ));
    answered(&run(
        &served.administrator,
        &[
            "authority",
            "identities",
            "permissions",
            "attach",
            "scoped",
            "--resource",
            &format!("{AUTHORITY_PLANE_ROOT}/data-plane/"),
            "--permission",
            "evaluator@plane/data/*",
            "--permission",
            "evidence-reader@plane/data/*",
        ],
    ));
    let holder = served.operators.issue(&dir, &scoped, "scoped");
    let actions = |tag: &str| -> std::collections::BTreeSet<String> {
        let file = dir.join(format!("scoped-{tag}.jwt"));
        let output = run(
            &holder,
            &[
                "authority",
                "token",
                "--resource",
                DATA_PLANE,
                "--out",
                file.to_str().expect("a UTF-8 path"),
            ],
        );
        assert!(output.status.success(), "{output:?}");
        let token = std::fs::read_to_string(&file).expect("the token is written");
        let claims = permguard_host_core::token::claims_of(token.trim()).expect("the claims");
        claims["authorization_details"]
            .as_array()
            .expect("its elements")
            .iter()
            .flat_map(|detail| detail["actions"].as_array().cloned().unwrap_or_default())
            .filter_map(|action| action.as_str().map(str::to_owned))
            .collect()
    };
    let config = |args: &[&str]| {
        let mut line = vec!["config"];
        line.extend_from_slice(args);
        let output = cli(&dir, &line);
        assert!(output.status.success(), "{args:?}: {output:?}");
    };

    config(&["set", "auth.client.scope", "decision.evaluate"]);
    assert_eq!(
        actions("narrowed"),
        std::collections::BTreeSet::from(["decision.evaluate".to_owned()]),
        "narrowed to the operation asked"
    );
    config(&[
        "set",
        "auth.client.scope",
        "decision.evaluate,catalog.write",
    ]);
    let file = dir.join("scoped-widened.jwt");
    let widened = run(
        &holder,
        &[
            "authority",
            "token",
            "--resource",
            DATA_PLANE,
            "--out",
            file.to_str().expect("a UTF-8 path"),
        ],
    );
    assert!(!widened.status.success(), "{widened:?}");
    assert!(
        String::from_utf8_lossy(&widened.stderr).contains("invalid_scope"),
        "{widened:?}"
    );
    assert!(!file.exists(), "no token is written");
    config(&["reset", "auth.client.scope"]);
    assert_eq!(
        actions("whole"),
        std::collections::BTreeSet::from([
            "decision.evaluate".to_owned(),
            "evidence.read".to_owned()
        ]),
        "unset: what the permissions give"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `req1-iam-community.md` Identities and permissions (Its own identity, No assignment no token),
/// Permissions (Who reads the permission: `whoami` reads the caller's own, which any principal
/// reads for itself without `identities.read`), D-420: a workload of `application` whose only
/// destination is every Data Plane runs `authority whoami` and reads its own identity, toward the
/// Authority Plane and toward a Data Plane. The token it holds toward the Authority Plane reads
/// its own identity at `…/identities:whoami` over REST and over gRPC, another tenant's being
/// `not_found`, and is refused on every other route, its own identity by name and its own
/// revocation included; a workload with no assignment toward a destination gets no token for it,
/// `invalid_target`.
#[test]
fn whoami_of_a_workload_with_no_destination_at_the_authority_plane_reads_only_its_own_identity() {
    use permguard_client::authority::TokenAsk;
    use permguard_peer_client::narrate::Silent;
    use permguard_peer_client::tls::{Secret, TlsOptions};

    let dir = scratch("whoami-own-identity");
    let (ca, certificate, key) = pki(&dir);
    let served = serve(&dir, &certificate, &key, true);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let endpoint = format!("https://localhost:{}", served.address.port());
    let as_admin = |args: &[&str]| {
        answered(&as_holder(
            &dir,
            &endpoint,
            &ca,
            &served.administrator,
            args,
        ))
    };
    // A workload of `platform` of type `application`, proved by the platform's operators' CA.
    let registered = |name: &str| {
        let identifier = workload(name);
        as_admin(&[
            "authority",
            "identities",
            "create",
            name,
            "--type",
            "application",
            "--source",
            &format!("{AUTHORITY_PLANE_ROOT}/identity-pool/default/identity-source/{OPERATORS}"),
            "--subject",
            &identifier,
        ]);
        let issued = served.operators.issue(&dir, &identifier, name);
        (identifier, issued)
    };
    let (reader, reader_holder) = registered("reader");
    let permission = "evaluator@plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
    let dataplanes = format!("{AUTHORITY_PLANE_ROOT}/data-plane/");
    as_admin(&[
        "authority",
        "identities",
        "permissions",
        "attach",
        "reader",
        "--resource",
        &dataplanes,
        "--permission",
        permission,
    ]);

    // `whoami`, toward the Authority Plane its identity names nothing at, and toward a Data Plane.
    let itself = answered(&as_holder(
        &dir,
        &endpoint,
        &ca,
        &reader_holder,
        &["authority", "whoami"],
    ));
    assert_eq!(itself["subject"], reader.as_str(), "{itself}");
    assert_eq!(itself["resource"], AUTHORITY_PLANE, "{itself}");
    assert_eq!(itself["identity"], reader.as_str(), "{itself}");
    assert_eq!(itself["permissions"], serde_json::json!([]), "{itself}");
    assert_eq!(
        itself["operations"],
        serde_json::json!([permguard_core::authz::WHOAMI]),
        "{itself}"
    );
    let toward = answered(&as_holder(
        &dir,
        &endpoint,
        &ca,
        &reader_holder,
        &["authority", "whoami", "--resource", DATA_PLANE],
    ));
    assert_eq!(toward["resource"], DATA_PLANE, "{toward}");
    assert_eq!(toward["identity"], reader.as_str(), "{toward}");
    assert_eq!(
        toward["permissions"],
        serde_json::json!([permission]),
        "{toward}"
    );
    assert_eq!(
        toward["operations"],
        serde_json::json!(["decision.evaluate"]),
        "{toward}"
    );

    // The token itself: one element, inside the workload's tenant, no permission of its
    // identity; bound to its certificate, shown beside it.
    let shown = TlsOptions {
        ca_file: Some(PathBuf::from(&ca)),
        cert_file: Some(reader_holder.certificate.clone()),
        key_file: Some(reader_holder.key.clone()),
        ..TlsOptions::default()
    };
    let issued = permguard_client::authority::client(&endpoint, &shown, Box::new(Silent))
        .expect("the Authority Plane's client")
        .issue_token(&TokenAsk {
            client_id: reader.clone(),
            ..TokenAsk::default()
        })
        .unwrap_or_else(|failure| panic!("the workload's token: {}", failure.detail));
    assert_eq!(issued.scope, permguard_core::authz::WHOAMI);
    assert_eq!(issued.authorization_details.len(), 1);
    assert_eq!(
        issued.authorization_details[0].selector,
        "plane/authority/tenant/platform"
    );
    let token = issued.access_token;
    let jti = jti_of(&token);
    for url in [
        endpoint.clone(),
        format!("grpcs://localhost:{}", served.address.port()),
    ] {
        let authority = permguard_client::authority::management(
            &url,
            &TlsOptions {
                token: Some(Secret::new(token.clone().into_bytes())),
                ..shown.clone()
            },
            Box::new(Silent),
        )
        .expect("the Authority Plane's management");
        let own = authority
            .whoami("platform", None)
            .unwrap_or_else(|failure| panic!("{url}: its own identity: {failure:?}"));
        assert_eq!(own.identifier, reader, "{url}");
        assert!(
            own.destination.is_empty() && own.permissions.is_empty(),
            "{url}"
        );
        let there = authority
            .whoami("platform", Some(DATA_PLANE))
            .unwrap_or_else(|failure| panic!("{url}: its own identity: {failure:?}"));
        assert_eq!(there.destination, dataplanes, "{url}");
        assert_eq!(there.permissions, vec![permission.to_owned()], "{url}");
        let elsewhere = authority
            .whoami("2000000000000077", None)
            .expect_err("another tenant's identity");
        assert_eq!(elsewhere.reason, "tenant_unknown", "{url}: {elsewhere:?}");
        let refusals = [
            (
                "its own identity by name",
                authority.identity("platform", "reader").map(drop),
            ),
            (
                "its own explanation",
                authority
                    .explain_identity("platform", "reader", DATA_PLANE)
                    .map(drop),
            ),
            (
                "another's identity",
                authority.identity("platform", "admin").map(drop),
            ),
            (
                "another's explanation",
                authority
                    .explain_identity("platform", "admin", AUTHORITY_PLANE)
                    .map(drop),
            ),
            (
                "the identities",
                authority
                    .identities(
                        "platform",
                        &permguard_client::authority::IdentityFilter::default(),
                        None,
                    )
                    .map(drop),
            ),
            (
                "the export",
                authority.export_identities("platform").map(drop),
            ),
            ("the catalogue", authority.permissions(None).map(drop)),
            ("a permission", authority.permission("evaluator").map(drop)),
            ("the tokens", authority.tokens(None, None).map(drop)),
            (
                "the Identity Sources",
                authority.identity_sources("platform", None, None).map(drop),
            ),
            (
                "its own token's revocation",
                authority.revoke_token("own-identity-1", &jti).map(drop),
            ),
        ];
        for (what, refused) in refusals {
            let failure = refused.expect_err(what);
            assert_eq!(failure.reason, "forbidden", "{url}: {what}: {failure:?}");
        }
    }

    // No assignment toward a destination, no token for it: `invalid_target` stays.
    let (_, stranger) = registered("stranger");
    let refused = as_holder(
        &dir,
        &endpoint,
        &ca,
        &stranger,
        &["authority", "whoami", "--resource", DATA_PLANE],
    );
    assert!(!refused.status.success(), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("invalid_target"),
        "{refused:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// SEC-056, D18: toward an Authority Plane whose discovery declares no management, a management
/// command sends nothing, its token included, and answers `management_external`, exit 64, naming
/// where its identities, Identity Sources and permissions are managed; a token is still asked of
/// its runtime level.
#[test]
fn sec_056_a_management_command_toward_an_authority_plane_managed_elsewhere_sends_nothing() {
    let dir = scratch("managed-elsewhere");
    let (ca, certificate, key) = pki(&dir);
    let asked = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&asked);
    let discovery = |levels: serde_json::Value, managed_at: Option<&str>| {
        let mut contract = serde_json::json!({ "version": "1.0", "levels": levels });
        if let Some(link) = managed_at {
            contract["managed_at"] = serde_json::json!(link);
        }
        serde_json::json!({
            "plane": "authority-plane",
            "state": "ready",
            "edition": "community",
            "issuer": ISSUER,
            "jwks_uri": format!("{ISSUER}/authority/v1/keys"),
            "token_endpoint": format!("{ISSUER}/authority/v1/token"),
            "status_lists_endpoint": format!("{ISSUER}/authority/v1/status-lists"),
            "authorization_server_metadata": format!("{ISSUER}/.well-known/oauth-authorization-server"),
            "grant_types_supported": ["client_credentials"],
            "contract": contract,
            "identity_source_kinds": [],
            "transports": { "http": true, "grpc": false },
        })
    };
    let documents = Arc::new(std::sync::Mutex::new(discovery(
        serde_json::json!(["runtime"]),
        Some("https://iam.example.com/permguard"),
    )));
    let served = Arc::clone(&documents);
    let router = axum::Router::new()
        .route(
            "/.well-known/server-configuration",
            axum::routing::get(move || {
                let served = Arc::clone(&served);
                async move {
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        served.lock().expect("held").to_string(),
                    )
                }
            }),
        )
        .fallback(move |uri: axum::http::Uri| {
            let seen = Arc::clone(&seen);
            async move {
                seen.lock().expect("held").push(uri.path().to_owned());
                axum::http::StatusCode::NOT_FOUND
            }
        });
    let settings = TlsSettings::new(&certificate, &key);
    let (bound, address) = std::sync::mpsc::channel();
    let document: Arc<std::sync::OnceLock<Vec<u8>>> = Arc::default();
    let platform = Arc::clone(&document);
    let router = router.route(
        permguard_host::platform::document::WELL_KNOWN_PATH,
        axum::routing::get(move || {
            let platform = Arc::clone(&platform);
            async move { platform.get().cloned().unwrap_or_default() }
        }),
    );
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("the plane's runtime starts");
        runtime.block_on(async move {
            let surface =
                permguard_transport::Surface::listener("authority-plane", "127.0.0.1:0", router)
                    .tls(Some(&settings))
                    .readable_by_anyone(vec!["/".to_owned()])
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
    let address: std::net::SocketAddr = address.recv().expect("the plane started");
    let operators = Ca::new("operators");
    let admin = operators.issue(&dir, ADMIN, "admin");
    let endpoint = format!("https://localhost:{}", address.port());
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    for command in [
        &["authority", "identities", "list"][..],
        &[
            "authority",
            "identity-sources",
            "get",
            "acme-ca",
            "--type",
            "administration",
        ],
        &["authority", "permissions", "list"],
        &["authority", "tokens", "list"],
        &[
            "authority",
            "plans",
            "approve",
            "0198f2aa00007000800000000000004a",
        ],
    ] {
        let output = as_holder(&dir, &endpoint, &ca, &admin, command);
        assert_eq!(output.status.code(), Some(64), "{command:?}: {output:?}");
        let refused = refusal(&output);
        assert_eq!(refused["code"], "management_external", "{refused}");
        assert_eq!(refused["class"], "validation", "{refused}");
        assert!(
            refused["message"]
                .as_str()
                .unwrap_or_default()
                .contains("managed at https://iam.example.com/permguard"),
            "{refused}"
        );
    }
    assert_eq!(
        *asked.lock().expect("held"),
        Vec::<String>::new(),
        "nothing but discovery was sent, no token asked"
    );
    // A contract of another major version is refused naming both.
    *documents.lock().expect("held") =
        discovery(serde_json::json!(["runtime", "management"]), None);
    documents.lock().expect("held")["contract"]["version"] = serde_json::json!("2.0");
    let output = as_holder(
        &dir,
        &endpoint,
        &ca,
        &admin,
        &["authority", "identities", "list"],
    );
    let refused = refusal(&output);
    assert!(
        refused["message"]
            .as_str()
            .unwrap_or_default()
            .contains("serves contract 2.0, and this build reads contract 1.0"),
        "{refused}"
    );
    assert!(asked.lock().expect("held").is_empty());
    // Serving management, the command is sent: here to a server that has no such route.
    *documents.lock().expect("held") =
        discovery(serde_json::json!(["runtime", "management"]), None);
    let output = as_holder(
        &dir,
        &endpoint,
        &ca,
        &admin,
        &["authority", "identities", "list"],
    );
    assert!(!output.status.success(), "{output:?}");
    assert_ne!(
        refusal(&output)["code"],
        "management_external",
        "{output:?}"
    );
    assert!(
        !asked.lock().expect("held").is_empty(),
        "the management command is sent once management is served"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
