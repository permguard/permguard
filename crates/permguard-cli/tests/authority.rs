// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority …` against a real Authority Plane, composed on a Host as a Server composes
//! it and served over TLS, REST and gRPC on one port: the administrator made at the first start
//! manages a service account of a tenant and its access key over either transport, the secret
//! going to a private file and never to the output; the account obtains a token for the
//! destination it asks, carrying what its entry in the rights gives there, which the Host verifies
//! until the token is revoked; and an account the rights do not give the administration is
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
use permguard_host::storage::volume::Volume;
use serde_json::Value;

/// The issuer every token names: where a Host would reach the Authority Plane.
const ISSUER: &str = "https://localhost:8443";
/// The Authority Plane's identifier, the one URI SAN of its credential.
const AUTHORITY_PLANE: &str = "permguard://localhost/global/local/authority-plane";
/// Its region, where the workloads the tests give rights to are named.
const AUTHORITY_PLANE_ROOT: &str = "permguard://localhost/global/local";
/// The Data Plane the accounts' tokens are asked for.
const DATA_PLANE: &str = "permguard://localhost/global/local/data-plane/local";

/// An operator attested by a certificate `acme-ca` issued (`req1-iam-community.md` Example 3).
const MARIO: &str =
    "permguard://localhost/global/local/authority-plane/tenants/administration/identity/mario";

/// The identifier of the account `name` of `administration`.
fn account_identifier(name: &str) -> String {
    format!("{AUTHORITY_PLANE}/tenants/administration/workload/{name}")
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

/// The entries of the accounts the tests make, written offline as `authority rights bootstrap`
/// writes one: the audit trail of the Authority Plane toward it, which is not its administration,
/// and evaluation toward the Data Planes.
/// The Authority Plane's space on `volume`, recorded in the Host's registry as a start records it.
fn authority_space(volume: &Volume) -> permguard_host::spaces::Space {
    let identifier =
        permguard_core::identifier::Identifier::parse(AUTHORITY_PLANE).expect("an identifier");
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

fn seed_rights(volume: &Volume, root: &Path) {
    use permguard_authority_plane::identities::{
        self, Assignment, Identity, IdentityState, local::LocalDirectory,
    };
    use permguard_authority_plane::identity_sources::SourceRef;
    use permguard_authority_plane::key::Key;
    use permguard_authority_plane::ports::{IdentitiesChange, IdentityDirectory as _};
    use permguard_core::identifier::Tenant;
    // Laid out at version 1 first, as the Authority Plane's first start lays it out.
    permguard_host::storage::layout::Layout::open(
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
    let (table, _) = permguard_authority_plane::state::files::FileTable::<Identity>::of_tenants(
        &plane,
        identities::DIRECTORY,
        volume.journal_options(permguard_host::storage::journal::Options::default()),
    )
    .expect("the identities open");
    let directory = LocalDirectory::new(table);
    let assignment = |id: u32, resource: &str, permission: &str, selector: &str| Assignment {
        id: format!("0198f2b1-0000-7000-8000-{id:012}"),
        resource: Key::parse(resource).expect("a destination"),
        permission: permission.to_owned(),
        selector: selector.to_owned(),
    };
    let now = permguard_core::time::unix_now();
    let identity =
        |name: &str, identifier: &str, source: SourceRef, subject, assignments| Identity {
            tenant: Tenant::Administration,
            name: name.to_owned(),
            identifier: Key::parse(identifier).expect("a key"),
            subject,
            sources: vec![source],
            state: IdentityState::Active,
            description: String::new(),
            assignments,
            created_at: now,
            updated_at: now,
        };
    // The Authority Plane is reached over https alone: the service account, its audit trail and
    // evaluation toward the Data Planes.
    let billing = identity(
        "billing-https",
        &account_identifier("billing-https"),
        SourceRef {
            tenant: Tenant::Administration,
            name: "permguard".to_owned(),
        },
        None,
        vec![
            assignment(1, AUTHORITY_PLANE, "auditor", "plane/authority"),
            assignment(
                2,
                "permguard://localhost/global/local/data-plane/",
                "evaluator",
                "plane/data/*",
            ),
        ],
    );
    // The operator proved by a certificate (Example 3): the audit trail of the Authority Plane.
    let mario = identity(
        "mario",
        MARIO,
        SourceRef {
            tenant: Tenant::Administration,
            name: "acme-ca".to_owned(),
        },
        Some(MARIO.to_owned()),
        vec![assignment(3, AUTHORITY_PLANE, "auditor", "plane/authority")],
    );
    directory
        .change(
            None,
            IdentitiesChange {
                written: vec![billing, mario],
                removed: Vec::new(),
            },
            "test",
            now,
        )
        .expect("seeded");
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
    let ca = permguard_host::x509::testing::Ca::new("the test's platform anchor", None);
    let (certificate, key) = attested(dir, &ca, AUTHORITY_PLANE, "server");
    let path = dir.join("ca.pem");
    std::fs::write(&path, ca.pem()).expect("written");
    (path, certificate, key)
}

/// A server credential of `identifier` for `localhost`, signed by `ca`, written as `<name>.pem`
/// and `<name>.key` under `dir`.
fn attested(
    dir: &Path,
    ca: &permguard_host::x509::testing::Ca,
    identifier: &str,
    name: &str,
) -> (PathBuf, PathBuf) {
    use base64::Engine as _;
    let (der, key) = ca.attest_server(identifier, &["localhost"]);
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
        permguard_core::identifier::Identifier::parse(&format!("{AUTHORITY_PLANE_ROOT}/{path}"))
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
        shared("audit-plane"),
        shared("inventory-plane"),
    )
    .expect("a document");
    permguard_host::platform::document::encode(&record).expect("encoded")
}

/// The Authority Plane of a Host over the volume under `dir`, served over TLS on a runtime of its
/// own: the address it bound, the trust the Host verifies its tokens with, and the authenticator
/// its listener runs.
/// Serves the Authority Plane over TLS on a loopback port; when `asking`, its listener asks for a
/// client certificate without requiring one, verified against the authorities the Authority Plane
/// holds, as a server composes it (`req1-iam-community.md` Who can use mTLS).
fn serve(
    dir: &Path,
    certificate: &Path,
    key: &Path,
    asking: bool,
) -> (std::net::SocketAddr, Arc<AuthorityTrust>) {
    serve_with(dir, certificate, key, asking, false)
}

/// [`serve`], under `operations.dual_control` when `dual_control`, added to the `development`
/// profile as a deployment adds it (`assurance.added_controls`).
fn serve_with(
    dir: &Path,
    certificate: &Path,
    key: &Path,
    asking: bool,
    dual_control: bool,
) -> (std::net::SocketAddr, Arc<AuthorityTrust>) {
    let root = dir.join("volume");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    seed_rights(&volume, &root);
    let (attested, attested_key) = credential(dir);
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
        open(permguard_host::keys::ring::in_space(
            space.plane_id(),
            permguard_host::keys::ring::AUTHORITY_TOKENS,
        )),
        open(permguard_host::keys::ring::in_space(
            space.plane_id(),
            permguard_host::keys::ring::AUTHORITY_TRUST,
        )),
    );
    let presenter = Arc::new(permguard_host::keys::registry::Registry::new(
        Some(Arc::clone(&identity)),
        vec![Arc::clone(&ring), Arc::clone(&trust_ring)],
    ));
    let mutations = Arc::new(
        permguard_host::operations::mutation::Mutations::open_offline(&volume, "test")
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
                    // `development`: an access key, `admin`'s included, holds no privileged operation
                    // from `production` up (Configure), and this test manages accounts with it.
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
                    (
                        keys.cert.to_owned(),
                        attested.to_string_lossy().into_owned(),
                    ),
                    (
                        keys.key.to_owned(),
                        attested_key.to_string_lossy().into_owned(),
                    ),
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
        "authority",
        Arc::new(Authorization::closed()),
    )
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
                        permguard_core::identifier::Identifier::parse(AUTHORITY_PLANE)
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
    (address.recv().expect("the plane started"), trust)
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

/// Whether `output` printed a secret key or a token: what it must never do.
fn printed_a_secret(output: &Output) -> bool {
    let printed = String::from_utf8_lossy(&output.stdout).into_owned()
        + String::from_utf8_lossy(&output.stderr).as_ref();
    printed.contains("pgsk_") || printed.contains("eyJ")
}

/// BUG-0487: a Host verifying the tokens in another process fetches the key set with no
/// certificate and no token, from the Authority Plane its platform record names, whose listener asks
/// for a certificate without requiring one; every other route still refuses such a caller.
#[test]
fn a_verifier_elsewhere_holds_the_key_set_of_the_listener_that_asks_a_certificate() {
    let dir = scratch("asking");
    let (ca, certificate, key) = pki(&dir);
    let (address, _) = serve(&dir, &certificate, &key, true);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    // A Host elsewhere, its platform record naming this Authority Plane, proved under the anchor.
    let remote = Arc::new(AuthorityTrust::in_memory(Some(ISSUER)));
    let platform = Arc::new(permguard_host::platform::HeldPlatform::in_memory(
        permguard_core::identifier::Identifier::parse(&format!(
            "{AUTHORITY_PLANE_ROOT}/platform-plane"
        ))
        .expect("an identifier"),
    ));
    platform.offer(
        permguard_host::platform::document::decode(&platform_document(address.port()))
            .expect("a document"),
    );
    runtime.block_on(async {
        let _refreshing = permguard_client::authority_refresh::drive(
            Arc::clone(&remote),
            permguard_client::authority_refresh::Source {
                platform,
                url: format!("https://localhost:{}", address.port()),
                anchor: Arc::new(
                    permguard_host::authz::server::PlatformAnchor::read(&ca).expect("the anchor"),
                ),
                platform_refresh: Duration::from_secs(300),
                refresh: Duration::from_secs(30),
                fetch_authority: true,
            },
            permguard_client::authority_refresh::Observing {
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

/// `req1-iam-community.md` Who can use mTLS: the Authority Plane's own listener asks for a client
/// certificate without requiring one, so an access key reaches its API with no certificate, its
/// token a bearer, as a service account of the CLI does.
#[test]
#[ignore = "WP-07: it reaches the Authority Plane with an access key, which WP-21 removed (D33), and read the caller's own entry from `/authority/v1/rights/explain`, removed with the rights table; `whoami` reads `…/identities:whoami`, and the test's move onto a certificate is WP-07's"]
fn an_access_key_reaches_the_authority_plane_whose_listener_asks_a_certificate() {
    let dir = scratch("asking-key");
    let (ca, certificate, key) = pki(&dir);
    let (address, _) = serve(&dir, &certificate, &key, true);
    let (_, admin_key) = admin_of(&dir);
    let output = cli(
        &dir,
        &[
            "-o",
            "json",
            "--platform-endpoint",
            &format!("https://localhost:{}", address.port()),
            "--tls-ca-file",
            ca.to_str().expect("a UTF-8 path"),
            "--secret-key-file",
            admin_key.to_str().expect("a UTF-8 path"),
            "authority",
            "whoami",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let answer: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert!(
        answer["subject"]
            .as_str()
            .is_some_and(|subject| subject.ends_with("/service-account/admin")),
        "{answer}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// BUG-0494: an Authority Plane reached under a name its certificate does not carry is checked
/// against `--authority-tls-server-name`, its own, over both transports, for the token and the
/// `authority` commands alike; the planes' `--tls-server-name` is never applied to it.
#[test]
#[ignore = "WP-07: it reaches the Authority Plane with `authority service-accounts list`, whose route WP-03 removed with the accounts; the identities' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn the_authority_plane_is_checked_against_its_own_server_name() {
    let dir = scratch("server-name");
    let (ca, certificate, key) = pki(&dir);
    let (address, _trust) = serve(&dir, &certificate, &key, false);
    let admin_key = permguard_host::spaces::state_at(
        &dir.join("volume"),
        permguard_core::identifier::Kind::AuthorityPlane,
    )
    .expect("the space registry")
    .expect("the Authority Plane's space")
    .join("admin.key");
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let admin_key = admin_key.to_str().expect("a UTF-8 path").to_owned();
    // The Authority Plane is reached over https alone.
    {
        let scheme = "https";
        // The certificate names `localhost`; the address is reached by its IP.
        let endpoint = format!("{scheme}://127.0.0.1:{}", address.port());
        let run = |extra: &[&str]| {
            let mut args = vec![
                "-o",
                "json",
                "--platform-endpoint",
                &endpoint,
                "--tls-ca-file",
                &ca,
                "--secret-key-file",
                &admin_key,
            ];
            args.extend_from_slice(extra);
            args.extend_from_slice(&["authority", "service-accounts", "list"]);
            cli(&dir, &args)
        };
        let named = run(&["--authority-tls-server-name", "localhost"]);
        assert!(named.status.success(), "{scheme}: {named:?}");
        for unnamed in [&[][..], &["--tls-server-name", "localhost"][..]] {
            let refused = run(unnamed);
            assert_eq!(
                refused.status.code(),
                Some(64),
                "{scheme} {unnamed:?}: {refused:?}"
            );
            let failure: Value = serde_json::from_slice(&refused.stderr).expect("a JSON failure");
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
/// proved to be the Authority Plane the document names. One attested as another identifier, under
/// the same anchor and with the same DNS name, is refused at the handshake, the access key never
/// sent; a Platform Plane that proves another identifier is refused the same way.
#[test]
#[ignore = "WP-07: it reaches the Authority Plane with `authority service-accounts list`, whose route WP-03 removed with the accounts; the identities' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn sec_021_under_the_anchor_the_authority_plane_is_proved_before_any_credential() {
    let dir = scratch("anchored");
    let ca = permguard_host::x509::testing::Ca::new("the test's platform anchor", None);
    let anchor = dir.join("ca.pem");
    std::fs::write(&anchor, ca.pem()).expect("written");
    let anchor = anchor.to_str().expect("a UTF-8 path").to_owned();
    let platform = format!("{AUTHORITY_PLANE_ROOT}/platform-plane");
    let (platform_cert, platform_key) = attested(&dir, &ca, &platform, "platform-plane");

    for (identifier, proved) in [
        (AUTHORITY_PLANE.to_owned(), true),
        (
            format!("{AUTHORITY_PLANE_ROOT}/control-plane/billing"),
            false,
        ),
    ] {
        let at = dir.join(if proved { "proved" } else { "impostor" });
        std::fs::create_dir_all(&at).expect("a directory");
        let (certificate, key) = attested(&at, &ca, &identifier, "server");
        let (address, _) = serve(&at, &certificate, &key, false);
        let (_, admin_key) = admin_of(&at);
        let platform_at = serve_platform(&platform_cert, &platform_key, address.port());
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
                "--secret-key-file",
                admin_key.to_str().expect("a UTF-8 path"),
                "authority",
                "service-accounts",
                "list",
            ],
        );
        if proved {
            assert!(output.status.success(), "{output:?}");
            continue;
        }
        assert_eq!(output.status.code(), Some(64), "{output:?}");
        let failure: Value = serde_json::from_slice(&output.stderr).expect("a JSON failure");
        assert_eq!(failure["code"], "tls_handshake_failed", "{failure}");
        assert!(
            !at.join("tokens").exists(),
            "no token was asked of the impostor: {:?}",
            std::fs::read_dir(&at).map(|entries| entries.count())
        );
    }

    // The Platform Plane at the address proves another identifier: refused before anything.
    let (elsewhere, elsewhere_key) = attested(&dir, &ca, AUTHORITY_PLANE, "elsewhere");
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
    let failure: Value = serde_json::from_slice(&output.stderr).expect("a JSON failure");
    assert_eq!(failure["code"], "tls_handshake_failed", "{failure}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `permguard platform show` prints the Platform Plane's document, as it reads it, under the
/// anchor: the infrastructure's sources, the Authority Plane it names, its issuer, and the Audit
/// and Inventory Planes.
#[test]
fn platform_show_prints_the_document_the_platform_plane_publishes() {
    let dir = scratch("platform-show");
    let ca = permguard_host::x509::testing::Ca::new("the test's platform anchor", None);
    let anchor = dir.join("ca.pem");
    std::fs::write(&anchor, ca.pem()).expect("written");
    let platform = format!("{AUTHORITY_PLANE_ROOT}/platform-plane");
    let (certificate, key) = attested(&dir, &ca, &platform, "platform-plane");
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
        format!("{AUTHORITY_PLANE_ROOT}/audit-plane"),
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

#[test]
#[ignore = "WP-07: it manages a service account with `authority service-accounts` and gives it assignments with `authority rights set`, whose routes WP-03 removed with the accounts and the rights table; the identities' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn the_authority_commands_manage_an_account_whose_token_the_host_verifies_until_revoked() {
    let dir = scratch("commands");
    let (ca, certificate, key) = pki(&dir);
    let (address, trust) = serve(&dir, &certificate, &key, false);
    let admin_key = permguard_host::spaces::state_at(
        &dir.join("volume"),
        permguard_core::identifier::Kind::AuthorityPlane,
    )
    .expect("the space registry")
    .expect("the Authority Plane's space")
    .join("admin.key");
    let admin_access_key = std::fs::read_to_string(&admin_key)
        .expect("the administrator's key file is written at the first start")
        .lines()
        .find_map(|line| {
            line.strip_prefix("access_key:")
                .map(str::trim)
                .map(str::to_owned)
        })
        .expect("its access key");
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    // The Data Plane the tokens are asked for: the audience its listener answers as.
    let audiences =
        [permguard_core::identifier::Identifier::parse(DATA_PLANE).expect("an identifier")];
    fn on<'a>(
        token: Option<&'a str>,
        audiences: &'a [permguard_core::identifier::Identifier],
    ) -> Presented<'a> {
        Presented::new(None, token).on(ListenerProfile::Tls, audiences)
    }
    let verifier = TokenAuthenticator {
        dpop: std::sync::Arc::new(permguard_host::authz::dpop::Replica::new(
            Default::default(),
            permguard_core::Metrics::none(),
            0,
        )),
        trust: Arc::clone(&trust) as Arc<dyn Trust>,
        inner: Arc::new(PrincipalMapper::empty()),
        time: Arc::new(permguard_host::time::TimeGuard::system(
            Duration::from_secs(30),
        )),
    };

    let mut admins = Vec::new();
    // The Authority Plane is reached over https alone.
    {
        let scheme = "https";
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let run = |access_key: &str, secret: &Path, args: &[&str]| {
            let mut full = vec![
                "-o",
                "json",
                "--platform-endpoint",
                &endpoint,
                "--tls-ca-file",
                &ca,
                "--access-key",
                access_key,
                "--secret-key-file",
                secret.to_str().expect("a UTF-8 path"),
            ];
            full.extend_from_slice(args);
            let output = cli(&dir, &full);
            assert!(!printed_a_secret(&output), "{scheme}: {output:?}");
            output
        };
        let as_admin = |args: &[&str]| {
            let output = run(&admin_access_key, &admin_key, args);
            assert!(output.status.success(), "{scheme} {args:?}: {output:?}");
            serde_json::from_slice::<Value>(&output.stdout).expect("the CLI answers JSON")
        };
        let account = format!("billing-{scheme}");

        // The rights table and the roles, over this transport (Manage the rights): an entry set,
        // read, explained and removed, every change answering its revision and revocations.
        let orders = format!("{AUTHORITY_PLANE_ROOT}/application/orders-{scheme}");
        let dataplanes = format!("{AUTHORITY_PLANE_ROOT}/data-plane/");
        let zone_scope = "evaluator@plane/data/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
        let set = as_admin(&[
            "authority",
            "rights",
            "set",
            &orders,
            "--resource",
            &dataplanes,
            "--scope",
            zone_scope,
        ]);
        assert_eq!(set["answer"]["state"], "committed", "{set}");
        let got = as_admin(&["authority", "rights", "get", &orders]);
        assert_eq!(got["entry"]["grants"][0]["scopes"][0], zone_scope, "{got}");
        let explained = as_admin(&[
            "authority",
            "rights",
            "explain",
            &orders,
            "--resource",
            &format!("{AUTHORITY_PLANE_ROOT}/data-plane/billing-dp-01"),
        ]);
        assert_eq!(explained["destination"], dataplanes.as_str(), "{explained}");
        let roles = as_admin(&["authority", "roles", "list"]);
        assert!(
            roles["roles"]
                .as_array()
                .is_some_and(|roles| roles.len() > 10),
            "{roles}"
        );
        let removed = as_admin(&["authority", "rights", "delete", &orders]);
        assert_eq!(removed["changes"][0]["action"], "removed", "{removed}");
        let unknown = run(
            &admin_access_key,
            &admin_key,
            &["authority", "roles", "get", "root"],
        );
        assert!(!unknown.status.success());
        assert!(
            String::from_utf8_lossy(&unknown.stderr).contains("permission_unknown"),
            "{unknown:?}"
        );

        let created = as_admin(&[
            "authority",
            "service-accounts",
            "create",
            &account,
            "--tenant",
            "administration",
        ]);
        assert_eq!(created["account"]["name"], account.as_str(), "{created}");
        assert_eq!(
            created["account"]["identifier"],
            account_identifier(&account).as_str(),
            "{created}"
        );
        assert_eq!(created["answer"]["state"], "committed", "{created}");
        assert_eq!(created["answer"]["propagation"], "bounded", "{created}");
        admins.push(as_admin(&[
            "authority",
            "service-accounts",
            "get",
            "admin",
            "--tenant",
            "administration",
        ]));

        let secret = dir.join(format!("{account}.key"));
        let key_created = as_admin(&[
            "authority",
            "keys",
            "create",
            &account,
            "--tenant",
            "administration",
            "--secret-out",
            secret.to_str().expect("a UTF-8 path"),
        ]);
        assert_eq!(key_created["answer"]["state"], "committed", "{key_created}");
        let access_key = key_created["key"]["access_key"]
            .as_str()
            .expect("the new access key")
            .to_owned();
        assert!(access_key.starts_with("pgak_"), "{key_created}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&secret)
                .expect("written")
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "{scheme}: the secret is its owner's alone");
        }

        // The account obtains its token for a Data Plane, and the Host verifies it within what
        // the rights give there.
        let token_file = dir.join(format!("{account}.jwt"));
        let issued = run(
            &access_key,
            &secret,
            &[
                "authority",
                "token",
                "--resource",
                DATA_PLANE,
                "--out",
                token_file.to_str().expect("a UTF-8 path"),
            ],
        );
        assert!(issued.status.success(), "{scheme}: {issued:?}");
        let token = std::fs::read_to_string(&token_file).expect("the token is written");
        let Actor::Authenticated(context) = verifier
            .authenticate(&on(Some(token.trim()), &audiences))
            .expect("the Host verifies the token")
        else {
            panic!("{scheme}: authenticated");
        };
        assert_eq!(
            context.authorization_principal().to_string(),
            account_identifier(&account)
        );
        let grant = context.token().expect("a token's bearer");
        assert!(grant.permits(
            "decision.evaluate",
            &Resource::ledger(
                "data",
                permguard_core::identifier::Tenant::Application,
                "zone",
                "ledger"
            )
        ));
        assert!(!grant.permits("catalog.read", &Resource::plane("control")));

        // The rights give it no administration, so its token for the Authority Plane is refused
        // it.
        let refused = run(
            &access_key,
            &secret,
            &["authority", "service-accounts", "list"],
        );
        assert!(!refused.status.success(), "{scheme}: {refused:?}");

        // A key file names its access key, so `--secret-key-file` alone is enough: each key
        // file keeps its own token, and the account never acts with the administrator's, kept
        // the command before.
        let alone = |secret: &Path, args: &[&str]| {
            let mut full = vec![
                "-o",
                "json",
                "--platform-endpoint",
                &endpoint,
                "--tls-ca-file",
                &ca,
                "--secret-key-file",
                secret.to_str().expect("a UTF-8 path"),
            ];
            full.extend_from_slice(args);
            let output = cli(&dir, &full);
            assert!(!printed_a_secret(&output), "{scheme}: {output:?}");
            output
        };
        let listed = alone(&admin_key, &["authority", "service-accounts", "list"]);
        assert!(listed.status.success(), "{scheme}: {listed:?}");
        let refused = alone(&secret, &["authority", "service-accounts", "list"]);
        assert!(!refused.status.success(), "{scheme}: {refused:?}");
        // The refusal names who, what and where, and a denial has no class.
        let denied: Value = serde_json::from_slice(&refused.stderr).expect("a JSON failure");
        assert_eq!(denied["code"], "forbidden", "{denied}");
        assert!(denied.get("class").is_none(), "{denied}");
        assert_eq!(
            denied["message"],
            format!(
                "the token of `{}` carries no scope for `identities.read` on the resource asked",
                account_identifier(&account)
            ),
            "{denied}"
        );

        // A wrong secret names the access key and every cause `invalid_client` covers.
        let wrong = dir.join(format!("{account}-wrong.key"));
        std::fs::write(
            &wrong,
            format!(
                "access_key: {access_key}\nsecret_key: pgsk_{}\n",
                "A".repeat(43)
            ),
        )
        .expect("written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&wrong, std::fs::Permissions::from_mode(0o600)).expect("0600");
        }
        let unaccepted = alone(&wrong, &["authority", "whoami"]);
        assert!(!unaccepted.status.success(), "{scheme}: {unaccepted:?}");
        let unaccepted: Value = serde_json::from_slice(&unaccepted.stderr).expect("JSON");
        assert_eq!(unaccepted["code"], "invalid_client", "{unaccepted}");
        assert_eq!(
            unaccepted["message"],
            format!(
                "the Authority Plane did not accept the access key {access_key}: its secret key \
                 does not match, the key is unknown, expired or deleted, or its account is \
                 suspended"
            ),
            "{unaccepted}"
        );
        // Wrong secrets past the key's 60 a minute never use up its budget: each stays
        // `invalid_client`, and the right secret obtains its token after them (BUG-0334).
        for attempt in 0..61 {
            let refused = alone(&wrong, &["authority", "whoami"]);
            let refused: Value = serde_json::from_slice(&refused.stderr).expect("JSON");
            assert_eq!(
                refused["code"], "invalid_client",
                "{scheme}: attempt {attempt}: {refused}"
            );
        }

        // `whoami` names the token in use, never shows it.
        let whoami = |secret: &Path| {
            let output = alone(secret, &["authority", "whoami"]);
            assert!(output.status.success(), "{scheme}: {output:?}");
            serde_json::from_slice::<Value>(&output.stdout).expect("JSON")
        };
        let kept = whoami(&secret);
        assert_eq!(
            kept["subject"],
            account_identifier(&account).as_str(),
            "{kept}"
        );
        assert_eq!(kept["tenant"]["id"], "administration", "{kept}");
        assert_eq!(kept["client_id"], access_key.as_str(), "{kept}");
        assert_eq!(kept["resource"], AUTHORITY_PLANE, "{kept}");
        assert_eq!(kept["source"], "client", "{kept}");
        assert_eq!(
            kept["authorization_details"][0]["selector"], "plane/authority",
            "{kept}"
        );
        // From its own entry, read without `identities.read`: the roles that give those elements.
        assert_eq!(
            kept["entry"],
            account_identifier(&account).as_str(),
            "{kept}"
        );
        assert_eq!(kept["scopes"][0], "auditor@plane/authority", "{kept}");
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

        // `req1-iam-community.md` CLI, Roles (Who reads the role): `whoami --resource` asks the
        // token toward that destination and prints its subject, tenant, attestation, destination,
        // elements and operations, and, from its own entry, the roles that give them; a token
        // toward one destination is kept apart from the Authority Plane's.
        let toward = alone(&secret, &["authority", "whoami", "--resource", DATA_PLANE]);
        assert!(toward.status.success(), "{scheme}: {toward:?}");
        let toward: Value = serde_json::from_slice(&toward.stdout).expect("JSON");
        assert_eq!(
            toward["subject"],
            account_identifier(&account).as_str(),
            "{toward}"
        );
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
            toward["scopes"],
            serde_json::json!(["evaluator@plane/data/*"]),
            "{toward}"
        );
        assert_ne!(toward["kept_in"], kept["kept_in"], "{toward}");
        let mut terminal = vec![
            "--platform-endpoint",
            &endpoint,
            "--tls-ca-file",
            &ca,
            "--secret-key-file",
            secret.to_str().expect("a UTF-8 path"),
            "authority",
            "whoami",
            "--resource",
            DATA_PLANE,
        ];
        let printed = cli(&dir, &terminal);
        let printed = String::from_utf8_lossy(&printed.stdout).into_owned();
        for line in [
            format!("sub:        {}", account_identifier(&account)),
            "tenant:     administration, type administration".to_owned(),
            format!("attested:   an access key, {access_key}"),
            format!("resource:   {DATA_PLANE}"),
            "scopes:     evaluator@plane/data/*".to_owned(),
            "operations: decision.evaluate".to_owned(),
        ] {
            assert!(printed.contains(&line), "{scheme}: `{line}` in {printed}");
        }
        terminal.truncate(terminal.len() - 2);
        let printed = cli(&dir, &terminal);
        let printed = String::from_utf8_lossy(&printed.stdout).into_owned();
        assert!(
            printed.contains(&format!("resource:   {AUTHORITY_PLANE}"))
                && printed.contains("scopes:     auditor@plane/authority"),
            "{scheme}: {printed}"
        );

        // Its own bearer revokes it, without `tokens.revoke`, and it is kept no more.
        let revoked = alone(&secret, &["authority", "token", "revoke"]);
        assert!(revoked.status.success(), "{scheme}: {revoked:?}");
        let revoked: Value = serde_json::from_slice(&revoked.stdout).expect("JSON");
        assert_eq!(revoked["token"]["jti"], kept_jti.as_str(), "{revoked}");
        assert_eq!(revoked["token"]["status"], "invalid", "{revoked}");
        assert_eq!(revoked["answer"]["tokens_revoked"], 1, "{revoked}");
        assert!(!kept_in.exists(), "{scheme}: a revoked token is not kept");

        // The next command obtains another; forgetting drops it, once.
        let renewed = whoami(&secret);
        assert_ne!(renewed["jti"], kept_jti.as_str(), "{renewed}");
        // Another token's `jti` stays `tokens.revoke`'s: refused, and nothing about that token
        // is told (BUG-0333 AC4). The kept token asks, so no token is obtained.
        let other = jti_of(token.trim());
        let foreign = alone(&secret, &["authority", "tokens", "revoke", &other]);
        assert!(!foreign.status.success(), "{scheme}: {foreign:?}");
        let foreign_said = String::from_utf8_lossy(&foreign.stderr).into_owned();
        assert!(
            foreign_said.contains("forbidden"),
            "{scheme}: {foreign_said}"
        );
        assert!(!foreign_said.contains(&other), "{scheme}: {foreign_said}");
        for forgotten in [true, false] {
            let output = alone(&secret, &["authority", "token", "forget"]);
            assert!(output.status.success(), "{scheme}: {output:?}");
            let output: Value = serde_json::from_slice(&output.stdout).expect("JSON");
            assert_eq!(output["forgotten"], forgotten, "{output}");
        }
        let nothing = alone(&secret, &["authority", "token", "revoke"]);
        assert!(nothing.status.success(), "{scheme}: {nothing:?}");
        let nothing: Value = serde_json::from_slice(&nothing.stdout).expect("JSON");
        assert!(nothing["revoked"].is_null(), "{nothing}");

        // A kept token revoked elsewhere is refused, the refusal drops it, and the call is sent
        // once more with a new token (D-WP41-3): what answers is that token's rights, which give
        // this account no `identities.read`.
        let again = whoami(&secret);
        let again_jti = again["jti"].as_str().expect("a jti").to_owned();
        as_admin(&["authority", "tokens", "revoke", &again_jti]);
        let refused = alone(&secret, &["authority", "service-accounts", "list"]);
        assert!(!refused.status.success(), "{scheme}: {refused:?}");
        let refused: Value = serde_json::from_slice(&refused.stderr).expect("JSON");
        assert_eq!(refused["code"], "forbidden", "{refused}");
        assert!(kept_in.exists(), "{scheme}: the new token is kept");
        let renewed = whoami(&secret);
        let renewed_jti = renewed["jti"].as_str().expect("a jti").to_owned();
        assert_ne!(renewed_jti, again_jti);

        // The token the CLI keeps revoked by a change elsewhere: the next command meets `the
        // access token is not valid`, drops it, asks a new one once, and succeeds (D-WP41-3).
        as_admin(&["authority", "tokens", "revoke", &renewed_jti]);
        let succeeded = whoami(&secret);
        assert_ne!(succeeded["jti"], renewed_jti.as_str(), "{succeeded}");

        // Listed by its account, never shown; revoked by its `jti`, and the Host refuses it.
        // Seven: the one written to the file, the one the refused call obtained and its own bearer
        // revoked, the one `whoami --resource` asked toward the Data Plane, the one forgotten,
        // the one revoked elsewhere, the one the refused call obtained again, revoked in turn, and
        // the one `whoami` obtained once it was refused.
        let listed = as_admin(&[
            "authority",
            "tokens",
            "list",
            "--tenant",
            "administration",
            "--account",
            &account,
        ]);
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
                .authenticate(&on(Some(token.trim()), &audiences))
                .is_err(),
            "{scheme}: a revoked token is refused at once on this Host"
        );
        let invalid = as_admin(&["authority", "tokens", "list", "--status", "invalid"]);
        assert!(invalid.to_string().contains(&jti), "{invalid}");

        let obtain = |name: &str| {
            let file = dir.join(format!("{account}-{name}.jwt"));
            let issued = run(
                &access_key,
                &secret,
                &[
                    "authority",
                    "token",
                    "--resource",
                    DATA_PLANE,
                    "--out",
                    file.to_str().expect("a UTF-8 path"),
                ],
            );
            assert!(issued.status.success(), "{scheme}: {issued:?}");
            std::fs::read_to_string(&file)
                .expect("the token is written")
                .trim()
                .to_owned()
        };
        let verifies = |token: &str| verifier.authenticate(&on(Some(token), &audiences)).is_ok();

        // A suspension's tokens end for good: resuming obtains new ones and never brings the
        // old back (BUG-0340).
        let before = obtain("before-suspension");
        assert!(verifies(&before), "{scheme}");
        as_admin(&[
            "authority",
            "service-accounts",
            "suspend",
            &account,
            "--tenant",
            "administration",
        ]);
        assert!(!verifies(&before), "{scheme}: suspended");
        as_admin(&[
            "authority",
            "service-accounts",
            "resume",
            &account,
            "--tenant",
            "administration",
        ]);
        assert!(
            !verifies(&before),
            "{scheme}: still refused after the resume"
        );
        assert!(
            verifies(&obtain("after-resume")),
            "{scheme}: a new token serves"
        );

        // The account goes with its keys.
        as_admin(&[
            "authority",
            "service-accounts",
            "delete",
            &account,
            "--tenant",
            "administration",
        ]);
        let gone = run(
            &admin_access_key,
            &admin_key,
            &[
                "authority",
                "service-accounts",
                "get",
                &account,
                "--tenant",
                "administration",
            ],
        );
        assert!(!gone.status.success(), "{scheme}: {gone:?}");
    }
    assert_eq!(admins[0]["name"], "admin");
}

/// The administrator's access key and the file of its secret, as the first start wrote them.
fn admin_of(dir: &Path) -> (String, PathBuf) {
    let admin_key = permguard_host::spaces::state_at(
        &dir.join("volume"),
        permguard_core::identifier::Kind::AuthorityPlane,
    )
    .expect("the space registry")
    .expect("the Authority Plane's space")
    .join("admin.key");
    let access_key = std::fs::read_to_string(&admin_key)
        .expect("the administrator's key file is written at the first start")
        .lines()
        .find_map(|line| {
            line.strip_prefix("access_key:")
                .map(str::trim)
                .map(str::to_owned)
        })
        .expect("its access key");
    (access_key, admin_key)
}

/// `authority rights` over REST and gRPC (Manage the rights): a removal that widens is refused
/// `assignment_widening` naming what would apply, passes with `--allow-widen`; a moved Data Plane gets
/// its new Control Plane only through `--barrier`; and the table exported is applied back, with
/// `--dry-run` applying nothing, `--prune` removing what the file lacks, and an export moved on
/// refused.
#[test]
#[ignore = "WP-07: it drives `authority rights`, whose routes WP-03 removed with the rights table; the assignments' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn the_rights_commands_widen_cross_a_barrier_export_and_apply_over_both_transports() {
    let dir = scratch("rights");
    let (ca, certificate, key) = pki(&dir);
    let (address, _) = serve(&dir, &certificate, &key, false);
    let (admin_access_key, admin_key) = admin_of(&dir);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let zone = "0198f2aa-0000-7000-8000-000000000010";
    let dataplanes = format!("{AUTHORITY_PLANE_ROOT}/data-plane/");
    let billing = format!("{AUTHORITY_PLANE_ROOT}/control-plane/billing");
    let payments = format!("{AUTHORITY_PLANE_ROOT}/control-plane/payments");
    let applications = format!("{AUTHORITY_PLANE_ROOT}/application/tenants/application/");
    let native = "evaluator@plane/data/tenant/application/profile/native/*";
    let member =
        format!("data-plane-member@plane/control/tenant/application/profile/native/zone/{zone}/*");
    // The Authority Plane is reached over https alone.
    {
        let scheme = "https";
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let run = |args: &[&str]| {
            let mut full = vec![
                "-o",
                "json",
                "--platform-endpoint",
                &endpoint,
                "--tls-ca-file",
                &ca,
                "--access-key",
                &admin_access_key,
                "--secret-key-file",
                admin_key.to_str().expect("a UTF-8 path"),
            ];
            full.extend_from_slice(args);
            cli(&dir, &full)
        };
        let ok = |args: &[&str]| {
            let output = run(args);
            assert!(output.status.success(), "{scheme} {args:?}: {output:?}");
            serde_json::from_slice::<Value>(&output.stdout).expect("the CLI answers JSON")
        };
        let refused = |args: &[&str]| {
            let output = run(args);
            assert!(!output.status.success(), "{scheme} {args:?}: {output:?}");
            String::from_utf8_lossy(&output.stderr).into_owned()
        };

        // Widening: every application of the tenant reads billing's ledgers, invoices did not.
        let invoices = format!("{applications}invoices-{scheme}");
        ok(&[
            "authority",
            "rights",
            "set",
            &applications,
            "--resource",
            &dataplanes,
            "--scope",
            native,
        ]);
        ok(&[
            "authority",
            "rights",
            "set",
            &applications,
            "--resource",
            &billing,
            "--scope",
            "ledger-reader@plane/control/tenant/application/profile/native/*",
        ]);
        ok(&[
            "authority",
            "rights",
            "set",
            &invoices,
            "--resource",
            &dataplanes,
            "--scope",
            native,
        ]);
        let widening = refused(&["authority", "rights", "delete", &invoices]);
        assert!(
            widening.contains("assignment_widening"),
            "{scheme}: {widening}"
        );
        assert!(widening.contains(&billing), "{scheme}: {widening}");
        let widened = ok(&["authority", "rights", "delete", &invoices, "--allow-widen"]);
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
        ok(&[
            "authority",
            "rights",
            "set",
            &dp,
            "--resource",
            &billing,
            "--scope",
            &member,
        ]);
        ok(&["authority", "rights", "delete", &dp, "--resource", &billing]);
        let unmet = refused(&[
            "authority",
            "rights",
            "set",
            &dp,
            "--resource",
            &payments,
            "--scope",
            &member,
        ]);
        assert!(unmet.contains("barrier_unmet"), "{scheme}: {unmet}");
        let early = refused(&[
            "authority",
            "rights",
            "set",
            &dp,
            "--resource",
            &payments,
            "--scope",
            &member,
            "--barrier",
            "expired",
            "--expire-after",
            "600",
        ]);
        assert!(early.contains("barrier_unmet"), "{scheme}: {early}");
        let moved = ok(&[
            "authority",
            "rights",
            "set",
            &dp,
            "--resource",
            &payments,
            "--scope",
            &member,
            "--barrier",
            "stopped",
        ]);
        assert_eq!(moved["answer"]["state"], "committed", "{moved}");

        // Exported, applied back: a dry run applies nothing, `--prune` removes what the file lacks.
        let file = dir.join(format!("rights-{scheme}.yaml"));
        let exported = ok(&[
            "authority",
            "rights",
            "export",
            "--out",
            file.to_str().expect("a UTF-8 path"),
        ]);
        assert!(
            exported["entries"]
                .as_u64()
                .is_some_and(|entries| entries > 0),
            "{exported}"
        );
        let text = std::fs::read_to_string(&file).expect("the export is written");
        assert!(text.contains("version: 1"), "{text}");
        let dry = ok(&[
            "authority",
            "rights",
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
        document["rights"]
            .as_array_mut()
            .expect("entries")
            .retain(|entry| entry["identifier"] != dp.as_str());
        let pruned_file = dir.join(format!("rights-{scheme}-pruned.yaml"));
        std::fs::write(
            &pruned_file,
            serde_norway::to_string(&document).expect("YAML"),
        )
        .expect("written");
        let pruned = ok(&[
            "authority",
            "rights",
            "apply",
            "--file",
            pruned_file.to_str().expect("a UTF-8 path"),
            "--prune",
        ]);
        assert!(
            pruned["changes"].as_array().is_some_and(|changes| {
                changes.iter().all(|change| {
                    change["identifier"] == dp.as_str() && change["action"] == "removed"
                })
            }),
            "{scheme}: {pruned}"
        );
        let gone = refused(&["authority", "rights", "get", &dp]);
        assert!(gone.contains("not_found"), "{scheme}: {gone}");
        let moved_on = refused(&[
            "authority",
            "rights",
            "apply",
            "--file",
            file.to_str().expect("a UTF-8 path"),
        ]);
        assert!(
            moved_on.contains("revision_conflict"),
            "{scheme}: {moved_on}"
        );
    }
}

/// `authority rights bootstrap --volume`, offline (Manage the rights, `bootstrap`): the first
/// administrator and the Identity Source that proves him, inside the Authority Plane's own
/// namespace read from its credential, never another trust domain's identifier nor a service
/// account, and never a retired source.
#[test]
fn rights_bootstrap_gives_the_first_administrator_offline_inside_its_namespace() {
    use permguard_authority_plane::identity_sources::local::LocalSources;
    use permguard_authority_plane::identity_sources::{IdentitySource, SourceRef, SourceState};
    use permguard_authority_plane::ports::{IdentitySourceRegistry as _, SourcesChange};
    use permguard_authority_plane::state::Table as _;

    let dir = scratch("bootstrap");
    let root = dir.join("volume");
    let open_state = || {
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        // Laid out at version 1, as the Authority Plane's first start lays it out.
        permguard_host::storage::layout::Layout::open(
            &volume,
            permguard_authority_plane::layout::SUBSYSTEM,
        )
        .and_then(|layout| layout.declare(permguard_authority_plane::layout::VERSION, 1))
        .expect("laid out");
        let plane = permguard_host::spaces::state_dir(&root, &authority_space(&volume))
            .expect("the Authority Plane's directory");
        let options = volume.journal_options(permguard_host::storage::journal::Options::default());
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
    let (attested, _) = credential(&dir);
    let development = root.join(permguard_host::credential::AUTHORITY_PLANE.development.0);
    std::fs::create_dir_all(development.parent().expect("a directory")).expect("created");
    std::fs::copy(&attested, &development).expect("copied");
    let (ca, _, _) = pki(&dir);
    let authority = dir.join("localhost-ca.yml");
    std::fs::write(
        &authority,
        format!(
            "name: localhost-ca\nkind: x509\nanchor: {{ file: {} }}\n",
            ca.display()
        ),
    )
    .expect("written");
    let bootstrap = |identifier: &str| {
        cli(
            &dir,
            &[
                "-o",
                "json",
                "authority",
                "rights",
                "bootstrap",
                "--identifier",
                identifier,
                "--authority",
                authority.to_str().expect("a UTF-8 path"),
                "--volume",
                root.to_str().expect("a UTF-8 path"),
            ],
        )
    };
    let mario = format!("{AUTHORITY_PLANE}/tenants/administration/identity/mario");
    let elsewhere = bootstrap(
        "permguard://pluto.com/global/local/authority-plane/tenants/administration/identity/mario",
    );
    assert!(!elsewhere.status.success(), "{elsewhere:?}");
    assert!(
        String::from_utf8_lossy(&elsewhere.stderr).contains("not a principal of"),
        "{elsewhere:?}"
    );
    let account = bootstrap(&format!(
        "{AUTHORITY_PLANE}/tenants/administration/workload/ops"
    ));
    assert!(!account.status.success(), "{account:?}");
    let given = bootstrap(&mario);
    assert!(given.status.success(), "{given:?}");
    let given: Value = serde_json::from_slice(&given.stdout).expect("JSON");
    assert_eq!(
        given["sources"],
        serde_json::json!(["administration/localhost-ca"]),
        "{given}"
    );
    assert_eq!(given["identities"], serde_json::json!(["mario"]), "{given}");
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
            holds(day, &host_id),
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
        permguard_authority_plane::identities::DIRECTORY,
        options,
    )
    .expect("the identities open");
    let held = identities
        .get("administration/mario")
        .expect("read")
        .expect("mario's identity");
    assert_eq!(held.identifier.to_string(), mario);
    assert_eq!(held.subject.as_deref(), Some(mario.as_str()));
    assert_eq!(
        held.sources
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["administration/localhost-ca"]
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
            tenant: permguard_core::identifier::Tenant::Administration,
            name: "localhost-ca".to_owned(),
        })
        .expect("read")
        .expect("the source set");
    assert_eq!(held.state, SourceState::Active);
    sources
        .change(
            None,
            SourcesChange {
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
    let retired = bootstrap(&mario);
    assert!(!retired.status.success(), "{retired:?}");
    assert!(
        String::from_utf8_lossy(&retired.stderr).contains("retired"),
        "{retired:?}"
    );
}

/// `acme-ca`, an authority of the operators' certificates, and the certificate it issued to
/// [`MARIO`], its one URI SAN his identifier: the CA's path, the certificate's, its key's and its
/// DER.
fn acme_ca(dir: &Path) -> (PathBuf, PathBuf, PathBuf, Vec<u8>) {
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "acme-ca");
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let ca = params.self_signed(&ca_key).expect("self-signed");
    let issuer = rcgen::Issuer::from_params(&params, &ca_key);
    let mut operator = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    operator.subject_alt_names = vec![rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(MARIO).expect("a URI"),
    )];
    operator.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let certificate = operator.signed_by(&key, &issuer).expect("signed");
    let write = |name: &str, text: &str| {
        let path = dir.join(name);
        std::fs::write(&path, text).expect("written");
        path
    };
    let key_file = write("mario.key", &key.serialize_pem());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).expect("0600");
    }
    (
        write("acme-ca.pem", &ca.pem()),
        write("mario.pem", &certificate.pem()),
        key_file,
        certificate.der().to_vec(),
    )
}

/// `req1-iam-community.md` Example 3 and CL CLI ("Use `credential.cert`, `credential.key` and
/// `credential.key_ref` as the credential at the token endpoint"): with `--credential-cert` and
/// `--credential-key` alone, the CLI obtains its token from the Authority Plane with the certificate,
/// bound to it by `cnf.x5t#S256` on a listener that asks for a certificate, and the call made with
/// it succeeds: `authority whoami` prints the operator, attested by `acme-ca` with
/// `tls_client_auth`, and his roles, at the Authority Plane the Platform Plane names.
#[test]
#[ignore = "WP-07: it reaches the Authority Plane as an administrator whose key file the first start no longer writes (D33); the test's move onto a certificate and the CLI's `identity-sources` commands is WP-07's"]
fn example_3_a_certificate_obtains_a_token_bound_to_it_and_the_call_succeeds() {
    use base64::Engine as _;
    let dir = scratch("certificate");
    let (ca, certificate, key) = pki(&dir);
    let (address, _) = serve(&dir, &certificate, &key, true);
    let (acme, mario, mario_key, mario_der) = acme_ca(&dir);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();

    // Once, as the administrator: the Authority Plane trusts acme-ca for its operators, the
    // administrator's token asked and sent by the client library, as a Host's would be.
    {
        use permguard_client::authority::{IdentitySource, SourceTerms};
        use permguard_client::narrate::Silent;
        use permguard_client::tls::{Credential, TlsOptions};
        let endpoint = format!("https://localhost:{}", address.port());
        let none = TlsOptions {
            ca_file: Some(PathBuf::from(&ca)),
            ..TlsOptions::default()
        };
        let token = admin_token(&endpoint, &ca, &dir);
        let mut settings = serde_json::Map::new();
        settings.insert(
            "anchor".to_owned(),
            serde_json::json!({ "pem": std::fs::read_to_string(&acme).expect("the CA reads") }),
        );
        permguard_client::authority::management(
            &endpoint,
            &TlsOptions {
                token: Some(Credential::new(token.into_bytes())),
                ..none
            },
            Box::new(Silent),
        )
        .expect("the Authority Plane's management")
        .create_identity_source(
            "",
            "administration",
            &IdentitySource {
                name: "acme-ca".to_owned(),
                kind: "x509".to_owned(),
                state: None,
                settings,
            },
            &SourceTerms::default(),
        )
        .unwrap_or_else(|failure| panic!("acme-ca is registered: {}", failure.detail));
    }

    let thumbprint = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(ring::digest::digest(&ring::digest::SHA256, &mario_der));
    // The Authority Plane is reached over https alone, where the Platform Plane names it.
    {
        let scheme = "https";
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let as_mario = |args: &[&str]| {
            let mut full = vec![
                "-o",
                "json",
                "--platform-endpoint",
                &endpoint,
                "--tls-ca-file",
                &ca,
                "--credential-cert",
                mario.to_str().expect("a UTF-8 path"),
                "--credential-key",
                mario_key.to_str().expect("a UTF-8 path"),
            ];
            full.extend_from_slice(args);
            let output = cli(&dir, &full);
            assert!(output.status.success(), "{scheme} {args:?}: {output:?}");
            assert!(!printed_a_secret(&output), "{scheme}: {output:?}");
            output
        };
        let file = dir.join(format!("mario-{scheme}.jwt"));
        as_mario(&[
            "authority",
            "token",
            "--out",
            file.to_str().expect("a UTF-8 path"),
        ]);
        let token = std::fs::read_to_string(&file).expect("the token is written");
        let claims =
            permguard_host::authz::access_tokens::claims_of(token.trim()).expect("the claims read");
        assert_eq!(claims["sub"], MARIO, "{scheme}: {claims}");
        assert_eq!(claims["aud"], AUTHORITY_PLANE, "{scheme}: {claims}");
        assert_eq!(
            claims["cnf"],
            serde_json::json!({ "x5t#S256": thumbprint }),
            "{scheme}: bound to the certificate it was asked with: {claims}"
        );

        let whoami = as_mario(&["authority", "whoami"]);
        let whoami: Value = serde_json::from_slice(&whoami.stdout).expect("JSON");
        assert_eq!(whoami["subject"], MARIO, "{scheme}: {whoami}");
        assert_eq!(whoami["attestation"]["authority"], "acme-ca", "{whoami}");
        assert_eq!(
            whoami["attestation"]["method"], "tls_client_auth",
            "{whoami}"
        );
        assert_eq!(whoami["resource"], AUTHORITY_PLANE, "{whoami}");
        assert_eq!(
            whoami["scopes"],
            serde_json::json!(["auditor@plane/authority"]),
            "{scheme}: his roles, read from his own entry with the bound token: {whoami}"
        );
    }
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
    let subject = "permguard://localhost/global/local/authority-plane/tenants/administration/workload/billing";
    let token = format!(
        "{}.{}.c2lnbmF0dXJl",
        encode(serde_json::json!({ "alg": "EdDSA", "typ": "at+jwt" })),
        encode(serde_json::json!({
            "jti": "j-1",
            "sub": subject,
            "aud": "permguard://localhost/global/local/authority-plane",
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
    // An Authority Plane that does not answer: nothing listens on the port.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let closed = listener.local_addr().expect("its address").port();
    drop(listener);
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

/// The development administrator's token, asked with its certificate by the client library, as a
/// Host's would be: what the library's calls over gRPC carry, bound to that certificate.
fn admin_token(endpoint: &str, ca: &str, dir: &Path) -> String {
    use permguard_client::authority::TokenAsk;
    use permguard_client::narrate::Silent;
    use permguard_client::tls::TlsOptions;
    let tls = dir.join("volume").join("tls");
    permguard_client::authority::client(
        endpoint,
        &TlsOptions {
            ca_file: Some(PathBuf::from(ca)),
            cert_file: Some(tls.join("administrator.pem")),
            key_file: Some(tls.join("administrator.key")),
            ..TlsOptions::default()
        },
        Box::new(Silent),
    )
    .expect("the Authority Plane's client")
    .issue_token(&TokenAsk {
        client_id: permguard_host::credential::DEVELOPMENT_PEOPLE[0]
            .identifier
            .to_owned(),
        ..TokenAsk::default()
    })
    .unwrap_or_else(|failure| panic!("the administrator's token: {}", failure.detail))
    .access_token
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

/// `req1-iam-community.md` Trust the CA at the Authority Plane (owners, states, No fallback, export
/// and `--prune`), CL CLI (`authority attestations …`: "New: … Trust the CA at the Authority
/// Plane"), CL Authority Plane (`AttestationService`, `/authority/v1/attestations`): the family
/// through the CLI over REST, and the same routes over gRPC through the client library, each
/// answering what it changed: an authority set, listed, read, disabled, enabled, retired once its
/// prefixes may pass on; exported to a new file and applied back, a dry run changing nothing and
/// `--prune` retiring what the file lacks; `trust_widening`, `identity_source_forbidden` and
/// `revision_conflict` answered by their codes.
#[test]
#[ignore = "WP-07: it reaches the Authority Plane as an administrator whose key file the first start no longer writes (D33); the test's move onto a certificate and the CLI's `identity-sources` commands is WP-07's"]
fn the_attestations_commands_set_disable_retire_export_and_apply_over_both_transports() {
    use permguard_client::authority::{ApplyTerms, IdentitySource, SourceTerms};
    use permguard_host::x509::testing::Ca;
    let dir = scratch("attestations");
    let (ca, certificate, key) = pki(&dir);
    let (address, _) = serve(&dir, &certificate, &key, false);
    let (admin_access_key, admin_key) = admin_of(&dir);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let (acme, _, _, _) = acme_ca(&dir);
    let operators = format!("{AUTHORITY_PLANE}/tenants/administration/identity/");
    let endpoint = format!("https://localhost:{}", address.port());
    let run = |args: &[&str]| {
        let mut full = vec![
            "-o",
            "json",
            "--platform-endpoint",
            &endpoint,
            "--tls-ca-file",
            &ca,
            "--access-key",
            &admin_access_key,
            "--secret-key-file",
            admin_key.to_str().expect("a UTF-8 path"),
        ];
        full.extend_from_slice(args);
        cli(&dir, &full)
    };
    let ok = |args: &[&str]| {
        let output = run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        serde_json::from_slice::<Value>(&output.stdout).expect("the CLI answers JSON")
    };
    let refused = |args: &[&str], code: &str| {
        let output = run(args);
        assert!(!output.status.success(), "{args:?}: {output:?}");
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(said.contains(code), "{args:?}: {said}");
    };
    let path = |file: &Path| file.to_str().expect("a UTF-8 path").to_owned();

    // Over REST, through the CLI: the operators' CA beside a shorter one of the whole tenant.
    let root = Ca::new("acme root", None);
    let root_pem = dir.join("acme-root.pem");
    std::fs::write(&root_pem, root.pem()).expect("written");
    let set = ok(&[
        "authority",
        "attestations",
        "set",
        "--file",
        &path(&authority_yaml(&dir, "acme-root", &root_pem)),
    ]);
    assert_eq!(set["answer"]["state"], "committed", "{set}");
    let set = ok(&[
        "authority",
        "attestations",
        "set",
        "--file",
        &path(&authority_yaml(&dir, "acme-ca", &acme)),
    ]);
    assert_eq!(set["authority"]["state"], "active", "{set}");
    let revision = set["answer"]["revision"].as_u64().expect("a revision");
    let listed = ok(&["authority", "attestations", "list"]);
    let ids: Vec<&str> = listed["authorities"]
        .as_array()
        .expect("authorities")
        .iter()
        .filter_map(|authority| authority["id"].as_str())
        .collect();
    assert!(
        ids.contains(&"acme-ca") && ids.contains(&"acme-root"),
        "{listed}"
    );
    let got = ok(&["authority", "attestations", "get", "acme-ca"]);
    assert_eq!(got["authority"]["prefixes"][0], operators.as_str(), "{got}");
    assert_eq!(got["revision"], revision, "{got}");

    // A change made against a revision moved on is refused; disabled and enabled again.
    refused(
        &[
            "authority",
            "attestations",
            "disable",
            "acme-ca",
            "--expected-revision",
            &(revision - 1).to_string(),
        ],
        "revision_conflict",
    );
    let disabled = ok(&[
        "authority",
        "attestations",
        "disable",
        "acme-ca",
        "--expected-revision",
        &revision.to_string(),
    ]);
    assert_eq!(disabled["authority"]["state"], "disabled", "{disabled}");
    let got = ok(&["authority", "attestations", "get", "acme-ca"]);
    assert_eq!(got["authority"]["state"], "disabled", "{got}");
    let enabled = ok(&["authority", "attestations", "enable", "acme-ca"]);
    assert_eq!(enabled["authority"]["state"], "active", "{enabled}");

    // A tenant's authority holds prefixes of its tenant only.
    refused(
        &[
            "authority",
            "attestations",
            "set",
            "--file",
            &path(&authority_yaml(&dir, "corporate-ca", &root_pem)),
            "--tenant",
            "application",
        ],
        "identity_source_forbidden",
    );

    // Exported to a new file, never over one; applied back: a dry run changes nothing.
    let exported_file = dir.join("platform-authorities.yaml");
    let exported = ok(&[
        "authority",
        "attestations",
        "export",
        "--out",
        &path(&exported_file),
    ]);
    assert_eq!(exported["authorities"], 2, "{exported}");
    assert_eq!(exported["owner"], "platform", "{exported}");
    let again = run(&[
        "authority",
        "attestations",
        "export",
        "--out",
        &path(&exported_file),
    ]);
    assert_eq!(again.status.code(), Some(64), "{again:?}");
    let dry = ok(&[
        "authority",
        "attestations",
        "apply",
        "--file",
        &path(&exported_file),
        "--dry-run",
    ]);
    assert_eq!(dry["answer"]["state"], "dry_run", "{dry}");
    assert!(
        dry["changes"].as_array().is_some_and(Vec::is_empty),
        "{dry}"
    );

    // Retiring the operators' CA with its prefixes released passes them to the shorter one:
    // refused without `--allow-widen`, retired with it.
    refused(
        &[
            "authority",
            "attestations",
            "retire",
            "acme-ca",
            "--release",
        ],
        "trust_widening",
    );
    let retired = ok(&[
        "authority",
        "attestations",
        "retire",
        "acme-ca",
        "--release",
        "--allow-widen",
    ]);
    assert_eq!(retired["authority"]["state"], "retired", "{retired}");
    assert_eq!(
        retired["prefixes"][0]["after"], "platform/acme-root",
        "{retired}"
    );

    // The export of before, applied back: a retired authority is never brought back.
    refused(
        &[
            "authority",
            "attestations",
            "apply",
            "--file",
            &path(&exported_file),
        ],
        "apply never brings it back",
    );

    // Over gRPC, through the client library: the same calls, the same answers.
    let token = admin_token(&endpoint, &ca, &dir);
    let grpc = permguard_client::authority::management(
        &format!("grpcs://localhost:{}", address.port()),
        &permguard_client::tls::TlsOptions {
            ca_file: Some(PathBuf::from(&ca)),
            token: Some(permguard_client::tls::Credential::new(token.into_bytes())),
            ..permguard_client::tls::TlsOptions::default()
        },
        Box::new(permguard_client::narrate::Silent),
    )
    .expect("the Authority Plane over gRPC");
    let listed = grpc
        .identity_sources("administration", None)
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
    let mut settings = serde_json::Map::new();
    settings.insert(
        "anchor".to_owned(),
        serde_json::json!({ "pem": Ca::new("acme grpc", None).pem() }),
    );
    let narrow = IdentitySource {
        name: "acme-grpc".to_owned(),
        kind: "x509".to_owned(),
        state: None,
        settings,
    };
    let set = grpc
        .create_identity_source(
            "grpc-set-1",
            "administration",
            &narrow,
            &SourceTerms::default(),
        )
        .expect("created over gRPC");
    assert_eq!(set.answer.state, "committed");
    let got = grpc
        .identity_source("administration", "acme-grpc")
        .expect("got over gRPC");
    assert_eq!(
        got.identity_source.settings["anchor"],
        narrow.settings["anchor"]
    );
    let disabled = grpc
        .set_identity_source_enabled(
            "grpc-disable-1",
            "administration",
            "acme-grpc",
            false,
            &SourceTerms::default(),
        )
        .expect("disabled over gRPC");
    assert_eq!(disabled.identity_source.state.as_deref(), Some("disabled"));
    let stale = grpc
        .set_identity_source_enabled(
            "grpc-enable-1",
            "administration",
            "acme-grpc",
            true,
            &SourceTerms {
                expected_revision: Some(got.revision),
                ..SourceTerms::default()
            },
        )
        .expect_err("a revision moved on");
    assert_eq!(stale.reason, "revision_conflict", "{}", stale.detail);
    let forbidden = grpc
        .create_identity_source(
            "grpc-set-2",
            "application",
            &IdentitySource {
                name: "corporate-ca".to_owned(),
                ..narrow.clone()
            },
            &SourceTerms::default(),
        )
        .expect_err("the same CA in another tenant names no identifier of it");
    assert!(
        matches!(
            forbidden.reason.as_str(),
            "identity_source_forbidden" | "forbidden"
        ),
        "{}",
        forbidden.detail
    );
    let document = grpc
        .export_identity_sources("administration")
        .expect("exported over gRPC");
    assert_eq!(document.tenant, "administration");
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

/// D-875 (settled), D-196; `req1-iam-community.md` Trust the CA at the Authority Plane (Who:
/// `operations.dual_control`): under dual control a change of the authorities is planned and
/// refused `plan_approvals_missing` naming its plan; `authority plans get` shows it, its planner
/// may not approve it, another principal holding the change's operation does with `authority
/// plans approve`, and the planner runs the same change with `--plan`, once.
#[test]
#[ignore = "WP-07: it reaches the Authority Plane as an administrator whose key file the first start no longer writes (D33); the test's move onto a certificate and the CLI's `identity-sources` commands is WP-07's"]
fn d_875_a_dual_controlled_change_runs_once_another_principal_approved_its_plan() {
    let dir = scratch("plans");
    let (ca, certificate, key) = pki(&dir);
    let (address, _) = serve_with(&dir, &certificate, &key, false, true);
    let (admin_access_key, admin_key) = admin_of(&dir);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let (acme, _, _, _) = acme_ca(&dir);
    let endpoint = format!("https://localhost:{}", address.port());
    let run = |access_key: &str, secret: &Path, args: &[&str]| {
        let mut full = vec![
            "-o",
            "json",
            "--platform-endpoint",
            &endpoint,
            "--tls-ca-file",
            &ca,
            "--access-key",
            access_key,
            "--secret-key-file",
            secret.to_str().expect("a UTF-8 path"),
        ];
        full.extend_from_slice(args);
        cli(&dir, &full)
    };
    let ok = |access_key: &str, secret: &Path, args: &[&str]| {
        let output = run(access_key, secret, args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        serde_json::from_slice::<Value>(&output.stdout).expect("the CLI answers JSON")
    };

    // A second principal of the administration, holding the authorities' administration.
    ok(
        &admin_access_key,
        &admin_key,
        &[
            "authority",
            "service-accounts",
            "create",
            "approver",
            "--tenant",
            "administration",
        ],
    );
    let approver_key = dir.join("approver.key");
    let created = ok(
        &admin_access_key,
        &admin_key,
        &[
            "authority",
            "keys",
            "create",
            "approver",
            "--tenant",
            "administration",
            "--secret-out",
            approver_key.to_str().expect("a UTF-8 path"),
        ],
    );
    let approver = created["key"]["access_key"]
        .as_str()
        .expect("its access key")
        .to_owned();
    ok(
        &admin_access_key,
        &admin_key,
        &[
            "authority",
            "rights",
            "set",
            &account_identifier("approver"),
            "--resource",
            AUTHORITY_PLANE,
            "--scope",
            "authority-admin@plane/authority",
        ],
    );

    // The change, planned and refused, naming its plan.
    let file = authority_yaml(&dir, "acme-ca", &acme);
    let file = file.to_str().expect("a UTF-8 path");
    let planned = run(
        &admin_access_key,
        &admin_key,
        &["authority", "attestations", "set", "--file", file],
    );
    assert!(!planned.status.success(), "{planned:?}");
    let refusal: Value = serde_json::from_slice(&planned.stderr).expect("a JSON refusal");
    assert_eq!(refusal["code"], "plan_approvals_missing", "{refusal}");
    let message = refusal["message"].as_str().expect("a message");
    let plan = message
        .split("plan ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect("the plan named")
        .to_owned();
    let listed = ok(
        &admin_access_key,
        &admin_key,
        &["authority", "attestations", "list"],
    );
    assert!(
        listed["authorities"].as_array().is_some_and(Vec::is_empty),
        "nothing applied: {listed}"
    );
    let got = ok(
        &admin_access_key,
        &admin_key,
        &["authority", "plans", "get", &plan],
    );
    assert_eq!(
        got["plan"]["plan_id"].as_str().or(got["plan_id"].as_str()),
        Some(plan.as_str()),
        "{got}"
    );

    // Its planner may not approve it; another principal does, once; then it runs, once.
    let own = run(
        &admin_access_key,
        &admin_key,
        &["authority", "plans", "approve", &plan],
    );
    assert!(!own.status.success(), "{own:?}");
    let early = run(
        &admin_access_key,
        &admin_key,
        &[
            "authority",
            "attestations",
            "set",
            "--file",
            file,
            "--plan",
            &plan,
        ],
    );
    assert!(!early.status.success(), "no approval yet: {early:?}");
    ok(
        &approver,
        &approver_key,
        &["authority", "plans", "approve", &plan],
    );
    let ran = ok(
        &admin_access_key,
        &admin_key,
        &[
            "authority",
            "attestations",
            "set",
            "--file",
            file,
            "--plan",
            &plan,
        ],
    );
    assert_eq!(ran["answer"]["state"], "committed", "{ran}");
    assert_eq!(ran["authority"]["id"], "acme-ca", "{ran}");
    let twice = run(
        &admin_access_key,
        &admin_key,
        &[
            "authority",
            "attestations",
            "set",
            "--file",
            file,
            "--plan",
            &plan,
        ],
    );
    assert!(
        String::from_utf8_lossy(&twice.stderr).contains("plan_expired"),
        "a plan runs once: {twice:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `req1-iam-community.md` CL CLI (`auth.client.scope`: "narrows the scopes of the destination's
/// token, never widens them"; `authority token --scope`): an account whose rights give two
/// operations toward the Data Planes gets, with `auth.client.scope` set to one, a token holding
/// that one alone; asked an operation its rights do not give, no token, `invalid_scope`; with the
/// setting reset, both.
#[test]
#[ignore = "WP-07: it makes its service account with `authority service-accounts create`, whose route WP-03 removed with the accounts; the identities' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn the_client_scope_narrows_the_token_and_never_widens_it() {
    let dir = scratch("scope");
    let (ca, certificate, key) = pki(&dir);
    let (address, _) = serve(&dir, &certificate, &key, false);
    let (admin_access_key, admin_key) = admin_of(&dir);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let endpoint = format!("https://localhost:{}", address.port());
    let run = |access_key: &str, secret: &Path, args: &[&str]| {
        let mut full = vec![
            "-o",
            "json",
            "--platform-endpoint",
            &endpoint,
            "--authority-tls-ca-file",
            &ca,
            "--access-key",
            access_key,
            "--secret-key-file",
            secret.to_str().expect("a UTF-8 path"),
        ];
        full.extend_from_slice(args);
        cli(&dir, &full)
    };
    let ok = |access_key: &str, secret: &Path, args: &[&str]| {
        let output = run(access_key, secret, args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap_or(Value::Null)
    };
    ok(
        &admin_access_key,
        &admin_key,
        &[
            "authority",
            "service-accounts",
            "create",
            "scoped",
            "--tenant",
            "administration",
        ],
    );
    let secret = dir.join("scoped.key");
    let created = ok(
        &admin_access_key,
        &admin_key,
        &[
            "authority",
            "keys",
            "create",
            "scoped",
            "--tenant",
            "administration",
            "--secret-out",
            secret.to_str().expect("a UTF-8 path"),
        ],
    );
    let access_key = created["key"]["access_key"]
        .as_str()
        .expect("its access key")
        .to_owned();
    ok(
        &admin_access_key,
        &admin_key,
        &[
            "authority",
            "rights",
            "set",
            &account_identifier("scoped"),
            "--resource",
            &format!("{AUTHORITY_PLANE_ROOT}/data-plane/"),
            "--scope",
            "evaluator@plane/data/*",
            "--scope",
            "evidence-reader@plane/data/*",
        ],
    );
    let actions = |tag: &str| -> std::collections::BTreeSet<String> {
        let file = dir.join(format!("scoped-{tag}.jwt"));
        ok(
            &access_key,
            &secret,
            &[
                "authority",
                "token",
                "--resource",
                DATA_PLANE,
                "--out",
                file.to_str().expect("a UTF-8 path"),
            ],
        );
        let token = std::fs::read_to_string(&file).expect("the token is written");
        let claims =
            permguard_host::authz::access_tokens::claims_of(token.trim()).expect("the claims");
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
        &access_key,
        &secret,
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
        "unset: what the rights give"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `req1-iam-community.md` Roles (Who reads the role: `whoami` reads the caller's own entry, which
/// any principal reads for itself without `identities.read`) and Rights (Its own entry, No entry no
/// grant): a service account whose only destination is every Data Plane runs `authority whoami`
/// and reads its own entry, toward the Authority Plane and toward a Data Plane. The token it holds
/// toward the Authority Plane reads that entry over REST and over gRPC and is refused on every
/// other route, its own revocation included; an account with no entry still gets `invalid_target`.
#[test]
#[ignore = "WP-07: it makes its service account with `authority service-accounts create`, whose route WP-03 removed with the accounts; the identities' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn whoami_of_an_account_with_no_destination_at_the_authority_plane_reads_only_its_own_entry() {
    use permguard_client::authority::TokenAsk;
    use permguard_client::narrate::Silent;
    use permguard_client::tls::{Credential, TlsOptions};

    let dir = scratch("whoami-own-entry");
    let (ca, certificate, key) = pki(&dir);
    let (address, _) = serve(&dir, &certificate, &key, false);
    let (admin_access_key, admin_key) = admin_of(&dir);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let endpoint = format!("https://localhost:{}", address.port());
    let run = |access_key: &str, secret: &Path, args: &[&str]| {
        let mut full = vec![
            "-o",
            "json",
            "--platform-endpoint",
            &endpoint,
            "--tls-ca-file",
            &ca,
            "--access-key",
            access_key,
            "--secret-key-file",
            secret.to_str().expect("a UTF-8 path"),
        ];
        full.extend_from_slice(args);
        let output = cli(&dir, &full);
        assert!(!printed_a_secret(&output), "{output:?}");
        output
    };
    let answer = |output: Output| {
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).expect("the CLI answers JSON")
    };
    let as_admin = |args: &[&str]| answer(run(&admin_access_key, &admin_key, args));
    // An account of the tenant `application` with an access key.
    let account = |name: &str| {
        as_admin(&[
            "authority",
            "service-accounts",
            "create",
            name,
            "--tenant",
            "application",
        ]);
        let secret = dir.join(format!("{name}.key"));
        let created = as_admin(&[
            "authority",
            "keys",
            "create",
            name,
            "--tenant",
            "application",
            "--secret-out",
            secret.to_str().expect("a UTF-8 path"),
        ]);
        let access_key = created["key"]["access_key"]
            .as_str()
            .expect("the new access key")
            .to_owned();
        (
            format!("{AUTHORITY_PLANE}/tenants/application/workload/{name}"),
            access_key,
            secret,
        )
    };
    let (reader, reader_key, reader_secret) = account("reader");
    let scope = "evaluator@plane/data/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
    let dataplanes = format!("{AUTHORITY_PLANE_ROOT}/data-plane/");
    as_admin(&[
        "authority",
        "rights",
        "set",
        &reader,
        "--resource",
        &dataplanes,
        "--scope",
        scope,
    ]);

    // `whoami`, toward the Authority Plane its entry names nothing at, and toward a Data Plane.
    let itself = answer(run(&reader_key, &reader_secret, &["authority", "whoami"]));
    assert_eq!(itself["subject"], reader.as_str(), "{itself}");
    assert_eq!(itself["resource"], AUTHORITY_PLANE, "{itself}");
    assert_eq!(itself["entry"], reader.as_str(), "{itself}");
    assert_eq!(itself["scopes"], serde_json::json!([]), "{itself}");
    assert_eq!(
        itself["operations"],
        serde_json::json!([permguard_core::authz::WHOAMI]),
        "{itself}"
    );
    let toward = answer(run(
        &reader_key,
        &reader_secret,
        &["authority", "whoami", "--resource", DATA_PLANE],
    ));
    assert_eq!(toward["resource"], DATA_PLANE, "{toward}");
    assert_eq!(toward["entry"], reader.as_str(), "{toward}");
    assert_eq!(toward["scopes"], serde_json::json!([scope]), "{toward}");
    assert_eq!(
        toward["operations"],
        serde_json::json!(["decision.evaluate"]),
        "{toward}"
    );

    // The token itself: one element, inside the account's tenant, no right of its entry.
    let reader_secret_key = std::fs::read_to_string(&reader_secret)
        .expect("the account's key")
        .lines()
        .find_map(|line| {
            line.strip_prefix("secret_key:")
                .map(str::trim)
                .map(str::to_owned)
        })
        .expect("its secret");
    let issued = permguard_client::authority::client(
        &endpoint,
        &TlsOptions {
            ca_file: Some(PathBuf::from(&ca)),
            ..TlsOptions::default()
        },
        Box::new(Silent),
    )
    .expect("the Authority Plane's client")
    .issue_token(&TokenAsk {
        client_id: format!("{reader_key}{}", reader_secret_key.len()),
        ..TokenAsk::default()
    })
    .unwrap_or_else(|failure| panic!("the account's token: {}", failure.detail));
    assert_eq!(issued.scope, permguard_core::authz::WHOAMI);
    assert_eq!(issued.authorization_details.len(), 1);
    assert_eq!(
        issued.authorization_details[0].selector,
        "plane/authority/tenant/application"
    );
    let token = issued.access_token;
    let jti = jti_of(&token);
    for url in [
        endpoint.clone(),
        format!("grpcs://localhost:{}", address.port()),
    ] {
        let authority = permguard_client::authority::management(
            &url,
            &TlsOptions {
                ca_file: Some(PathBuf::from(&ca)),
                token: Some(Credential::new(token.clone().into_bytes())),
                ..TlsOptions::default()
            },
            Box::new(Silent),
        )
        .expect("the Authority Plane's management");
        let mine = permguard_client::authority::IdentityFilter {
            identifier: Some(reader.clone()),
            source: None,
        };
        let listed = authority
            .identities("application", &mine, None)
            .unwrap_or_else(|failure| panic!("{url}: its own identity: {failure:?}"));
        let name = listed
            .tenants
            .iter()
            .flat_map(|tenant| &tenant.identities)
            .find(|identity| identity.longest_match)
            .map(|identity| identity.name.clone())
            .unwrap_or_else(|| panic!("{url}: its own identity applies"));
        let own = authority
            .explain_identity("application", &name, AUTHORITY_PLANE)
            .unwrap_or_else(|failure| panic!("{url}: its own identity: {failure:?}"));
        assert_eq!(own.identifier, reader, "{url}");
        assert!(
            own.destination.is_empty() && own.permissions.is_empty(),
            "{url}"
        );
        let there = authority
            .explain_identity("application", &name, DATA_PLANE)
            .unwrap_or_else(|failure| panic!("{url}: its own identity: {failure:?}"));
        assert_eq!(there.destination, dataplanes, "{url}");
        assert_eq!(there.permissions, vec![scope.to_owned()], "{url}");
        authority
            .identity("application", &name)
            .unwrap_or_else(|failure| panic!("{url}: its own identity by name: {failure:?}"));
        let refusals = [
            (
                "another's identity",
                authority.identity("administration", "admin").map(drop),
            ),
            (
                "another's explanation",
                authority
                    .explain_identity("administration", "admin", AUTHORITY_PLANE)
                    .map(drop),
            ),
            (
                "the identities",
                authority
                    .identities(
                        "administration",
                        &permguard_client::authority::IdentityFilter::default(),
                        None,
                    )
                    .map(drop),
            ),
            (
                "the export",
                authority.export_identities("application").map(drop),
            ),
            ("the catalogue", authority.permissions(None).map(drop)),
            ("a permission", authority.permission("evaluator").map(drop)),
            ("the tokens", authority.tokens(None, None).map(drop)),
            (
                "the Identity Sources",
                authority.identity_sources("administration", None).map(drop),
            ),
            (
                "its own token's revocation",
                authority.revoke_token("own-entry-1", &jti).map(drop),
            ),
        ];
        for (what, refused) in refusals {
            let failure = refused.expect_err(what);
            assert_eq!(failure.reason, "forbidden", "{url}: {what}: {failure:?}");
        }
    }

    // No entry, no token: `invalid_target` stays.
    let (_, stranger_key, stranger_secret) = account("stranger");
    let refused = run(&stranger_key, &stranger_secret, &["authority", "whoami"]);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("invalid_target"),
        "{refused:?}"
    );
}
