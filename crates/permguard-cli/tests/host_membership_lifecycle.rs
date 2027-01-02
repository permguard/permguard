// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The two-Host membership lifecycle through the public CLI, over both Host transports (WP-4.8).

#![allow(clippy::expect_used, clippy::unwrap_used)]

#[path = "../../permguard-membership-server/tests/support/members.rs"]
mod members;

use permguard_host::membership::contracts::DECISIONS_SHIP;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use permguard_core::KeyManager as _;
use permguard_core::assurance::{AssuranceProfile, Control, EvidenceClass};
use permguard_core::authz::{Principal, Resource, Selector, operations};
use permguard_core::identifier::HostId;
use permguard_core::{Disclosure, Health, PeerSessionsReport, TlsSettings};
use permguard_host::api::members::{MembershipService, MembershipsApi};
use permguard_host::api::sessions::PeerSessions;
use permguard_host::api::{Composition, HostApi};
use permguard_host::authz::Authorization;
use permguard_host::identity::{Identity, Suite, directories};
use permguard_host::keys::FileKeyProvider;
use permguard_host::keys::ring::testing::DATA_ATTEST;
use permguard_host::keys::ring::{Policy, Ring};
use permguard_host::membership::Store;
use permguard_host::membership::appraisal::{
    Appraisal, Appraised, Policy as AppraisalPolicy, Verifier, Verifiers,
};
use permguard_host::session::Context;
use permguard_host::spaces::Space;
use permguard_host::time::TimeGuard;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::manifest::{Role, SpaceRef};
use permguard_host_core::operations::host::{Assurance, Effective};
use permguard_host_core::rings::HOST_OPERATIONS;
use permguard_host_core::storage::volume::Volume;
use permguard_transport::Surface;
use serde_json::Value;

const ADMIN: &str =
    "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/admin";
const SERVED: PeerSessionsReport = PeerSessionsReport {
    served: true,
    reason: None,
};

fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-cli-members-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("the scratch directory is created");
    path
}

struct Pki {
    directory: PathBuf,
    authority: rcgen::Certificate,
    authority_key: rcgen::KeyPair,
    authority_params: rcgen::CertificateParams,
}

impl Pki {
    fn new(directory: &Path) -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let authority_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let authority = params.self_signed(&authority_key).expect("self-signed");
        Self {
            directory: directory.to_path_buf(),
            authority,
            authority_key,
            authority_params: params,
        }
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.directory.join(name);
        std::fs::File::create(&path)
            .and_then(|mut file| file.write_all(contents.as_bytes()))
            .expect("written");
        path
    }

    fn authority(&self) -> PathBuf {
        self.write("ca.pem", &self.authority.pem())
    }

    fn issue(&self, stem: &str, name: &str) -> (PathBuf, PathBuf) {
        let params = rcgen::CertificateParams::new(vec![name.to_owned()]).expect("parameters");
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let issuer = rcgen::Issuer::from_params(&self.authority_params, &self.authority_key);
        let certificate = params.signed_by(&key, &issuer).expect("signed");
        (
            self.write(&format!("{stem}.pem"), &certificate.pem()),
            self.write(&format!("{stem}.key"), &key.serialize_pem()),
        )
    }
}

/// Any client certificate is the administrator, acting as an access token would: every operation
/// on the Host, the stream reads on the Data Plane (WP-5.7b) and the object sweep on the Control
/// Plane (TC-4). A test shortcut for the token the CLI would otherwise obtain.
struct MutualTlsAdmin;

impl permguard_core::authz::Authenticator for MutualTlsAdmin {
    fn authenticate(
        &self,
        presented: &permguard_core::authz::Presented<'_>,
    ) -> Result<permguard_core::authz::Actor, permguard_core::AccessDenial> {
        let peer = presented.peer;
        use permguard_core::authz::{Actor, ActorContext, AuthorizationDetail, TokenGrant};
        let scope = |operations: &[&str], resource: &str| AuthorizationDetail {
            actions: operations.iter().map(|op| (*op).to_owned()).collect(),
            selector: Selector::under(Resource::parse(resource).expect("a resource")),
        };
        Ok(match peer {
            Some(_) => Actor::Authenticated(ActorContext::of_token(
                Principal::of_subject("https://authority.test", ADMIN)
                    .expect("the administrator principal"),
                TokenGrant {
                    tenant: None,
                    expires_at: u64::MAX,
                    degraded: false,
                    // A token for the Host: what a call about the Host's own asks.
                    audience: "permguard://cluster.local/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf".to_owned(),
                    confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                    details: vec![
                        scope(operations::ALL, "host"),
                        scope(&[operations::STREAMS_READ], "plane/data"),
                        scope(&[operations::GC_MANAGE], "plane/control"),
                        // A membership-manager's grants, and their reading on the space's
                        // selector (Grants and delegation).
                        scope(
                            &[
                                operations::MEMBERS_GRANT,
                                operations::MEMBERS_APPROVE,
                                operations::MEMBERS_REVOKE,
                                operations::MEMBERSHIP_READ,
                            ],
                            "plane/data",
                        ),
                    ],
                    jti: "0198f2aa-0000-7000-8000-0000000000ad".to_owned(),
                    list_uri: "https://authority.example/authority/v1/status-lists/l".to_owned(),
                    list_iat: 1,
                    list_digest: [0; 32],
                    list_index: 0,
                },
            )),
            None => Actor::Anonymous,
        })
    }
}

struct Echo;

impl permguard_host::tasks::handler::TaskHandler for Echo {
    fn handle(
        &self,
        _context: &permguard_host::tasks::handler::TaskContext,
        body: &[u8],
    ) -> Result<Vec<u8>, permguard_host::refusal::Refusal> {
        Ok(body.to_vec())
    }
}

struct GoldenVerifier;

impl Verifier for GoldenVerifier {
    fn appraise(
        &self,
        _member: &SpaceRef,
        _nonce: &[u8; 32],
        evidence: &[u8],
        now: u64,
    ) -> Result<Appraised, String> {
        if evidence != b"golden-attestation" {
            return Err("not the independent golden evidence".to_owned());
        }
        Ok(Appraised {
            controls: vec![Control::CustodyHsm],
            expires_at: now + 3600,
        })
    }
}

fn golden_appraisal() -> Appraisal {
    Appraisal::new(
        AppraisalPolicy::new(
            BTreeMap::from([
                (
                    Control::OperationsDualControl,
                    EvidenceClass::OperatorApproved,
                ),
                (Control::CustodyHsm, EvidenceClass::Attested),
            ]),
            Duration::from_secs(86_400),
        ),
        Verifiers::default().register("golden-verifier", Arc::new(GoldenVerifier)),
    )
}

#[derive(Clone)]
struct Endpoint {
    /// The Operations API.
    address: SocketAddr,
    /// The Peer API: where its Control Plane's members reach it, `https://localhost:<port>`.
    peer: String,
    host_id: String,
    fingerprint: String,
    /// The Control Plane it runs, and the registrations that Control Plane holds.
    control: permguard_core::identifier::PermguardId,
    registrations: Arc<permguard_host::membership::registrations::ControlRegistrations>,
    /// Its facade and the Data Plane it runs: what its join at start asks.
    api: Arc<MembershipsApi>,
    data: permguard_host_core::ids::PlaneId,
}

impl Endpoint {
    /// The join this Host makes at start, as `permguard-runtime`'s driver asks it: one membership
    /// under each grant of the Control Plane its Data Plane follows.
    fn join(&self) -> Vec<permguard_host_core::operations::membership::MemberView> {
        let (api, data) = (Arc::clone(&self.api), self.data);
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime")
                .block_on(api.join_followed(data))
                .expect("joined")
        })
        .join()
        .expect("the join answers")
    }
}

/// The Control Plane a member Host's Data Plane follows: where, which, and the registrations it
/// keeps, where the member registers before any session.
struct Follows {
    url: String,
    control: permguard_core::identifier::PermguardId,
    registrations: Arc<permguard_host::membership::registrations::ControlRegistrations>,
}

/// A Host on its own runtime: its Operations API over `certificate`, its Control Plane `stem`
/// served on its Peer API by the Control Plane's credential under `trusted`'s CA, its Data Plane
/// following `follows` when given, registered there before any session.
fn launch_host(
    root: PathBuf,
    certificate: PathBuf,
    key: PathBuf,
    role: Role,
    trusted: &Arc<members::Trusted>,
    stem: &str,
    follows: Option<Follows>,
) -> Endpoint {
    let (ready, started) = std::sync::mpsc::channel();
    let trusted = Arc::clone(trusted);
    let stem = stem.to_owned();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the Host runtime starts");
        runtime.block_on(async move {
            let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
            let identity = Arc::new(
                Identity::provision(
                    &volume,
                    Arc::new(FileKeyProvider::new(
                        directories(&volume).expect("identity directories").1,
                    )),
                    Suite::Ed25519Sha256V1,
                    permguard_core::time::unix_now(),
                    permguard_core::time::unix_now() * 1000,
                )
                .expect("provisioned"),
            );
            let time = Arc::new(TimeGuard::system(Duration::from_secs(30)));
            let audit = Arc::new(
                permguard_host::audit::Engine::open(
                    &volume,
                    permguard_host::membership::registry(),
                    permguard_host::audit::Stamp {
                        host_id: identity.host_id(),
                        boot_id: identity.boot_id(),
                        build: "test".to_owned(),
                        config_revision: permguard_host::audit::config_revision(std::iter::empty()),
                    },
                    Arc::clone(&time),
                    None,
                )
                .expect("the audit engine opens"),
            );
            let mutations = Arc::new(
                permguard_host::operations::mutation::Mutations::open(
                    &volume,
                    Arc::clone(&audit) as Arc<dyn permguard_host::operations::mutation::Projection>,
                    Arc::clone(&time),
                )
                .expect("the mutation journal opens"),
            );
            let (replay, _) = permguard_host::api::replay::files::FileReplay::open(
                &volume,
                permguard_core::time::unix_now(),
            )
            .expect("the replay opens");
            let replay = permguard_host::api::Replay::new(std::sync::Arc::new(replay));
            let open_ring = |id: &'static str| {
                let ring = Arc::new(
                    Ring::open(
                        &volume,
                        id,
                        Suite::Ed25519Sha256V1,
                        Policy {
                            publish_ahead: Duration::from_secs(600),
                            rotate_every: Duration::from_secs(3600),
                            retain: Duration::from_secs(7200),
                        },
                        Arc::clone(&time),
                    )
                    .expect("the ring opens")
                    .with_binder(identity.clone()),
                );
                ring.maintain().expect("the first key");
                ring
            };
            // The Control Plane space's `control.attest` beside them, which every session's proof
            // presents.
            let rings = vec![
                open_ring(HOST_OPERATIONS),
                open_ring(DATA_ATTEST),
                open_ring(permguard_host::keys::ring::testing::CONTROL_ATTEST),
            ];
            let data_ring = Arc::clone(&rings[1]);
            audit.seal_with(Arc::clone(&rings[0])
                as Arc<dyn permguard_host::audit::checkpoint::CheckpointSigner>);
            let keys = Arc::new(permguard_host::keys::registry::Registry::new(
                Some(Arc::clone(&identity)),
                rings,
            ));
            let members = Store::open(
                &volume,
                permguard_host::membership::sides::testing::SPACE,
                Arc::new(permguard_host::membership::contracts::testing::known()),
            )
            .expect("the membership store opens");
            let contracts = Arc::new(permguard_host::membership::contracts::testing::acting([(
                DECISIONS_SHIP.task_type,
                role,
            )]));
            let tasks = Arc::new(permguard_host::membership::task::Tasks {
                handlers: permguard_host::membership::task::TaskHandlers::default()
                    .register(DECISIONS_SHIP.task_type, 1, Arc::new(Echo))
                    .expect("the task handler registers"),
                ..permguard_host::membership::task::Tasks::default()
            });
            // The Host's spaces and their credentials under the test Authority Plane's CA.
            let control = Space::new(
                permguard_host::keys::ring::testing::CONTROL_SPACE,
                members::control_plane(&stem),
            )
            .expect("a space");
            let data = Space::new(
                PlaneId::from_bytes(*identity.host_id().as_bytes()),
                members::data_plane(&stem),
            )
            .expect("a space");
            let credentials = root.join("credential");
            let host_credential = trusted.attest(
                &credentials,
                "host",
                &members::host_identifier(&identity),
                false,
            );
            let control_credential =
                trusted.attest(&credentials, "control", control.identifier(), true);
            let data_credential = trusted.attest(&credentials, "data", data.identifier(), false);
            let (coordinating, registrations) = members::coordinating(
                &trusted,
                members::Coordinator {
                    volume: &volume,
                    space: &control,
                    credential: &control_credential,
                    service: Arc::new(permguard_host::membership::service::Coordinating {
                        space: control.clone(),
                        store: Arc::clone(&members),
                        mutations: Arc::clone(&mutations) as _,
                        identity: Arc::clone(&identity),
                        keys: Arc::clone(&keys),
                        contracts: Arc::clone(&contracts),
                        time: Arc::clone(&time),
                        tasks: Arc::clone(&tasks),
                    }),
                    sessions: Arc::clone(&tasks.live)
                        as Arc<dyn permguard_host::registration::registrar::Sessions>,
                    mutations: Arc::clone(&mutations),
                    time: Arc::clone(&time),
                },
            );
            let connector = Arc::new(trusted.connector(&host_credential, &data_credential))
                as Arc<dyn permguard_host::membership::member::Connector>;
            let settings = TlsSettings::new(&certificate, &key)
                .with_client_auth(permguard_core::ClientAuth::Credential);
            let sides = vec![Arc::new(MembershipService {
                space: data.clone(),
                control: follows.as_ref().map(|follows| {
                    permguard_core::planes::settings::FollowedControl {
                        url: follows.url.clone(),
                        identifier: follows.control.clone(),
                    }
                }),
                store: members,
                contracts,
                connector: Some(connector),
                appraisal: golden_appraisal(),
                live: Arc::clone(&tasks.live),
                shipping: None,
                importing: None,
            })];
            let sessions = PeerSessions {
                context: Some(Context {
                    time: Arc::clone(&time),
                    audit: None,
                    metrics: permguard_core::Metrics::none(),
                }),
                spaces: vec![coordinating],
            };
            let host_api = Arc::new(
                HostApi::new(Composition {
                    authorization: Arc::new(Authorization::closed()),
                    replay,
                    keys,
                    health: Health::new(),
                    assurance: Assurance::of(
                        &permguard_core::assurance::Assurance::new(
                            AssuranceProfile::Production,
                            [],
                        )
                        .report(&[]),
                    ),
                    effective: Effective {
                        revision: 0,
                        settings: vec![permguard_host_core::operations::host::Setting {
                            key: "PERMGUARD_LOG_LEVEL".to_owned(),
                            value: Some("info".to_owned()),
                            masked: false,
                            origin: "environment".to_owned(),
                            class: "startup".to_owned(),
                            note: None,
                        }],
                        public_grants: vec![permguard_host_core::operations::host::PublicGrant {
                            operations: vec!["lifecycle.read".to_owned()],
                            selector: "host".to_owned(),
                            resource_types: vec!["*".to_owned()],
                        }],
                    },
                    trail: "test".to_owned(),
                    mutations: Some(Arc::clone(&mutations) as _),
                    identity: Some(Arc::clone(&identity)),
                    time: Arc::clone(&time),
                    peer_sessions: SERVED,
                    listeners: Vec::new(),
                    audit: Some(audit),
                })
                // The spaces whose sets this Host holds.
                .with_spaces(permguard_host::keys::ring::testing::spaces())
                // The Host's own credential (`host credential show`): its listener's certificate.
                .with_credentials(vec![permguard_host::credential::SpaceCredential {
                    space: None,
                    identifier: permguard_core::identifier::PermguardId::parse(&format!(
                        "permguard://cluster.local/global/local-region/platform/host/{}",
                        identity.host_id().hyphenated()
                    ))
                    .expect("the Host's identifier"),
                    source: permguard_host::credential::Source::Files {
                        certificate: certificate.clone(),
                        chain: None,
                        key: permguard_host::credential::KeyAt::File(key.clone()),
                    },
                }])
                // The application-consistent backups (TC-3).
                .with_backups(
                    Arc::new(permguard_host::operations::backup::OnVolume::new(
                        Arc::new(
                            permguard_host::operations::backup::Backups::open(
                                &volume,
                                Default::default(),
                            )
                            .expect("the backups open"),
                        ),
                        Arc::clone(&mutations),
                    )),
                    None,
                    None,
                ),
            );
            let api = Arc::new(MembershipsApi::new(
                permguard_host::api::PartApi::over(Arc::clone(&host_api)),
                sides,
                sessions,
            ));
            host_api
                .with_parts(vec![
                    permguard_host::api::Answers {
                        streams: Some(Arc::new(FixedStreams)),
                        ..permguard_host::api::Answers::default()
                    },
                    api.answers(),
                ])
                .expect("each answers its own");
            // The Control Plane's object sweep, answering what it was asked (TC-4).
            host_api
                .gc_jobs()
                .provide(
                    permguard_host::gc::OBJECTS,
                    "control",
                    None,
                    Arc::new(Sweep) as Arc<dyn permguard_host::gc::GcJob>,
                )
                .expect("the sweep is provided");
            let served = permguard_server::host_api::Served::new(
                Arc::clone(api.host()),
                Disclosure::Full,
                permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
            );
            let surface = Surface::listener(
                "operations-api",
                "127.0.0.1:0",
                permguard_server::host_api::routes(&served)
                    .beside(permguard_membership_server::routes(
                        &served,
                        Arc::clone(&api),
                    ))
                    .beside(permguard_stream_server::routes(&served))
                    .into_router(),
            )
            .tls(Some(&settings))
            .authenticator(Some(Arc::new(MutualTlsAdmin)))
            .start()
            .await
            .expect("the Operations API binds");
            // The Peer API, apart from the Operations API (`req1-iam-community.md` APIs): the
            // Control Plane's credential shown, every call under its caller's token.
            let peer = members::peer_api(
                Arc::clone(&api),
                &trusted,
                &control_credential,
                "127.0.0.1:0",
            )
            .await;
            // A Data Plane registers at the Control Plane it follows before any session.
            if let Some(follows) = &follows {
                members::register(
                    &follows.registrations,
                    &identity,
                    &data,
                    &data_credential,
                    &data_ring,
                )
                .expect("registered");
            }
            ready
                .send(Endpoint {
                    address: surface.address(),
                    peer: format!("https://localhost:{}", peer.address().port()),
                    host_id: identity.host_id().hyphenated(),
                    fingerprint: identity.first_fingerprint().to_owned(),
                    control: control.identifier().clone(),
                    registrations,
                    api: Arc::clone(&api),
                    data: data.plane_id(),
                })
                .expect("the test waits");
            std::future::pending::<()>().await;
            drop(peer);
            drop(surface);
            drop(volume);
        });
    });
    started.recv().expect("the Operations API starts")
}

/// A Host that follows no Control Plane, under a test Authority Plane of its own.
fn launch_alone(root: PathBuf, certificate: PathBuf, key: PathBuf) -> Endpoint {
    launch_host(
        root,
        certificate,
        key,
        Role::Coordinator,
        &members::Trusted::new(),
        "alone",
        None,
    )
}

struct OperatorTls {
    authority: PathBuf,
    certificate: PathBuf,
    key: PathBuf,
}

fn cli(workdir: &Path, endpoint: &str, tls: &OperatorTls, args: &[String]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
        .current_dir(std::env::temp_dir())
        .env("PERMGUARD_CONFIG", workdir.join("cli-config.yml"))
        .args([
            "-o",
            "json",
            "-w",
            workdir.to_str().expect("a UTF-8 workdir"),
            "--host-endpoint",
            endpoint,
            "--tls-ca-file",
            tls.authority.to_str().expect("a UTF-8 path"),
            "--credential-cert",
            tls.certificate.to_str().expect("a UTF-8 path"),
            "--credential-key",
            tls.key.to_str().expect("a UTF-8 path"),
        ])
        .args(args)
        .output()
        .expect("the CLI runs")
}

fn call(workdir: &Path, endpoint: &str, tls: &OperatorTls, args: &[String]) -> Value {
    let output = cli(workdir, endpoint, tls, args);
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("the CLI answers JSON")
}

fn words(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn revision(value: &Value) -> String {
    value["answer"]["revision"]
        .as_u64()
        .expect("the revision the change answered")
        .to_string()
}

fn lifecycle(scheme: &str) {
    let root = scratch(scheme);
    let pki = Pki::new(&root);
    let authority = pki.authority();
    let (operator_certificate, operator_key) = pki.issue("operator", "operator");
    let tls = OperatorTls {
        authority: authority.clone(),
        certificate: operator_certificate,
        key: operator_key,
    };
    let (coordinator_certificate, coordinator_key) = pki.issue("coordinator", "127.0.0.1");
    let (member_certificate, member_key) = pki.issue("member", "127.0.0.1");
    // One test Authority Plane for both Hosts: the coordinator's Control Plane proved under its
    // CA, the member's Data Plane following it.
    let trusted = members::Trusted::new();
    let coordinator = launch_host(
        root.join("coordinator"),
        coordinator_certificate,
        coordinator_key,
        Role::Coordinator,
        &trusted,
        "coordinator",
        None,
    );
    let member = launch_host(
        root.join("member"),
        member_certificate,
        member_key,
        Role::Member,
        &trusted,
        "member",
        Some(Follows {
            url: coordinator.peer.clone(),
            control: coordinator.control.clone(),
            registrations: Arc::clone(&coordinator.registrations),
        }),
    );
    let coordinator_endpoint = format!("{scheme}://127.0.0.1:{}", coordinator.address.port());
    let member_endpoint = format!("{scheme}://127.0.0.1:{}", member.address.port());
    let coordinator_peer = coordinator.peer.clone();
    let control = coordinator.control.to_string();

    // The public document alone is not the answer: the member Host opens a `prove` session with
    // its own token, and the Control Plane's credential and first-contact proof name the
    // identifier asked for. Completing it sends no enrollment and creates no pending membership.
    let proved = call(
        &root,
        &member_endpoint,
        &tls,
        &words(&[
            "host",
            "identity",
            "verify",
            &coordinator_peer,
            "--identifier",
            &control,
            "--fingerprint",
            &coordinator.fingerprint,
        ]),
    );
    assert_eq!(proved["identifier"], control.as_str());
    assert_eq!(proved["host_id"], coordinator.host_id);
    assert_eq!(proved["first_fingerprint"], coordinator.fingerprint);
    assert_eq!(proved["verified"], true);
    // Another identifier at that address is never proved, whatever Host answers there.
    let other = members::control_plane("elsewhere").to_string();
    let refused = cli(
        &root,
        &member_endpoint,
        &tls,
        &words(&[
            "host",
            "identity",
            "verify",
            &coordinator_peer,
            "--identifier",
            &other,
        ]),
    );
    assert_ne!(refused.status.code(), Some(0), "{refused:?}");
    let untouched = call(
        &root,
        &coordinator_endpoint,
        &tls,
        &words(&["host", "members", "pending"]),
    );
    assert_eq!(untouched["members"], serde_json::json!([]));

    let tasks = root.join("tasks.json");
    std::fs::write(
        &tasks,
        include_bytes!("../../../contracts/vectors/host-cli-tasks.json"),
    )
    .expect("tasks write");
    let narrow = root.join("narrow.json");
    std::fs::write(
        &narrow,
        include_bytes!("../../../contracts/vectors/host-cli-narrow.json"),
    )
    .expect("narrowing writes");
    std::fs::write(
        root.join("lease-policy.json"),
        serde_json::to_vec(&serde_json::json!({
            "max_session_seconds": 1800,
            "offline_grace_seconds": 7200,
            "clock_skew_seconds": 30,
            "dormant_after_seconds": 2_592_000,
            "revoke_after_seconds": 7_776_000
        }))
        .expect("lease policy encodes"),
    )
    .expect("lease policy writes");
    let assurance_result = root.join("assurance-result.json");
    std::fs::write(
        &assurance_result,
        include_bytes!("../../../contracts/vectors/host-cli-assurance-result.json"),
    )
    .expect("assurance result writes");

    // The grant on the coordinator's space: every Data Plane of the partition, the tasks of the
    // file, approved by an operator.
    let granted = call(
        &root,
        &coordinator_endpoint,
        &tls,
        &words(&[
            "host",
            "members",
            "grants",
            "--space",
            &control,
            "create",
            "--prefix",
            "permguard://cluster.local/global/local-region/platform/data-plane/",
            "--selector",
            "plane/data/*",
            "--tasks",
            "tasks.json",
            "--approval",
            "manual",
            "--min-assurance",
            "production",
        ]),
    );
    assert_eq!(granted["answer"]["state"], "committed");
    let grant_id = granted["grant"]["grant_id"].as_str().expect("a grant id");
    let listed = call(
        &root,
        &coordinator_endpoint,
        &tls,
        &words(&["host", "members", "grants", "--space", &control, "list"]),
    );
    assert_eq!(listed["grants"][0]["grant_id"], grant_id);

    // The member's Host joins at start: nothing to run on its side.
    let joined = member
        .join()
        .into_iter()
        .find(|view| view.grant_id == grant_id)
        .expect("a membership under the grant");
    assert_eq!(
        (joined.status.as_str(), joined.role.as_str()),
        ("pending", "member")
    );
    let joined = serde_json::to_value(&joined).expect("a view");
    let id = joined["membership_id"].as_str().expect("a membership id");
    let pending = call(
        &root,
        &coordinator_endpoint,
        &tls,
        &words(&["host", "members", "pending"]),
    );
    assert_eq!(pending["members"][0]["membership_id"], id);
    let pending_revision = pending["members"][0]["revision"]
        .as_u64()
        .expect("a revision")
        .to_string();
    let approved = call(
        &root,
        &coordinator_endpoint,
        &tls,
        &words(&[
            "host",
            "members",
            "approve",
            id,
            "--expected-revision",
            &pending_revision,
            "--narrow",
            "narrow.json",
            "--lease-policy",
            "lease-policy.json",
            "--assurance-result",
            "assurance-result.json",
        ]),
    );
    assert_eq!(approved["status"], "active");
    // The manifest signs the lease policy the operator named, not the default.
    let held = call(
        &root,
        &coordinator_endpoint,
        &tls,
        &words(&["host", "members", "get", id]),
    );
    assert_eq!(
        (
            held["lease_policy"]["max_session_seconds"].as_u64(),
            held["lease_policy"]["offline_grace_seconds"].as_u64()
        ),
        (Some(1800), Some(7200)),
        "{scheme}: {held}"
    );
    // The member takes the signed manifest at once, rather than at its next pass (TD-3).
    let synced = call(
        &root,
        &member_endpoint,
        &tls,
        &words(&["host", "members", "sync", id]),
    );
    assert_eq!(
        (
            synced["status"].as_str(),
            synced["role"].as_str(),
            synced["epoch"].as_u64(),
            synced["membership_id"].as_str()
        ),
        (Some("active"), Some("member"), Some(1), Some(id)),
        "{scheme}: {synced}"
    );
    // Each task stands as the lease the member kept for it: its times shown once it holds one;
    // the coordinator keeps no lease and shows none (BUG-0437).
    let standing = call(
        &root,
        &member_endpoint,
        &tls,
        &words(&["host", "members", "get", id]),
    );
    let tasks = standing["tasks"].as_array().expect("tasks").len();
    let leases = standing["task_leases"].as_array().expect("task leases");
    assert!(
        tasks > 0
            && leases.len() == tasks
            && leases.iter().all(|lease| {
                let unleased = lease["state"] == "unleased";
                ["unleased", "live", "grace", "offline"]
                    .contains(&lease["state"].as_str().unwrap_or(""))
                    && lease["lease_expires_at"].is_null() == unleased
                    && lease["grace_until"].is_null() == unleased
            }),
        "{scheme}: {standing}"
    );
    assert_eq!(
        held["task_leases"].as_array().map(Vec::len),
        Some(0),
        "{scheme}: {held}"
    );

    let scheduled = call(
        &root,
        &coordinator_endpoint,
        &tls,
        &words(&["host", "members", "verify", id]),
    );
    assert_eq!(scheduled["status"], "scheduled");
    assert!(
        scheduled["receipt"]["operation_id"]
            .as_str()
            .is_some_and(|operation_id| !operation_id.is_empty()),
        "member verification carries its replay receipt: {scheduled}"
    );
    let proved = call(
        &root,
        &member_endpoint,
        &tls,
        &words(&["host", "members", "verify", id]),
    );
    assert_eq!(proved["status"], "proved");
    assert!(
        proved["receipt"]["operation_id"]
            .as_str()
            .is_some_and(|operation_id| !operation_id.is_empty()),
        "the member-side proof carries its replay receipt: {proved}"
    );
    assert_eq!(proved["member"]["status"], "active");

    let suspended = call(
        &root,
        &coordinator_endpoint,
        &tls,
        &words(&[
            "host",
            "members",
            "suspend",
            id,
            "--expected-revision",
            &revision(&approved),
            "--reason",
            "maintenance",
        ]),
    );
    assert_eq!(suspended["status"], "suspended");
    let resumed = call(
        &root,
        &coordinator_endpoint,
        &tls,
        &words(&[
            "host",
            "members",
            "resume",
            id,
            "--expected-revision",
            &revision(&suspended),
            "--reason",
            "restored",
        ]),
    );
    assert_eq!(resumed["status"], "active");
    let fenced = call(
        &root,
        &coordinator_endpoint,
        &tls,
        &words(&[
            "host",
            "members",
            "fence",
            id,
            "--expected-revision",
            &revision(&resumed),
            "--reason",
            "rotate peer sessions",
        ]),
    );
    assert_eq!(fenced["status"], "active");

    let plan = root.join(format!("{scheme}-revoke.json"));
    let planned = call(
        &root,
        &coordinator_endpoint,
        &tls,
        &words(&[
            "host",
            "members",
            "revoke",
            "plan",
            id,
            "--reason",
            "decommissioned",
            "--expected-revision",
            &revision(&fenced),
            "--out",
            plan.file_name()
                .and_then(|name| name.to_str())
                .expect("a UTF-8 plan name"),
        ]),
    );
    assert!(planned["receipt"].is_string());
    let revoked = call(
        &root,
        &coordinator_endpoint,
        &tls,
        &words(&[
            "host",
            "members",
            "revoke",
            "run",
            id,
            "--confirm-file",
            plan.file_name()
                .and_then(|name| name.to_str())
                .expect("a UTF-8 plan name"),
        ]),
    );
    assert_eq!(revoked["status"], "revoked");
    let final_proof = call(
        &root,
        &member_endpoint,
        &tls,
        &words(&["host", "members", "verify", id]),
    );
    assert_eq!(final_proof["member"]["status"], "revoked");
}

#[test]
fn the_cli_drives_a_two_host_membership_lifecycle_over_rest() {
    lifecycle("https");
}

#[test]
fn the_cli_drives_a_two_host_membership_lifecycle_over_grpc() {
    lifecycle("grpcs");
}

/// One decision stream on `plane/data/tenant/<tenant>/profile/native/zone/<Z>/ledger/<L>`, its prefix through 4 deleted
/// (WP-5.7b).
struct FixedStreams;

const RUN: &str = "0123456789abcdef0123456789abcdef";
const PRODUCER: HostId = HostId::from_bytes([
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
]);

fn fixed_anchor() -> permguard_host_core::operations::streams::AnchorView {
    permguard_host_core::operations::streams::AnchorView {
        role: "producer".to_owned(),
        producer: PRODUCER,
        run: RUN.to_owned(),
        through: 4,
        low_watermark: 5,
        terminal_head: format!("sha256:{}", "a".repeat(64)),
        covering: 2,
        anchor: "oQEC".to_owned(),
    }
}

impl permguard_host::api::streams::StreamReads for FixedStreams {
    fn list(&self) -> Result<Vec<permguard_host_core::operations::streams::StreamView>, String> {
        Ok(vec![permguard_host_core::operations::streams::StreamView {
            plane: "data".to_owned(),
            stream_type: "decisions".to_owned(),
            version: 1,
            role: "producer".to_owned(),
            retention: "evidence".to_owned(),
            ring: permguard_host::keys::ring::testing::DATA_ATTEST.to_owned(),
            task: Some("decisions.ship".to_owned()),
            resources: vec![permguard_host_core::operations::streams::ResourceState {
                resource: "plane/data/tenant/platform/profile/native/zone/0198f3bb-0000-7000-8000-000000000002/ledger/0198f3bb-0000-7000-8000-000000000003".to_owned(),
                state: "open".to_owned(),
                collected: None,
            }],
        }])
    }
    fn unnamed_producers(&self) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }

    fn frontier(
        &self,
        plane: &str,
        stream_type: &str,
        resource: &str,
    ) -> Result<Option<permguard_host_core::operations::streams::Frontier>, String> {
        Ok(((plane, stream_type) == ("data", "decisions")).then(|| {
            permguard_host_core::operations::streams::Frontier {
                resource: resource.to_owned(),
                producer: vec![permguard_host_core::operations::streams::ProducerRun {
                    run: RUN.to_owned(),
                    ended: false,
                    last_seq: 8,
                    sealed: 8,
                    acknowledged: Some(6),
                    low_watermark: 5,
                }],
                consumer: Vec::new(),
            }
        }))
    }
    fn records(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: Option<(&HostId, &[u8; 16])>,
        _: u64,
        _: usize,
    ) -> Result<Option<permguard_host_core::operations::streams::RecordPage>, String> {
        Ok(None)
    }
    fn signers(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<Option<Vec<permguard_host_core::operations::streams::RunSigners>>, String> {
        Ok(Some(vec![
            permguard_host_core::operations::streams::RunSigners {
                role: "producer".to_owned(),
                producer: PRODUCER,
                run: RUN.to_owned(),
                spans: vec![permguard_host_core::operations::streams::SpanView {
                    from_seq: 1,
                    kid: "kid-1".to_owned(),
                    jwk: "{}".to_owned(),
                }],
            },
        ]))
    }
    fn subscriptions(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<Option<Vec<permguard_host_core::operations::streams::SubscriptionView>>, String>
    {
        Ok(Some(vec![
            permguard_host_core::operations::streams::SubscriptionView {
                membership: "0198f2aa-0000-7000-8000-000000000001".to_owned(),
                task: "decisions".to_owned(),
                required: true,
                state: "stopped".to_owned(),
                reason: Some("gone".to_owned()),
                acked: vec![permguard_host_core::operations::streams::RunAck {
                    run: RUN.to_owned(),
                    acked: 6,
                }],
            },
        ]))
    }
    fn gaps(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<Option<Vec<permguard_host_core::operations::streams::GapEntry>>, String> {
        Ok(Some(vec![
            permguard_host_core::operations::streams::GapEntry {
                role: "producer".to_owned(),
                producer: PRODUCER,
                run: RUN.to_owned(),
                low_watermark: 5,
            },
        ]))
    }
    fn anchors(
        &self,
        plane: &str,
        stream_type: &str,
        _: &str,
    ) -> Result<Option<Vec<permguard_host_core::operations::streams::AnchorView>>, String> {
        Ok(((plane, stream_type) == ("data", "decisions")).then(|| vec![fixed_anchor()]))
    }
}

/// WP-5.7b: `host streams` reads the Host's streams over both transports and prints the same
/// answer; a stream the Host does not serve is refused with its code.
#[test]
fn the_stream_commands_answer_the_same_over_both_transports() {
    let root = scratch("streams");
    let pki = Pki::new(&root);
    let authority = pki.authority();
    let (operator_certificate, operator_key) = pki.issue("operator", "operator");
    let tls = OperatorTls {
        authority: authority.clone(),
        certificate: operator_certificate,
        key: operator_key,
    };
    let (certificate, key) = pki.issue("host", "127.0.0.1");
    let host = launch_alone(root.join("host"), certificate, key);
    let resource = "plane/data/tenant/platform/profile/native/zone/0198f3bb-0000-7000-8000-000000000002/ledger/0198f3bb-0000-7000-8000-000000000003";
    let mut answers: Vec<Vec<Value>> = Vec::new();
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://127.0.0.1:{}", host.address.port());
        let mut seen = vec![call(
            &root,
            &endpoint,
            &tls,
            &words(&["host", "streams", "list"]),
        )];
        for what in [
            "frontier",
            "runs",
            "signers",
            "subscriptions",
            "gaps",
            "anchors",
        ] {
            seen.push(call(
                &root,
                &endpoint,
                &tls,
                &words(&[
                    "host",
                    "streams",
                    what,
                    "data",
                    "decisions",
                    "--resource",
                    resource,
                ]),
            ));
        }
        let unknown = cli(
            &root,
            &endpoint,
            &tls,
            &words(&[
                "host",
                "streams",
                "frontier",
                "data",
                "nothing",
                "--resource",
                resource,
            ]),
        );
        // Refused with its code on stderr, nothing on stdout, the usage exit status.
        assert_eq!(unknown.status.code(), Some(64), "{scheme}");
        assert!(unknown.stdout.is_empty(), "{scheme}");
        let refusal: Value = serde_json::from_slice(&unknown.stderr).expect("a JSON refusal");
        assert_eq!(
            (refusal["class"].as_str(), refusal["code"].as_str()),
            (Some("not_found"), Some("stream_unknown")),
            "{scheme}"
        );
        answers.push(seen);
    }
    assert_eq!(answers[0], answers[1], "the same answer over REST and gRPC");
    let rest = &answers[0];
    assert_eq!(rest[0]["streams"][0]["retention"], "evidence");
    assert_eq!(rest[1]["producer"][0]["acknowledged"], 6);
    assert_eq!(
        rest[1]["resource"], resource,
        "the resource the Host decoded"
    );
    assert_eq!(
        rest[2]["runs"][0]["role"], "producer",
        "runs from the frontier"
    );
    assert_eq!(rest[2]["runs"][0]["oldest_retained"], 5);
    assert_eq!(rest[3]["runs"][0]["spans"][0]["kid"], "kid-1");
    assert_eq!(rest[4]["subscriptions"][0]["reason"], "gone");
    assert_eq!(rest[5]["gaps"][0]["low_watermark"], 5);
    assert_eq!(rest[6]["anchors"][0]["anchor"], "oQEC");
}

/// The JSON file a command wrote.
fn written(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("the file is written")).expect("JSON")
}

/// TC-2: the `host keys`, `host audit`, `host config`, `host status` and `host plans` commands
/// against an in-process Host, over REST and over gRPC: each answers what the Host holds, the
/// two-step revocation runs from the plan file it wrote, the bundle and the export walk their
/// pages into new owner-only files, and a refusal carries its code on both transports.
#[test]
fn the_host_operations_commands_answer_over_both_transports() {
    let root = scratch("operations");
    let pki = Pki::new(&root);
    let authority = pki.authority();
    let (operator_certificate, operator_key) = pki.issue("operator", "operator");
    let tls = OperatorTls {
        authority: authority.clone(),
        certificate: operator_certificate,
        key: operator_key,
    };
    let (certificate, key) = pki.issue("host", "127.0.0.1");
    let host = launch_alone(root.join("host"), certificate, key);
    let mut configs = Vec::new();
    let mut refusals = Vec::new();
    let mut first_records = Vec::new();
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://127.0.0.1:{}", host.address.port());
        let call = |args: &[&str]| call(&root, &endpoint, &tls, &words(args));
        let file = |name: &str| root.join(format!("{scheme}-{name}"));

        let status = call(&["host", "status"]);
        assert!(status["state"].is_string(), "{scheme}: {status}");
        assert_eq!(status["assurance"]["profile"], "production", "{scheme}");

        let rings = call(&["host", "keys", "list"]);
        let names: Vec<&str> = rings["rings"]
            .as_array()
            .expect("rings")
            .iter()
            .filter_map(|ring| ring["ring"].as_str())
            .collect();
        assert!(names.contains(&"host.operations"), "{scheme}: {names:?}");
        let ring = call(&[
            "host",
            "keys",
            "show",
            permguard_host::keys::ring::testing::DATA_ATTEST,
        ]);
        let epoch = ring["epoch"].as_u64().expect("an epoch");
        let before: Vec<String> = ring["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .filter_map(|key| key["kid"].as_str().map(str::to_owned))
            .collect();
        assert!(!before.is_empty(), "{scheme}");

        let rotated = call(&[
            "host",
            "keys",
            "rotate",
            permguard_host::keys::ring::testing::DATA_ATTEST,
            "--expected-epoch",
            &epoch.to_string(),
        ]);
        let new_kid = rotated["kid"].as_str().expect("the new kid").to_owned();
        assert!(
            rotated["receipt"]["operation_id"].is_string(),
            "{scheme}: {rotated}"
        );
        // BUG-0439: `show` prints each key's state beside the published set, which carries
        // none: the successor prepublished, with when it falls due, beside the active key.
        let shown = call(&[
            "host",
            "keys",
            "show",
            permguard_host::keys::ring::testing::DATA_ATTEST,
        ]);
        let states = shown["states"]["keys"].as_array().expect("key states");
        let successor = states
            .iter()
            .find(|key| key["kid"] == new_kid.as_str())
            .expect("the successor is listed");
        assert_eq!(successor["state"], "prepublished", "{scheme}: {shown}");
        assert!(successor["due_at"].is_string(), "{scheme}: {shown}");
        assert_eq!(
            states.iter().filter(|key| key["state"] == "active").count(),
            1,
            "{scheme}: {shown}"
        );
        assert!(
            shown["keys"]
                .as_array()
                .expect("the published set")
                .iter()
                .all(|key| key.get("state").is_none()),
            "{scheme}: {shown}"
        );
        let retired = before
            .iter()
            .find(|kid| **kid != new_kid)
            .expect("a key other than the new one")
            .clone();

        // A two-step revocation: the plan written once to a new file, run from it.
        let plan_file = file("revoke.json");
        let planned = call(&[
            "host",
            "keys",
            "revoke",
            "plan",
            permguard_host::keys::ring::testing::DATA_ATTEST,
            &retired,
            "--reason",
            "compromise",
            "--out",
            plan_file.to_str().expect("UTF-8"),
        ]);
        assert_eq!(written(&plan_file), planned, "{scheme}");
        let again = cli(
            &root,
            &endpoint,
            &tls,
            &words(&[
                "host",
                "keys",
                "revoke",
                "plan",
                permguard_host::keys::ring::testing::DATA_ATTEST,
                &retired,
                "--reason",
                "compromise",
                "--out",
                plan_file.to_str().expect("UTF-8"),
            ]),
        );
        assert_eq!(
            again.status.code(),
            Some(64),
            "{scheme}: a plan file is never overwritten"
        );
        let refusal: Value = serde_json::from_slice(&again.stderr).expect("a JSON refusal");
        assert!(
            refusal["message"]
                .as_str()
                .is_some_and(|text| text.contains("--out")),
            "{scheme}: {refusal}"
        );
        assert_eq!(
            written(&plan_file),
            planned,
            "{scheme}: the first plan kept"
        );
        let revoked = call(&[
            "host",
            "keys",
            "revoke",
            "run",
            permguard_host::keys::ring::testing::DATA_ATTEST,
            "--confirm-file",
            plan_file.to_str().expect("UTF-8"),
        ]);
        assert_eq!(revoked["kid"], retired.as_str(), "{scheme}");

        // The verification bundle, every page, in the shape an import reads.
        let bundle_file = file("bundle.json");
        let bundled = call(&[
            "host",
            "keys",
            "bundle",
            "export",
            "--resource",
            "host",
            "--out",
            bundle_file.to_str().expect("UTF-8"),
        ]);
        let bundle = written(&bundle_file);
        assert_eq!(bundle["resource"], "host", "{scheme}");
        assert!(bundle["manifest"].as_str().is_some_and(|m| !m.is_empty()));
        assert_eq!(
            bundled["items"].as_u64(),
            Some(bundle["items"].as_array().expect("items").len() as u64),
            "{scheme}"
        );
        assert_eq!(
            bundled["bundle_digest"], bundle["bundle_digest"],
            "{scheme}"
        );

        // The security trail holds the rotation and the revocation.
        let page = call(&[
            "host",
            "audit",
            "query",
            "--class",
            "security",
            "--resource",
            "host",
            "--limit",
            "1000",
        ]);
        let actions: Vec<&str> = page["records"]
            .as_array()
            .expect("records")
            .iter()
            .filter_map(|record| record["action"].as_str())
            .collect();
        assert!(
            actions.contains(&"host.keys.rotated"),
            "{scheme}: {actions:?}"
        );
        // The time bounds reach the Host: nothing after the far future, nothing before 2001.
        for (bound, instant) in [
            ("--from", "2099-01-01T00:00:00Z"),
            ("--to", "2001-01-01T00:00:00Z"),
        ] {
            let none = call(&[
                "host",
                "audit",
                "query",
                "--class",
                "security",
                "--resource",
                "host",
                bound,
                instant,
            ]);
            assert_eq!(
                none["records"].as_array().map(Vec::len),
                Some(0),
                "{scheme} {bound}: {none}"
            );
        }
        // The trail's first record, the same bytes whichever transport carried it.
        let first = call(&[
            "host",
            "audit",
            "query",
            "--class",
            "security",
            "--resource",
            "host",
            "--limit",
            "1",
        ]);
        first_records.push(first["records"][0].clone());
        assert!(first["next_cursor"].is_string(), "{scheme}: {first}");
        let checkpoints = call(&[
            "host",
            "audit",
            "checkpoints",
            "--class",
            "security",
            "--resource",
            "host",
        ]);
        assert_eq!(checkpoints["class"], "security", "{scheme}");
        let export_file = file("audit.json");
        let exported = call(&[
            "host",
            "audit",
            "export",
            "--class",
            "security",
            "--resource",
            "host",
            "--out",
            export_file.to_str().expect("UTF-8"),
        ]);
        let export = written(&export_file);
        let frontier = export["frontier"].as_u64().expect("a frontier");
        assert_eq!(exported["frontier"].as_u64(), Some(frontier), "{scheme}");
        let records: usize = export["pages"]
            .as_array()
            .expect("pages")
            .iter()
            .map(|page| page["records"].as_array().map_or(0, Vec::len))
            .sum();
        assert_eq!(
            exported["records"].as_u64(),
            Some(records as u64),
            "{scheme}"
        );
        assert!(records > 0, "{scheme}");

        configs.push(call(&["host", "config", "show", "--effective"]));

        // The revocation's plan is listed, consumed; its planner cannot approve it.
        let plans = call(&["host", "plans", "list"]);
        let plan_id = planned["plan_id"].as_str().expect("a plan id");
        let listed = plans["plans"]
            .as_array()
            .expect("plans")
            .iter()
            .find(|plan| plan["plan_id"] == plan_id)
            .unwrap_or_else(|| panic!("{scheme}: the plan is listed: {plans}"));
        assert_eq!(listed["status"], "consumed", "{scheme}");
        let approve = cli(
            &root,
            &endpoint,
            &tls,
            &words(&["host", "plans", "approve", plan_id]),
        );
        assert!(!approve.status.success(), "{scheme}");
        let refusal: Value = serde_json::from_slice(&approve.stderr).expect("a JSON refusal");
        refusals.push((refusal["class"].clone(), refusal["code"].clone()));
    }
    assert_eq!(
        configs[0], configs[1],
        "the same configuration over REST and gRPC"
    );
    assert_eq!(
        configs[0]["settings"][0]["key"], "PERMGUARD_LOG_LEVEL",
        "the settings carried"
    );
    // The public grants in force are carried beside the settings, on both transports (BUG-0202).
    assert_eq!(
        configs[0]["public_grants"],
        serde_json::json!([{"operations": ["lifecycle.read"], "selector": "host", "resource_types": ["*"]}]),
        "the public grants carried"
    );
    assert_eq!(
        first_records[0], first_records[1],
        "the same first record over REST and gRPC"
    );
    assert!(
        first_records[0]["record"]
            .as_str()
            .is_some_and(|record| !record.is_empty())
    );
    // Every file a command wrote is its owner's alone.
    #[cfg(unix)]
    for scheme in ["https", "grpcs"] {
        use std::os::unix::fs::PermissionsExt as _;
        for name in ["revoke.json", "bundle.json", "audit.json"] {
            let mode = std::fs::metadata(root.join(format!("{scheme}-{name}")))
                .expect("written")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{scheme}-{name}");
        }
    }
    assert_eq!(
        refusals[0], refusals[1],
        "the same refusal over REST and gRPC"
    );
}

/// Every file below `from`, copied to `to`: what a storage driver's snapshot holds.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("the copy");
    for entry in std::fs::read_dir(from).expect("lists").flatten() {
        let target = to.join(entry.file_name());
        if entry.file_type().expect("a type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copied");
        }
    }
}

/// TC-3: `host backup` over REST and over gRPC: the prepare writes the token to a new owner-only
/// file and never prints it, the list shows the backup, the finalize records the driver's
/// snapshot from the token file and an abort ends another; then, offline, `backup verify` checks
/// the snapshot taken inside the barrier against the printed manifest, the exported bundle and the
/// identity pin, and labels a changed one crash-consistent, exit 2.
#[test]
fn the_backup_commands_drive_a_snapshot_over_both_transports() {
    let root = scratch("backup");
    let pki = Pki::new(&root);
    let authority = pki.authority();
    let (operator_certificate, operator_key) = pki.issue("operator", "operator");
    let tls = OperatorTls {
        authority: authority.clone(),
        certificate: operator_certificate,
        key: operator_key,
    };
    let (certificate, key) = pki.issue("host", "127.0.0.1");
    let host_root = root.join("host");
    let host = launch_alone(host_root.clone(), certificate, key);
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://127.0.0.1:{}", host.address.port());
        let call = |args: &[&str]| call(&root, &endpoint, &tls, &words(args));
        let file = |name: &str| root.join(format!("{scheme}-{name}"));
        let token_file = file("backup.token");
        let output = cli(
            &root,
            &endpoint,
            &tls,
            &words(&[
                "host",
                "backup",
                "prepare",
                "--token-out",
                token_file.to_str().expect("UTF-8"),
            ]),
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let token = std::fs::read_to_string(&token_file).expect("the token");
        assert!(token.len() > 20, "{scheme}");
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains(token.trim())
                && !String::from_utf8_lossy(&output.stderr).contains(token.trim()),
            "{scheme}: the token is never printed"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&token_file)
                .expect("written")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{scheme}");
        }
        let prepared: Value = serde_json::from_slice(&output.stdout).expect("JSON");
        let listed = call(&["host", "backup", "list"]);
        let state = |listed: &Value| {
            listed["backups"]
                .as_array()
                .expect("backups")
                .iter()
                .find(|backup| backup["operation_id"] == prepared["operation_id"])
                .map(|backup| backup["state"].clone())
        };
        assert_eq!(state(&listed), Some(Value::from("prepared")), "{scheme}");

        // The storage driver's snapshot, inside the barrier.
        let snapshot = file("snapshot");
        copy_tree(&host_root, &snapshot);
        let snapshot_id = format!("copy:{scheme}");
        let finalized = call(&[
            "host",
            "backup",
            "finalize",
            "--backup-token-file",
            token_file.to_str().expect("UTF-8"),
            "--snapshot-id",
            &snapshot_id,
        ]);
        assert_eq!(finalized["state"], "finalized", "{scheme}");
        assert_eq!(finalized["snapshot_id"], snapshot_id.as_str(), "{scheme}");
        assert_eq!(
            state(&call(&["host", "backup", "list"])),
            Some(Value::from("finalized")),
            "{scheme}"
        );

        // Another backup, aborted.
        let second_token = file("second.token");
        call(&[
            "host",
            "backup",
            "prepare",
            "--token-out",
            second_token.to_str().expect("UTF-8"),
        ]);
        let aborted = call(&[
            "host",
            "backup",
            "abort",
            "--backup-token-file",
            second_token.to_str().expect("UTF-8"),
        ]);
        assert_eq!(aborted["state"], "aborted", "{scheme}");

        // Offline: the snapshot against its manifest, under the exported bundle and the pin.
        let bundle = file("bundle.json");
        call(&[
            "host",
            "keys",
            "bundle",
            "export",
            "--resource",
            "host",
            "--out",
            bundle.to_str().expect("UTF-8"),
        ]);
        let manifest = file("manifest.txt");
        std::fs::write(
            &manifest,
            prepared["manifest"].as_str().expect("a manifest"),
        )
        .expect("written");
        let verify_with = |volume: &Path, pin: &str| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_permguard"));
            for (name, _) in std::env::vars_os() {
                if name.to_string_lossy().starts_with("PERMGUARD_") {
                    command.env_remove(name);
                }
            }
            command
                .current_dir(&root)
                .env("PERMGUARD_CONFIG", root.join("cli-config.yml"))
                .args(["-o", "json", "-w"])
                .arg(&root)
                .args(["backup", "verify", "--volume"])
                .arg(volume)
                .arg("--manifest")
                .arg(&manifest)
                .arg("--bundle")
                .arg(&bundle)
                .args(["--pin", pin])
                .output()
                .expect("the local CLI runs")
        };
        let verify = |volume: &Path| verify_with(volume, &host.fingerprint);
        // Another pin: refused, never labelled, exit 2.
        let pinned = verify_with(&snapshot, "sha256:0000");
        assert_eq!(pinned.status.code(), Some(2), "{scheme}");
        let refusal: Value = serde_json::from_slice(&pinned.stderr).expect("a JSON refusal");
        assert_eq!(refusal["code"], "backup_unverified", "{scheme}");
        let verified = verify(&snapshot);
        assert!(
            verified.status.success(),
            "{scheme}: {} {}",
            String::from_utf8_lossy(&verified.stderr),
            String::from_utf8_lossy(&verified.stdout)
        );
        let verdict: Value = serde_json::from_slice(&verified.stdout).expect("JSON");
        assert_eq!(verdict["consistency"], "application_consistent", "{scheme}");
        assert_eq!(
            verdict["operation_id"], prepared["operation_id"],
            "{scheme}"
        );
        // A file of the snapshot changed: only crash-consistent, exit 2.
        std::fs::write(snapshot.join("host/VOLUME_ID.changed"), b"x").expect("written");
        let identity = snapshot.join("host/identity/BOOT");
        let mut bytes = std::fs::read(&identity).expect("a BOOT");
        bytes.push(0);
        std::fs::write(&identity, bytes).expect("changed");
        let changed = verify(&snapshot);
        assert_eq!(changed.status.code(), Some(2), "{scheme}");
        let verdict: Value = serde_json::from_slice(&changed.stdout).expect("JSON");
        assert_eq!(verdict["consistency"], "crash_consistent", "{scheme}");
    }
}

/// The runs the fake sweep was asked for: a plan never is one.
static SWEEPS_RUN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A sweep that removes nothing and says what it keeps and where it would stop; its runs counted.
struct Sweep;

impl permguard_host::gc::GcJob for Sweep {
    fn plan(
        &self,
        scope: &Resource,
    ) -> Result<permguard_host_core::operations::host::Report, permguard_host::gc::GcError> {
        Ok(sweep_report(scope, "grace"))
    }

    fn run(
        &self,
        scope: &Resource,
        _plan_id: &str,
    ) -> Result<permguard_host_core::operations::host::Report, permguard_host::gc::GcError> {
        SWEEPS_RUN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(sweep_report(scope, "bound"))
    }
}

fn sweep_report(scope: &Resource, kept: &str) -> permguard_host_core::operations::host::Report {
    permguard_host_core::operations::host::Report {
        entries: vec![permguard_host_core::operations::host::Entry {
            resource: format!("{scope}"),
            candidates: 3,
            candidate_bytes: 30,
            removed: 0,
            removed_bytes: 0,
            kept: vec![permguard_host_core::operations::host::Kept {
                reason: kept.to_owned(),
                count: 3,
            }],
        }],
        resumes_at: Some(format!("{scope}/ledger/l9")),
        skipped: vec![format!("{scope}/ledger/l2: unreadable")],
        omitted: 7,
    }
}

/// TC-4: `gc objects plan` changes nothing and writes its plan to a new owner-only file; `run`
/// presents its receipt once and prints what was removed, what was kept and why, and the receipt;
/// the run is audited even when it removes nothing; alike over REST and gRPC.
#[test]
fn the_object_sweep_is_planned_and_run_over_both_transports() {
    let root = scratch("gc");
    let pki = Pki::new(&root);
    let authority = pki.authority();
    let (operator_certificate, operator_key) = pki.issue("operator", "operator");
    let tls = OperatorTls {
        authority: authority.clone(),
        certificate: operator_certificate,
        key: operator_key,
    };
    let (certificate, key) = pki.issue("host", "127.0.0.1");
    let host = launch_alone(root.join("host"), certificate, key);
    let mut runs = Vec::new();
    let mut plans: Vec<Value> = Vec::new();
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://127.0.0.1:{}", host.address.port());
        let call = |args: &[&str]| call(&root, &endpoint, &tls, &words(args));
        // The whole Plane and one ledger: the scope each names.
        for (args, scope) in [
            (vec![], "plane/control"),
            (
                vec![
                    "--zone",
                    "0198f3bb-0000-7000-8000-000000000002",
                    "--ledger",
                    "0198f3bb-0000-7000-8000-000000000003",
                ],
                "plane/control/tenant/platform/profile/native/zone/0198f3bb-0000-7000-8000-000000000002/ledger/0198f3bb-0000-7000-8000-000000000003",
            ),
        ] {
            let file = root.join(format!("{scheme}-{}-gc.plan", args.len()));
            let mut all = vec!["gc", "objects", "plan"];
            all.extend(args.iter().copied());
            all.extend(["--out", file.to_str().expect("UTF-8")]);
            assert_eq!(call(&all)["resource"], scope, "{scheme}");
        }
        // An id that is not one component, and a plan of another job, are refused.
        let refused = cli(
            &root,
            &endpoint,
            &tls,
            &words(&[
                "gc",
                "objects",
                "plan",
                "--zone",
                "z1/ledger/x",
                "--out",
                root.join(format!("{scheme}-bad.plan"))
                    .to_str()
                    .expect("UTF-8"),
            ]),
        );
        assert_eq!(refused.status.code(), Some(64), "{scheme}");
        assert!(!root.join(format!("{scheme}-bad.plan")).exists());
        let other = root.join(format!("{scheme}-mirrors.plan"));
        std::fs::write(
            &other,
            serde_json::json!({
                "job": "mirrors", "resource": "plane/data", "plan_id": "p", "plan_digest": "d",
                "expires": "2099-01-01T00:00:00Z", "receipt": "AA", "approvals_required": 0,
                "report": {"entries": [], "resumes_at": null, "skipped": [], "omitted": 0}
            })
            .to_string(),
        )
        .expect("written");
        let refused = cli(
            &root,
            &endpoint,
            &tls,
            &words(&[
                "gc",
                "objects",
                "run",
                "--confirm-file",
                other.to_str().expect("UTF-8"),
            ]),
        );
        assert_eq!(refused.status.code(), Some(64), "{scheme}");
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("plans the `mirrors` job"),
            "{scheme}: refused before the Host is asked"
        );
        let plan_file = root.join(format!("{scheme}-gc.plan"));
        let planned = call(&[
            "gc",
            "objects",
            "plan",
            "--zone",
            "0198f3bb-0000-7000-8000-000000000002",
            "--out",
            plan_file.to_str().expect("UTF-8"),
        ]);
        let before = SWEEPS_RUN.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            planned["resource"],
            "plane/control/tenant/platform/profile/native/zone/0198f3bb-0000-7000-8000-000000000002",
            "{scheme}"
        );
        assert_eq!(planned["approvals_required"], 0, "{scheme}");
        assert!(
            planned["expires"]
                .as_str()
                .and_then(permguard_core::time::from_rfc3339)
                .is_some(),
            "{scheme}: {planned}"
        );
        let report = &planned["report"];
        assert_eq!(
            report["entries"][0]["kept"][0]["reason"], "grace",
            "{scheme}"
        );
        assert_eq!(
            (
                report["entries"][0]["candidates"].as_u64(),
                report["entries"][0]["candidate_bytes"].as_u64(),
                report["omitted"].as_u64()
            ),
            (Some(3), Some(30), Some(7)),
            "{scheme}"
        );
        assert_eq!(
            report["resumes_at"],
            "plane/control/tenant/platform/profile/native/zone/0198f3bb-0000-7000-8000-000000000002/ledger/l9",
            "{scheme}"
        );
        assert_eq!(
            report["skipped"][0],
            "plane/control/tenant/platform/profile/native/zone/0198f3bb-0000-7000-8000-000000000002/ledger/l2: unreadable"
        );
        let mut plan = planned.clone();
        for minted in ["receipt", "plan_id", "plan_digest", "expires"] {
            plan[minted] = Value::Null;
        }
        plans.push(plan);
        assert_eq!(written(&plan_file), planned, "{scheme}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&plan_file)
                .expect("written")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{scheme}");
        }
        let ran = call(&[
            "gc",
            "objects",
            "run",
            "--confirm-file",
            plan_file.to_str().expect("UTF-8"),
        ]);
        assert_eq!(ran["plan_id"], planned["plan_id"], "{scheme}");
        assert_eq!(ran["report"]["entries"][0]["removed"], 0, "{scheme}");
        assert_eq!(ran["report"]["entries"][0]["kept"][0]["reason"], "bound");
        assert_eq!(
            SWEEPS_RUN.load(std::sync::atomic::Ordering::SeqCst),
            before + 1,
            "{scheme}: the plan ran nothing, the run ran once"
        );
        assert!(
            ran["receipt"]["operation_id"]
                .as_str()
                .is_some_and(|id| !id.is_empty()),
            "{scheme}: {ran}"
        );
        // BUG-0095: the receipt names the trail as the audit routes do, and the record.
        assert_eq!(
            ran["receipt"]["audit"]["trail"], "security:host",
            "{scheme}: {ran}"
        );
        assert!(ran["receipt"]["audit"]["seq"].is_u64(), "{scheme}: {ran}");
        assert!(
            ran["receipt"]["audit"]["digest"]
                .as_str()
                .is_some_and(|digest| !digest.is_empty()),
            "{scheme}: {ran}"
        );
        let again = cli(
            &root,
            &endpoint,
            &tls,
            &words(&[
                "gc",
                "objects",
                "run",
                "--confirm-file",
                plan_file.to_str().expect("UTF-8"),
            ]),
        );
        assert!(!again.status.success(), "{scheme}: a receipt runs once");
        let refusal: Value = serde_json::from_slice(&again.stderr).expect("a JSON refusal");
        assert_eq!(refusal["code"], "plan_expired", "{scheme}");
        let mut answer = ran.clone();
        answer["receipt"] = Value::Null;
        answer["plan_id"] = Value::Null;
        runs.push(answer);
    }
    assert_eq!(runs[0], runs[1], "the same run over REST and gRPC");
    assert_eq!(plans[0], plans[1], "the same plan over REST and gRPC");
    // Audited, though nothing was removed.
    let endpoint = format!("https://127.0.0.1:{}", host.address.port());
    let page = call(
        &root,
        &endpoint,
        &tls,
        &words(&[
            "host",
            "audit",
            "query",
            "--class",
            "security",
            "--resource",
            "host",
            "--limit",
            "1000",
        ]),
    );
    let ran = page["records"]
        .as_array()
        .expect("records")
        .iter()
        .filter(|record| record["action"] == "host.gc.ran")
        .count();
    assert!(
        ran >= 2,
        "a run is audited even when it removes nothing: {page}"
    );
}

/// TC-5: `evidence anchors <zone> <ledger>` reads the retained prefix anchors of the ledger's
/// decision and event streams through the Operations API, alike over REST and gRPC, says which
/// stream the Host does not keep, and refuses an id that is not one.
#[test]
fn the_evidence_anchors_answer_over_both_transports() {
    let root = scratch("anchors");
    let pki = Pki::new(&root);
    let authority = pki.authority();
    let (operator_certificate, operator_key) = pki.issue("operator", "operator");
    let tls = OperatorTls {
        authority: authority.clone(),
        certificate: operator_certificate,
        key: operator_key,
    };
    let (certificate, key) = pki.issue("host", "127.0.0.1");
    let host = launch_alone(root.join("host"), certificate, key);
    let mut answers = Vec::new();
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://127.0.0.1:{}", host.address.port());
        let anchors = call(
            &root,
            &endpoint,
            &tls,
            &words(&[
                "evidence",
                "anchors",
                "0198f3bb-0000-7000-8000-000000000002",
                "0198f3bb-0000-7000-8000-000000000003",
            ]),
        );
        assert_eq!(
            anchors["resource"],
            "plane/data/tenant/platform/profile/native/zone/0198f3bb-0000-7000-8000-000000000002/ledger/0198f3bb-0000-7000-8000-000000000003",
            "{scheme}"
        );
        let decisions = &anchors["streams"][0];
        assert_eq!(decisions["stream_type"], "decisions", "{scheme}");
        assert_eq!(
            (&decisions["served"], &decisions["held"]),
            (&Value::Bool(true), &Value::Bool(true)),
            "{scheme}"
        );
        assert_eq!(
            decisions["anchors"]["anchors"][0]["anchor"], "oQEC",
            "{scheme}"
        );
        // A stream type the Host does not serve is said so, without anchors.
        let events = &anchors["streams"][1];
        assert_eq!(events["stream_type"], "events", "{scheme}");
        assert_eq!(
            (&events["served"], &events["held"]),
            (&Value::Bool(false), &Value::Bool(false)),
            "{scheme}"
        );
        assert!(events.get("anchors").is_none(), "{scheme}");
        // BUG-0297: a ledger no stream of the Host holds, ids that name nothing or swapped, is
        // not found, exit 64, and no document is printed.
        for (zone, ledger) in [
            (
                "0198f3bb-0000-7000-8000-000000000002",
                "0198f3bb-0000-7000-8000-000000000404",
            ),
            (
                "0198f3bb-0000-7000-8000-000000000003",
                "0198f3bb-0000-7000-8000-000000000002",
            ),
        ] {
            let elsewhere = cli(
                &root,
                &endpoint,
                &tls,
                &words(&["evidence", "anchors", zone, ledger]),
            );
            assert_eq!(elsewhere.status.code(), Some(64), "{scheme}");
            let said = String::from_utf8_lossy(&elsewhere.stderr);
            assert!(said.contains("ledger_not_held"), "{scheme}: {said}");
            assert!(
                elsewhere.stdout.is_empty(),
                "{scheme}: nothing served is printed"
            );
        }
        // A name is refused as one, before the Host is asked.
        let named = cli(
            &root,
            &endpoint,
            &tls,
            &words(&["evidence", "anchors", "acme", "main-ledger"]),
        );
        assert_eq!(named.status.code(), Some(64), "{scheme}");
        let refused = cli(
            &root,
            &endpoint,
            &tls,
            &words(&["evidence", "anchors", "z1/ledger", "l1"]),
        );
        assert_eq!(refused.status.code(), Some(64), "{scheme}");
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("are ids"),
            "{scheme}: refused before the Host is asked"
        );
        answers.push(anchors);
    }
    assert_eq!(
        answers[0], answers[1],
        "the same anchors over REST and gRPC"
    );
}

/// `2-command-line-commands.md` (host identity): an operator rotates the Host identity, over REST
/// and over gRPC; and bootstraps the recovery principal of a volume offline.
#[test]
fn the_identity_and_bootstrap_commands_answer_over_both_transports() {
    let root = scratch("grants-identity");
    let pki = Pki::new(&root);
    let authority = pki.authority();
    let (operator_certificate, operator_key) = pki.issue("operator", "operator");
    let tls = OperatorTls {
        authority: authority.clone(),
        certificate: operator_certificate,
        key: operator_key,
    };
    let (certificate, key) = pki.issue("host", "127.0.0.1");
    let host = launch_alone(root.join("host"), certificate, key);
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://127.0.0.1:{}", host.address.port());
        let call = |args: &[&str]| call(&root, &endpoint, &tls, &words(args));
        // Each space's credential, the Host's first (`req1-iam-community.md` Run a Plane with its
        // credential): its identifier, its kind, its issuer, its expiry and `x5t#S256`.
        let listed = call(&["host", "credential", "show"]);
        let host_credential = &listed["credentials"][0];
        assert_eq!(host_credential["space"], "host", "{scheme}: {listed}");
        assert_eq!(
            host_credential["identifier"],
            format!(
                "permguard://cluster.local/global/local-region/platform/host/{}",
                host.host_id
            ),
            "{scheme}"
        );
        assert_eq!(
            (&host_credential["kind"], &host_credential["key"]),
            (&serde_json::json!("files"), &serde_json::json!("file")),
            "{scheme}"
        );
        assert!(
            host_credential["x5t_s256"]
                .as_str()
                .is_some_and(|x5t| x5t.len() == 43),
            "{scheme}: {listed}"
        );
        assert!(host_credential["issuer"].is_string(), "{scheme}: {listed}");
        assert!(host_credential["expires"].is_string(), "{scheme}");
        // The identity rotates to its next epoch online; a rotation from a stale epoch is refused.
        let shown = call(&["host", "identity", "show"]);
        let epoch = shown["epoch"].as_u64().expect("an epoch");
        let rotated = call(&[
            "host",
            "identity",
            "rotate",
            "--expected-epoch",
            &epoch.to_string(),
        ]);
        assert!(rotated["succession"].is_string(), "{scheme}: {rotated}");
        let again = call(&["host", "identity", "show"]);
        assert_eq!(
            again["epoch"].as_u64(),
            Some(epoch + 1),
            "{scheme}: {again}"
        );
        assert_eq!(again["host_id"], shown["host_id"], "the same Host");
        assert_eq!(
            again["successions"].as_array().map(Vec::len),
            Some(usize::try_from(epoch).expect("small")),
            "{scheme}: a succession per rotation"
        );
        let stale = cli(
            &root,
            &endpoint,
            &tls,
            &words(&[
                "host",
                "identity",
                "rotate",
                "--expected-epoch",
                &epoch.to_string(),
            ]),
        );
        assert!(
            !stale.status.success(),
            "{scheme}: a stale epoch is refused"
        );
        let refusal: Value = serde_json::from_slice(&stale.stderr).expect("a JSON refusal");
        assert_eq!(
            (refusal["class"].as_str(), refusal["code"].as_str()),
            (
                Some("conflict"),
                Some(permguard_core::codes::host::REVISION_MISMATCH)
            ),
            "{scheme}: refused for its epoch, not for anything else: {refusal}"
        );
    }

    // The recovery principal of a volume, offline: committed once, replayed exactly, and another
    // fingerprint refused.
    let volume = root.join("offline-volume");
    std::fs::create_dir_all(&volume).expect("created");
    // A Server Host volume the server has started on once, and released.
    drop(Volume::claim(&volume, AssuranceProfile::Development).expect("claimed"));
    let fingerprint = format!("sha256:{}", "ab".repeat(32));
    let bootstrap = |fingerprint: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_permguard"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("PERMGUARD_") {
                command.env_remove(name);
            }
        }
        command
            .current_dir(&root)
            .env("PERMGUARD_CONFIG", root.join("cli-config.yml"))
            .args(["-o", "json", "host", "grants", "bootstrap", "--volume"])
            .arg(&volume)
            .args(["--fingerprint", fingerprint])
            .output()
            .expect("the local CLI runs")
    };
    let answered = |output: &Output| -> Value {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("JSON")
    };
    let first = answered(&bootstrap(&fingerprint));
    assert_eq!(first["fingerprint"], fingerprint.as_str());
    assert_eq!(
        first["principal"],
        format!("cert:{fingerprint}").as_str(),
        "{first}"
    );
    assert_eq!(first["already_there"], false, "{first}");
    let replayed = answered(&bootstrap(&fingerprint));
    assert_eq!(replayed["already_there"], true, "{replayed}");
    let other = bootstrap(&format!("sha256:{}", "cd".repeat(32)));
    assert_eq!(other.status.code(), Some(64));
    let refusal: Value = serde_json::from_slice(&other.stderr).expect("a JSON refusal");
    assert!(
        refusal["message"]
            .as_str()
            // The commitment is written once.
            .is_some_and(|text| text.contains("written once")),
        "{refusal}"
    );
}
