// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Operations API (WP-2.5): both transports answer the same vectors through one facade, a
//! retried mutation returns its stored result on each, and the listener binds `admin.addr` over
//! TLS, gated and authenticated like every other surface.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use permguard_conformance::contracts::{host_v1, membership_v1, stream_v1};
use permguard_conformance::parity::{Outcome, assert_parity, serve};
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{
    Actor, ActorContext, Authenticator, Principal, Resource, Selector, operations,
};
use permguard_core::config::{
    SETTING_ADMIN_ADDR, SETTING_ADMIN_TLS_CERT, SETTING_ADMIN_TLS_KEY, SETTING_ASSURANCE_PROFILE,
    SETTING_AUTOGENERATE, SETTING_DEVELOPMENT_MODE, SETTING_WORKING_DIR,
};
use permguard_core::identifier::HostId;
use permguard_core::{
    AccessDenial, BuildSettings, Config, Disclosure, Health, Layers, ProductIdentity,
    ServerContext, Service as _,
};
use permguard_host::api::members::MembershipsApi;
use permguard_host::api::sessions::PeerSessions;
use permguard_host::api::{Composition, HostApi};
use permguard_host::authz::{Authorization, PublicGrant};
use permguard_host::blocking::{Blocking, Store};
use permguard_host::composition::HOST_OPERATIONS;
use permguard_host_core::operations::host::{Assurance, Effective};
use permguard_host_core::storage::volume::Volume;
use permguard_server::host_api::{self, OperationsApiService};
use permguard_server::plane::Routes;
use permguard_std::audit::RecordingAuditSink;
use permguard_std::storage::MemoryStorage;
use permguard_transport::ActorLayer;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const ADMIN: &str = "sa:admin";
const STRANGER: &str = "sa:stranger";

/// Identifiers and instants a mutation mints: two facades cannot share them.
const MINTED: &[&str] = &[
    "grant_id",
    "operation_id",
    "issued_at",
    "plan_id",
    "plan_digest",
    "expires",
    // A revision names the grant it is about and the second it happened.
    "target",
    "at",
    // The identity each facade provisioned for itself, and its bytes per transport.
    "document",
    "successions",
    "succession",
    "first_public_key",
    // The ring keys each facade generated, and what names and binds them (WP-3.1).
    "kid",
    "x",
    "digest",
    "binding",
    // The verification bundle each facade built of its own keys (WP-3.4).
    "frontier",
    "manifest",
    "bundle_digest",
    "items",
    // A stream anchor's bytes: base64 over REST, bytes over gRPC.
    "anchor",
    "token",
    "created_at",
    // The identity each facade's reset retired and provisioned (WP-4.1).
    "old_host_id",
    "host_id",
    "fingerprint",
    "first_fingerprint",
    "witness",
    // The plan receipts and approvals each facade signed with its own key (WP-3.9).
    "receipt",
    "approval",
    // The audit records each facade wrote, at its own time and boot (WP-3.7).
    "record",
    // And the `keys export` document of each facade's own operations ring.
    "verification_keys",
    // The backups each facade prepared (WP-7.8): their operation, barrier and end.
    "backup",
    "expires_at",
    "ended_at",
];

fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-host-api-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("the scratch directory is created");
    path
}

/// The authenticator of these tests: `Bearer <name>` is a token of `<name>`, the administrator's
/// holding every operation on the Host and anybody else's nothing, so a vector names who it acts
/// as the same way on both transports.
struct Bearers;

/// The scopes the administrator's token holds: every operation, on the Host.
fn admin_grant() -> permguard_core::authz::TokenGrant {
    permguard_core::authz::TokenGrant {
        tenant: None,
        expires_at: u64::MAX,
        degraded: false,
        audience:
            "permguard://cluster.local/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf"
                .to_owned(),
        confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
        details: [
            Resource::host(),
            Resource::plane("control"),
            Resource::plane("data"),
        ]
        .into_iter()
        .map(|resource| permguard_core::authz::AuthorizationDetail {
            actions: operations::ALL
                .iter()
                .map(|operation| (*operation).to_owned())
                .collect(),
            selector: Selector::under(resource),
        })
        .collect(),
        jti: "jti-of-admin".to_owned(),
        list_uri: "https://authority.test/authority/v1/status-lists/l".to_owned(),
        list_iat: 1,
        list_digest: [0; 32],
        list_index: 0,
    }
}

impl Authenticator for Bearers {
    fn authenticate(
        &self,
        presented: &permguard_core::authz::Presented<'_>,
    ) -> Result<Actor, AccessDenial> {
        let bearer = presented.bearer;
        match bearer {
            Some(name) => Ok(Actor::Authenticated(ActorContext::of_token(
                Principal::of_subject(
                    "https://authority.test",
                    &format!(
                        "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/{}",
                        name.strip_prefix("sa:").unwrap_or(name)
                    ),
                )
                .expect("a principal"),
                if name == ADMIN {
                    admin_grant()
                } else {
                    permguard_core::authz::TokenGrant {
                        tenant: None,
                        expires_at: u64::MAX,
                        degraded: false,
                        audience: "permguard://cluster.local/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf".to_owned(),
                        confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                        details: Vec::new(),
                        ..admin_grant()
                    }
                },
            ))),
            None => Ok(Actor::Anonymous),
        }
    }
}

/// The same mapping, as the gRPC boundary would apply it before the handlers.
fn bearer_interceptor(
    mut request: tonic::Request<()>,
) -> Result<tonic::Request<()>, tonic::Status> {
    let bearer = request
        .metadata()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_owned);
    let actor = Bearers
        .authenticate(&permguard_core::authz::Presented::new(
            None,
            bearer.as_deref(),
        ))
        .expect("the test mapper never refuses");
    request.extensions_mut().insert(Arc::new(actor));
    Ok(request)
}

/// A facade over its own volume, the administrator's token holding every Host operation and
/// `keys.read` public, as a deployment would declare it.
fn facade(tag: &str) -> Arc<MembershipsApi> {
    facade_on(tag).0
}

/// [`facade`], and the volume it keeps its stores on.
fn facade_on(tag: &str) -> (Arc<MembershipsApi>, PathBuf) {
    let (_, memberships, root) = host_with(tag, Parts::BOTH);
    (memberships.expect("the Host has memberships"), root)
}

/// Which parts a Host of these tests has.
#[derive(Clone, Copy, Debug)]
struct Parts {
    memberships: bool,
    streams: bool,
}

impl Parts {
    const NONE: Self = Self {
        memberships: false,
        streams: false,
    };
    const BOTH: Self = Self {
        memberships: true,
        streams: true,
    };
}

/// The facade of a Host of `parts`, its memberships when it has them, and the volume it keeps its
/// stores on.
fn host_with(tag: &str, parts: Parts) -> (Arc<HostApi>, Option<Arc<MembershipsApi>>, PathBuf) {
    let root = scratch(tag);
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let mutations = Arc::new(
        permguard_host::operations::mutation::Mutations::open_offline(
            &volume,
            permguard_host::membership::registry(),
            "test",
        )
        .expect("the mutation journal opens"),
    );
    let keys_path = permguard_host::identity::directories(&volume)
        .expect("the identity directory")
        .1
        .path()
        .to_path_buf();
    let provisioner: permguard_host::identity::reset::Provisioner = Arc::new(move |_| {
        Ok(Arc::new(permguard_host::keys::FileKeyProvider::new(
            permguard_host_core::storage::Dir::open(&keys_path)?,
        ))
            as Arc<dyn permguard_host_core::keys::KeyProvider>)
    });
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
        .expect("the identity is provisioned")
        .with_provisioner(provisioner),
    );
    let (replay, _) = permguard_host::api::replay::files::FileReplay::open(
        &volume,
        permguard_core::time::unix_now(),
    )
    .expect("the replay opens");
    let replay = permguard_host::api::Replay::new(std::sync::Arc::new(replay));
    // The operations ring, on the volume and bound by the identity (WP-3.1).
    let ring = Arc::new(
        permguard_host::keys::ring::Ring::open(
            &volume,
            HOST_OPERATIONS.as_str(),
            permguard_host::identity::Suite::Ed25519Sha256V1,
            permguard_host::keys::ring::Policy {
                publish_ahead: std::time::Duration::from_secs(600),
                rotate_every: std::time::Duration::from_secs(3600),
                retain: std::time::Duration::from_secs(7200),
            },
            Arc::new(permguard_host::time::TimeGuard::system(
                std::time::Duration::from_secs(30),
            )),
        )
        .expect("the ring opens")
        .with_binder(identity.clone()),
    );
    permguard_core::KeyManager::maintain(ring.as_ref()).expect("the ring is maintained");
    let keys = Arc::new(permguard_host::keys::registry::Registry::new(
        Some(Arc::clone(&identity)),
        vec![Arc::clone(&ring)],
    ));
    let members = permguard_host::membership::Store::open(
        &volume,
        permguard_host::membership::sides::testing::SPACE,
        Arc::new(permguard_host::membership::contracts::testing::known()),
    )
    .expect("the memberships open");
    // Two `operations` records of the Host in the trail the audit routes read (WP-3.7): the
    // offline mutation journal writes `security:host` through an engine of its own.
    let audit = Arc::new(
        permguard_host::audit::Engine::open(
            &volume,
            permguard_host::membership::registry(),
            permguard_host::audit::Stamp::draw(
                identity.host_id(),
                "9.9.9",
                permguard_host::audit::config_revision([]),
            )
            .expect("a stamp"),
            Arc::new(permguard_host::time::TimeGuard::system(
                std::time::Duration::from_secs(30),
            )),
            None,
        )
        .expect("the audit engine opens"),
    );
    // Sealed under the operations ring, as the server seals them: what a reset checkpoints.
    audit.seal_with(ring as Arc<dyn permguard_host::audit::checkpoint::CheckpointSigner>);
    for _ in 0..2 {
        audit
            .append(
                &permguard_core::AuditEvent::new(
                    "server.start",
                    permguard_core::Subject::System("host"),
                ),
                None,
            )
            .expect("an operations record");
    }
    // The volume stays claimed for the life of the test process: the store holds its directory.
    // The volume's backups (WP-7.8), opened while the volume is claimed.
    let backups = permguard_host::operations::backup::Backups::open(&volume, Default::default())
        .expect("the backups open");
    std::mem::forget(volume);
    let api = Arc::new(
        HostApi::new(Composition {
            authorization: Arc::new(Authorization::public_only(&[PublicGrant::new(
                &[operations::KEYS_READ],
                Selector::exactly(Resource::host()),
            )])),
            replay,
            keys,
            health: Health::new(),
            assurance: Assurance::of(
                &permguard_core::assurance::Assurance::new(
                    AssuranceProfile::Development,
                    [permguard_core::assurance::Control::Tls13Only],
                )
                .report(&[permguard_core::assurance::Relaxation::CustodyPlaintext]),
            ),
            effective: Effective {
                revision: 0,
                settings: Vec::new(),
                public_grants: Vec::new(),
            },
            trail: "recording".to_owned(),
            mutations: Some(Arc::clone(&mutations) as _),
            identity: Some(identity),
            time: Arc::new(permguard_host::time::TimeGuard::system(
                std::time::Duration::from_secs(30),
            )),
            peer_sessions: permguard_core::PeerSessionsReport {
                served: false,
                reason: Some(permguard_core::PeerSessionsReport::NO_LISTENER),
            },
            // A listener of each authentication shape, with and without a TLS minimum (WP-2.11).
            listeners: vec![
                permguard_core::ListenerReport::of(
                    "data-http",
                    permguard_core::ListenerClass::PlanePublic,
                    None,
                    true,
                ),
                permguard_core::ListenerReport::of(
                    "operations-api",
                    permguard_core::ListenerClass::Operations,
                    Some(
                        &permguard_core::TlsSettings::new("c", "k")
                            .with_client_auth(permguard_core::ClientAuth::Credential)
                            .with_min_version(permguard_core::TlsVersion::V1_2),
                    ),
                    false,
                ),
            ],
            audit: Some(audit),
        })
        .with_backups(
            Arc::new(permguard_host::operations::backup::OnVolume::new(
                Arc::new(backups),
                mutations,
            )),
            None,
            None,
        ),
    );
    let sides = vec![Arc::new(permguard_host::api::members::MembershipService {
        space: permguard_host::membership::sides::testing::space(),
        control: None,
        store: members,
        contracts: Arc::new(permguard_host::membership::contracts::testing::known()),
        connector: None,
        appraisal: permguard_host::membership::appraisal::Appraisal::default(),
        live: Arc::default(),
        shipping: None,
        importing: None,
    })];
    let memberships = parts.memberships.then(|| {
        Arc::new(MembershipsApi::new(
            permguard_host::api::PartApi::over(Arc::clone(&api)),
            sides,
            PeerSessions::none(),
        ))
    });
    let streams = parts.streams.then(|| permguard_host::api::Answers {
        streams: Some(Arc::new(FixedStreams)),
        ..permguard_host::api::Answers::default()
    });
    api.with_parts(
        streams
            .into_iter()
            .chain(
                memberships
                    .as_ref()
                    .map(|memberships| memberships.answers()),
            )
            .collect(),
    )
    .expect("each answers its own");
    // The object sweep a Control Plane provides (WP-7.11b), answering fixed reports.
    api.gc_jobs()
        .provide(
            permguard_host::gc::OBJECTS,
            "control",
            None,
            Arc::new(FixedSweep) as Arc<dyn permguard_host::gc::GcJob>,
        )
        .expect("the object sweep is provided");
    (api, memberships, root)
}

/// What the routes over `api` read, their blocking calls in the pool of `store`.
fn served(api: &Arc<HostApi>, store: Store) -> host_api::Served {
    host_api::Served::new(
        Arc::clone(api),
        Disclosure::Full,
        permguard_host::blocking::for_tests(store),
    )
}

/// The Operations API over `api` and its Host.
fn routes(api: Arc<MembershipsApi>, disclosure: Disclosure, pool: Blocking) -> Routes {
    let served = host_api::Served::new(Arc::clone(api.host()), disclosure, pool);
    host_api::routes(&served, Some(api))
}

/// The Operations API's REST routes over `api` and its Host.
fn rest_routes(api: Arc<MembershipsApi>, disclosure: Disclosure, pool: Blocking) -> Routes {
    let served = host_api::Served::new(Arc::clone(api.host()), disclosure, pool);
    host_api::http::routes(&served, Some(api))
}

/// The Peer API over `api` and its Host.
fn peer_routes(api: Arc<MembershipsApi>, disclosure: Disclosure, pool: Blocking) -> Routes {
    let served = host_api::Served::new(Arc::clone(api.host()), disclosure, pool);
    host_api::peer_routes(&served, Some(api))
}

/// `context` holding `api` and its Host, as the composition hands them to the listeners.
fn holding<'a>(context: ServerContext<'a>, api: Arc<MembershipsApi>) -> ServerContext<'a> {
    context
        .with_host_handles(Arc::clone(api.host()) as _)
        .with_host_handles(api)
}

/// A sweep answering one ledger's fixed report (WP-7.11b).
struct FixedSweep;

impl permguard_host::gc::GcJob for FixedSweep {
    fn plan(
        &self,
        scope: &permguard_core::authz::Resource,
    ) -> Result<permguard_host_core::operations::host::Report, permguard_host::gc::GcError> {
        Ok(fixed_report(scope, 0))
    }

    fn run(
        &self,
        scope: &permguard_core::authz::Resource,
        _plan_id: &str,
    ) -> Result<permguard_host_core::operations::host::Report, permguard_host::gc::GcError> {
        Ok(fixed_report(scope, 1))
    }
}

fn fixed_report(
    scope: &permguard_core::authz::Resource,
    removed: u64,
) -> permguard_host_core::operations::host::Report {
    permguard_host_core::operations::host::Report {
        entries: vec![permguard_host_core::operations::host::Entry {
            resource: format!("{scope}/zone/z/ledger/l"),
            candidates: 1,
            candidate_bytes: 64,
            removed,
            removed_bytes: removed * 64,
            kept: vec![permguard_host_core::operations::host::Kept {
                reason: "reachable".to_owned(),
                count: 3,
            }],
        }],
        resumes_at: None,
        skipped: Vec::new(),
        omitted: 0,
    }
}

/// A stream engine answering one decision stream on `plane/data/tenant/platform/profile/native/zone/z/ledger/l`, its producer's
/// prefix through 4 deleted (WP-5.7a).
struct FixedStreams;

const RUN: &str = "0123456789abcdef0123456789abcdef";
const PRODUCER: HostId = HostId::from_bytes([
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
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
            ring: "data.attest".to_owned(),
            task: Some("decisions.ship".to_owned()),
            resources: vec![permguard_host_core::operations::streams::ResourceState {
                resource: "plane/data/tenant/platform/profile/native/zone/z/ledger/l".to_owned(),
                state: "open".to_owned(),
                collected: Some(3),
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
        if (plane, stream_type) != ("data", "decisions") {
            return Ok(None);
        }
        Ok(Some(permguard_host_core::operations::streams::Frontier {
            resource: resource.to_owned(),
            producer: vec![permguard_host_core::operations::streams::ProducerRun {
                run: RUN.to_owned(),
                ended: false,
                last_seq: 8,
                sealed: 8,
                acknowledged: Some(6),
                low_watermark: 5,
            }],
            consumer: vec![permguard_host_core::operations::streams::ConsumerRun {
                producer: PRODUCER,
                run: RUN.to_owned(),
                acked: 8,
                oldest_retained: 1,
            }],
        }))
    }

    fn records(
        &self,
        plane: &str,
        stream_type: &str,
        resource: &str,
        _run: Option<(&HostId, &[u8; 16])>,
        from: u64,
        limit: usize,
    ) -> Result<Option<permguard_host_core::operations::streams::RecordPage>, String> {
        if (plane, stream_type) != ("data", "decisions") {
            return Ok(None);
        }
        let first = from.max(5);
        let records: Vec<_> = (first..=8)
            .take(limit)
            .map(|seq| permguard_host_core::operations::streams::RecordView {
                seq,
                record: "cjE".to_owned(),
                digest: format!("sha256:{}", "b".repeat(64)),
            })
            .collect();
        Ok(Some(permguard_host_core::operations::streams::RecordPage {
            resource: resource.to_owned(),
            run: RUN.to_owned(),
            next: records
                .last()
                .map(|record| record.seq + 1)
                .filter(|next| *next <= 8),
            records,
            gap: (from < 5).then(|| permguard_host_core::operations::streams::GapView {
                low_watermark: 5,
                anchor: fixed_anchor(),
            }),
        }))
    }

    fn signers(
        &self,
        plane: &str,
        stream_type: &str,
        _: &str,
    ) -> Result<Option<Vec<permguard_host_core::operations::streams::RunSigners>>, String> {
        Ok(((plane, stream_type) == ("data", "decisions")).then(|| {
            vec![permguard_host_core::operations::streams::RunSigners {
                role: "producer".to_owned(),
                producer: PRODUCER,
                run: RUN.to_owned(),
                spans: vec![permguard_host_core::operations::streams::SpanView {
                    from_seq: 1,
                    kid: "kid-1".to_owned(),
                    jwk: "{}".to_owned(),
                }],
            }]
        }))
    }

    fn subscriptions(
        &self,
        plane: &str,
        stream_type: &str,
        _: &str,
    ) -> Result<Option<Vec<permguard_host_core::operations::streams::SubscriptionView>>, String>
    {
        Ok(((plane, stream_type) == ("data", "decisions")).then(|| {
            vec![permguard_host_core::operations::streams::SubscriptionView {
                membership: "0198f2aa-0000-7000-8000-000000000001".to_owned(),
                task: "decisions".to_owned(),
                required: true,
                state: "active".to_owned(),
                reason: None,
                acked: vec![permguard_host_core::operations::streams::RunAck {
                    run: RUN.to_owned(),
                    acked: 6,
                }],
            }]
        }))
    }

    fn gaps(
        &self,
        plane: &str,
        stream_type: &str,
        _: &str,
    ) -> Result<Option<Vec<permguard_host_core::operations::streams::GapEntry>>, String> {
        Ok(((plane, stream_type) == ("data", "decisions")).then(|| {
            vec![permguard_host_core::operations::streams::GapEntry {
                role: "producer".to_owned(),
                producer: PRODUCER,
                run: RUN.to_owned(),
                low_watermark: 5,
            }]
        }))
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

/// The receipt a plan answered, base64url: REST answers it so, gRPC as bytes.
fn receipt_of(planned: &Outcome) -> String {
    use base64::Engine as _;
    let Outcome::Answered(value) = planned else {
        panic!("the plan was refused: {planned:?}")
    };
    match &value["receipt"] {
        Value::String(text) => text.clone(),
        Value::Array(bytes) => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            bytes
                .iter()
                .map(|byte| {
                    byte.as_u64()
                        .and_then(|byte| u8::try_from(byte).ok())
                        .expect("a byte")
                })
                .collect::<Vec<u8>>(),
        ),
        other => panic!("a receipt: {other}"),
    }
}

/// A receipt as gRPC carries it.
fn receipt_bytes(receipt: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(receipt)
        .unwrap_or_else(|_| receipt.as_bytes().to_vec())
}

/// `receipt` with its signature's last byte changed: the same plan, other bytes.
fn tampered(receipt: &str) -> String {
    use base64::Engine as _;
    let mut bytes = receipt_bytes(receipt);
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// One transport of the Operations API, driven as a client would drive it.
enum Transport {
    Rest(axum::Router),
    Grpc(String),
}

/// What one call answered, reduced to what must not differ between transports.
fn reduced_http(status: StatusCode, body: &[u8]) -> Outcome {
    let value: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    if status.is_success() {
        Outcome::Answered(value)
    } else {
        Outcome::Refused {
            class: value["class"].as_str().unwrap_or_default().to_owned(),
            code: value["code"].as_str().unwrap_or_default().to_owned(),
        }
    }
}

fn reduced_grpc<T: serde::Serialize>(result: Result<tonic::Response<T>, tonic::Status>) -> Outcome {
    match result {
        Ok(response) => Outcome::Answered(
            serde_json::to_value(response.into_inner()).expect("a gRPC answer serializes"),
        ),
        Err(status) => {
            let metadata = |key: &str| {
                status
                    .metadata()
                    .get(key)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_owned()
            };
            Outcome::Refused {
                class: metadata(permguard_core::GRPC_ERROR_CLASS),
                code: metadata(permguard_core::GRPC_ERROR_CODE),
            }
        }
    }
}

impl Transport {
    async fn rest(
        &self,
        method: &str,
        path: &str,
        who: Option<&str>,
        body: Option<Value>,
    ) -> Outcome {
        let Self::Rest(router) = self else {
            unreachable!("asked of the gRPC transport")
        };
        let mut request = Request::builder().method(method).uri(path);
        if let Some(who) = who {
            request = request.header("authorization", format!("Bearer {who}"));
        }
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let request = request
            .body(axum::body::Body::from(
                body.map(|body| body.to_string()).unwrap_or_default(),
            ))
            .expect("a request");
        let response = router.clone().oneshot(request).await.expect("answered");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("reads")
            .to_bytes();
        reduced_http(status, &bytes)
    }

    /// [`Self::rest`], a change under its idempotency key, the `Idempotency-Key` header.
    async fn rest_keyed(
        &self,
        method: &str,
        path: &str,
        who: Option<&str>,
        key: &str,
        body: Option<Value>,
    ) -> Outcome {
        let Self::Rest(router) = self else {
            unreachable!("asked of the gRPC transport")
        };
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("idempotency-key", key);
        if let Some(who) = who {
            request = request.header("authorization", format!("Bearer {who}"));
        }
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let request = request
            .body(axum::body::Body::from(
                body.map(|body| body.to_string()).unwrap_or_default(),
            ))
            .expect("a request");
        let response = router.clone().oneshot(request).await.expect("answered");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("reads")
            .to_bytes();
        reduced_http(status, &bytes)
    }

    fn grpc_request<T>(who: Option<&str>, inner: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(inner);
        if let Some(who) = who {
            request.metadata_mut().insert(
                "authorization",
                format!("Bearer {who}").parse().expect("a metadata value"),
            );
        }
        request
    }

    fn grpc_url(&self) -> &str {
        let Self::Grpc(url) = self else {
            unreachable!("asked of the REST transport")
        };
        url.trim_start_matches("grpc://")
    }

    async fn evidence(
        &self,
    ) -> host_v1::evidence_service_client::EvidenceServiceClient<tonic::transport::Channel> {
        host_v1::evidence_service_client::EvidenceServiceClient::connect(format!(
            "http://{}",
            self.grpc_url()
        ))
        .await
        .expect("the gRPC endpoint answers")
    }

    async fn streams(
        &self,
    ) -> stream_v1::stream_service_client::StreamServiceClient<tonic::transport::Channel> {
        stream_v1::stream_service_client::StreamServiceClient::connect(format!(
            "http://{}",
            self.grpc_url()
        ))
        .await
        .expect("the gRPC endpoint answers")
    }

    /// A stream read `what` of `plane/stream_type` on `resource`; `query` adds the REST query
    /// members of `records` (WP-5.7a).
    async fn stream_read(
        &self,
        who: Option<&str>,
        what: &str,
        stream: &str,
        resource: &str,
        from: Option<u64>,
        limit: Option<u32>,
    ) -> Outcome {
        let (plane, stream_type) = stream.split_once('/').unwrap_or((stream, ""));
        match self {
            Self::Rest(_) => {
                let path = if what == "list" {
                    "/host/v1/streams".to_owned()
                } else {
                    let mut path = format!(
                        "/host/v1/streams/{plane}/{stream_type}/{what}?resource={resource}"
                    );
                    if let Some(from) = from {
                        path.push_str(&format!("&from={from}"));
                    }
                    if let Some(limit) = limit {
                        path.push_str(&format!("&limit={limit}"));
                    }
                    path
                };
                self.rest("GET", &path, who, None).await
            }
            Self::Grpc(_) => {
                let mut client = self.streams().await;
                let (plane, stream_type, resource) = (
                    plane.to_owned(),
                    stream_type.to_owned(),
                    resource.to_owned(),
                );
                match what {
                    "list" => reduced_grpc(
                        client
                            .list_streams(Self::grpc_request(who, stream_v1::ListStreamsRequest {}))
                            .await,
                    ),
                    "frontier" => reduced_grpc(
                        client
                            .get_stream_frontier(Self::grpc_request(
                                who,
                                stream_v1::GetStreamFrontierRequest {
                                    plane,
                                    stream_type,
                                    resource,
                                },
                            ))
                            .await,
                    ),
                    "records" => reduced_grpc(
                        client
                            .list_stream_records(Self::grpc_request(
                                who,
                                stream_v1::ListStreamRecordsRequest {
                                    plane,
                                    stream_type,
                                    resource,
                                    from,
                                    limit,
                                    ..Default::default()
                                },
                            ))
                            .await,
                    ),
                    "signers" => reduced_grpc(
                        client
                            .list_stream_signers(Self::grpc_request(
                                who,
                                stream_v1::ListStreamSignersRequest {
                                    plane,
                                    stream_type,
                                    resource,
                                },
                            ))
                            .await,
                    ),
                    "subscriptions" => reduced_grpc(
                        client
                            .list_stream_subscriptions(Self::grpc_request(
                                who,
                                stream_v1::ListStreamSubscriptionsRequest {
                                    plane,
                                    stream_type,
                                    resource,
                                },
                            ))
                            .await,
                    ),
                    "gaps" => reduced_grpc(
                        client
                            .list_stream_gaps(Self::grpc_request(
                                who,
                                stream_v1::ListStreamGapsRequest {
                                    plane,
                                    stream_type,
                                    resource,
                                },
                            ))
                            .await,
                    ),
                    _ => reduced_grpc(
                        client
                            .list_stream_anchors(Self::grpc_request(
                                who,
                                stream_v1::ListStreamAnchorsRequest {
                                    plane,
                                    stream_type,
                                    resource,
                                },
                            ))
                            .await,
                    ),
                }
            }
        }
    }

    async fn audit_records(&self, who: Option<&str>, class: &str, resource: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest(
                    "GET",
                    &format!("/host/v1/audit/{class}/records?resource={resource}"),
                    who,
                    None,
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.evidence()
                    .await
                    .list_audit_records(Self::grpc_request(
                        who,
                        host_v1::ListAuditRecordsRequest {
                            class: class.to_owned(),
                            resource: resource.to_owned(),
                            ..Default::default()
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn audit_checkpoints(&self, who: Option<&str>, class: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest(
                    "GET",
                    &format!("/host/v1/audit/{class}/checkpoints?resource=host"),
                    who,
                    None,
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.evidence()
                    .await
                    .list_audit_checkpoints(Self::grpc_request(
                        who,
                        host_v1::ListAuditCheckpointsRequest {
                            class: class.to_owned(),
                            resource: "host".to_owned(),
                            period: String::new(),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn audit_export(&self, who: Option<&str>, class: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest(
                    "GET",
                    &format!("/host/v1/audit/{class}/export?resource=host"),
                    who,
                    None,
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.evidence()
                    .await
                    .export_audit(Self::grpc_request(
                        who,
                        host_v1::ExportAuditRequest {
                            class: class.to_owned(),
                            resource: "host".to_owned(),
                            ..Default::default()
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn keys(
        &self,
    ) -> host_v1::key_service_client::KeyServiceClient<tonic::transport::Channel> {
        host_v1::key_service_client::KeyServiceClient::connect(format!(
            "http://{}",
            self.grpc_url()
        ))
        .await
        .expect("the gRPC endpoint answers")
    }

    async fn operations(
        &self,
    ) -> host_v1::operations_service_client::OperationsServiceClient<tonic::transport::Channel>
    {
        host_v1::operations_service_client::OperationsServiceClient::connect(format!(
            "http://{}",
            self.grpc_url()
        ))
        .await
        .expect("the gRPC endpoint answers")
    }

    async fn identity(
        &self,
    ) -> host_v1::identity_service_client::IdentityServiceClient<tonic::transport::Channel> {
        host_v1::identity_service_client::IdentityServiceClient::connect(format!(
            "http://{}",
            self.grpc_url()
        ))
        .await
        .expect("the gRPC endpoint answers")
    }

    async fn memberships(
        &self,
    ) -> membership_v1::membership_service_client::MembershipServiceClient<tonic::transport::Channel>
    {
        membership_v1::membership_service_client::MembershipServiceClient::connect(format!(
            "http://{}",
            self.grpc_url()
        ))
        .await
        .expect("the gRPC endpoint answers")
    }

    fn task() -> (Value, membership_v1::MembershipTask) {
        let limits = membership_v1::TaskLimits {
            max_body_bytes: 1 << 20,
            max_concurrency: 4,
            max_rate_per_minute: 600,
            max_batch_records: 1000,
            retention_seconds: 86_400,
        };
        (
            json!({
                "task_id": "decisions",
                "type": "decisions.ship",
                "selector": "plane/data/*",
                "resource_types": ["decision"],
                "required": true,
                "limits": {
                    "max_body_bytes": limits.max_body_bytes,
                    "max_concurrency": limits.max_concurrency,
                    "max_rate_per_minute": limits.max_rate_per_minute,
                    "max_batch_records": limits.max_batch_records,
                    "retention_seconds": limits.retention_seconds,
                },
            }),
            membership_v1::MembershipTask {
                task_id: "decisions".to_owned(),
                r#type: "decisions.ship".to_owned(),
                selector: "plane/data/*".to_owned(),
                resource_types: vec!["decision".to_owned()],
                required: true,
                limits: Some(limits),
                ..Default::default()
            },
        )
    }

    async fn grants(
        &self,
    ) -> membership_v1::grant_service_client::GrantServiceClient<tonic::transport::Channel> {
        membership_v1::grant_service_client::GrantServiceClient::connect(format!(
            "http://{}",
            self.grpc_url()
        ))
        .await
        .expect("the gRPC endpoint answers")
    }

    async fn create_grant(&self, who: Option<&str>, request_id: &str) -> Outcome {
        let (rest, grpc) = Self::task();
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    "/host/v1/members/grants",
                    who,
                    request_id,
                    Some(json!({
                        "prefix": "permguard://cluster.local/global/local-region/platform/data-plane/",
                        "selector": "plane/data/*",
                        "tasks": [rest],
                        "approval": "manual",
                        "min_assurance": "production" })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.grants()
                    .await
                    .create_grant(Self::grpc_request(
                        who,
                        membership_v1::CreateGrantRequest {
                            idempotency_key: request_id.to_owned(),
                            prefix: "permguard://cluster.local/global/local-region/platform/data-plane/"
                                .to_owned(),
                            selector: "plane/data/*".to_owned(),
                            tasks: vec![grpc],
                            approval: "manual".to_owned(),
                            min_assurance: Some("production".to_owned()),
                            ..Default::default()
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn list_grants(&self, who: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => self.rest("GET", "/host/v1/members/grants", who, None).await,
            Self::Grpc(_) => reduced_grpc(
                self.grants()
                    .await
                    .list_grants(Self::grpc_request(
                        who,
                        membership_v1::ListGrantsRequest::default(),
                    ))
                    .await,
            ),
        }
    }

    async fn revoke_grant(&self, who: Option<&str>, id: &str, request_id: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/members/grants/{id}/revoke"),
                    who,
                    request_id,
                    Some(json!({})),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.grants()
                    .await
                    .revoke_grant(Self::grpc_request(
                        who,
                        membership_v1::GrantChangeRequest {
                            grant_id: id.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            expected_revision: None,
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn list_members(&self, who: Option<&str>, status: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => {
                let path = status.map_or_else(
                    || "/host/v1/members".to_owned(),
                    |status| format!("/host/v1/members?status={status}"),
                );
                self.rest("GET", &path, who, None).await
            }
            Self::Grpc(_) => reduced_grpc(
                self.memberships()
                    .await
                    .list_members(Self::grpc_request(
                        who,
                        membership_v1::ListMembersRequest {
                            status: status.unwrap_or_default().to_owned(),
                            ..Default::default()
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn get_member(&self, who: Option<&str>, id: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest("GET", &format!("/host/v1/members/{id}"), who, None)
                    .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.memberships()
                    .await
                    .get_member(Self::grpc_request(
                        who,
                        membership_v1::GetMemberRequest {
                            membership_id: id.to_owned(),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn suspend_member(&self, who: Option<&str>, id: &str, request_id: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/members/{id}/suspend"),
                    who,
                    request_id,
                    Some(json!({ "expected_revision": 1 })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.memberships()
                    .await
                    .suspend_member(Self::grpc_request(
                        who,
                        membership_v1::SuspendMemberRequest {
                            membership_id: id.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            expected_revision: 1,
                            reason: None,
                        },
                    ))
                    .await,
            ),
        }
    }

    /// The open task sessions of a membership (WP-4.3).
    async fn member_sessions(&self, who: Option<&str>, id: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest("GET", &format!("/host/v1/members/{id}/sessions"), who, None)
                    .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.memberships()
                    .await
                    .list_member_sessions(Self::grpc_request(
                        who,
                        membership_v1::ListMemberSessionsRequest {
                            membership_id: id.to_owned(),
                        },
                    ))
                    .await,
            ),
        }
    }

    /// An approval bringing one operator approval and one piece of evidence (WP-4.2): the two
    /// transports decode the offer alike, base64url on REST and raw bytes on gRPC.
    async fn approve_member_assured(
        &self,
        who: Option<&str>,
        id: &str,
        request_id: &str,
    ) -> Outcome {
        use base64::Engine as _;
        let control = permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL;
        let evidence = vec![0xEE_u8; 40];
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/members/{id}/approve"),
                    who,
                    request_id,
                    Some(json!({
                        "expected_revision": 1,
                        "assurance": {
                            "approvals": [{
                                "control": control,
                                "reason": "dual control witnessed",
                                "expires_at": "2099-01-01T00:00:00Z" }],
                            "evidence": [{
                                "verifier": "tpm-quote",
                                "evidence": base64::engine::general_purpose::URL_SAFE_NO_PAD
                                    .encode(&evidence) }] } })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.memberships()
                    .await
                    .approve_member(Self::grpc_request(
                        who,
                        membership_v1::ApproveMemberRequest {
                            membership_id: id.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            expected_revision: 1,
                            narrow: None,
                            lease_policy: None,
                            assurance: Some(membership_v1::AssuranceOffer {
                                approvals: vec![membership_v1::OperatorApproval {
                                    control: control.to_owned(),
                                    reason: "dual control witnessed".to_owned(),
                                    expires_at: "2099-01-01T00:00:00Z".to_owned(),
                                }],
                                evidence: vec![membership_v1::AttestationEvidence {
                                    verifier: "tpm-quote".to_owned(),
                                    evidence,
                                }],
                            }),
                            groups: None,
                            name: None,
                        },
                    ))
                    .await,
            ),
        }
    }

    /// An appraisal renewing a binding with one operator approval of `control` (WP-4.2).
    async fn appraise_member(
        &self,
        who: Option<&str>,
        id: &str,
        request_id: &str,
        control: &str,
    ) -> Outcome {
        let expires_at = "2099-01-01T00:00:00Z";
        let reason = "dual control witnessed";
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/members/{id}/appraise"),
                    who,
                    request_id,
                    Some(json!({
                        "expected_revision": 1,
                        "approvals": [{
                            "control": control,
                            "reason": reason,
                            "expires_at": expires_at }] })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.memberships()
                    .await
                    .appraise_member(Self::grpc_request(
                        who,
                        membership_v1::AppraiseMemberRequest {
                            membership_id: id.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            expected_revision: 1,
                            approvals: vec![membership_v1::OperatorApproval {
                                control: control.to_owned(),
                                reason: reason.to_owned(),
                                expires_at: expires_at.to_owned(),
                            }],
                            evidence: Vec::new(),
                            revoke: None,
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn plan_identity_reset(&self, who: Option<&str>, request_id: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    "/host/v1/identity/reset/plan",
                    who,
                    request_id,
                    Some(json!({
                        "mode": "emergency",
                        "reason": "a drill" })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.identity()
                    .await
                    .plan_identity_reset(Self::grpc_request(
                        who,
                        host_v1::PlanIdentityResetRequest {
                            idempotency_key: request_id.to_owned(),
                            mode: "emergency".to_owned(),
                            reason: "a drill".to_owned(),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn run_identity_reset(
        &self,
        who: Option<&str>,
        request_id: &str,
        receipt: &str,
    ) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    "/host/v1/identity/reset/run",
                    who,
                    request_id,
                    Some(json!({
                        "receipt": receipt })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.identity()
                    .await
                    .run_identity_reset(Self::grpc_request(
                        who,
                        host_v1::RunIdentityResetRequest {
                            idempotency_key: request_id.to_owned(),
                            receipt: receipt_bytes(receipt),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn ring_bindings(&self, who: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => self.rest("GET", "/host/v1/ring-bindings", who, None).await,
            Self::Grpc(_) => reduced_grpc(
                self.identity()
                    .await
                    .list_ring_bindings(Self::grpc_request(
                        who,
                        host_v1::ListRingBindingsRequest::default(),
                    ))
                    .await,
            ),
        }
    }

    async fn list_rings(&self, who: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => self.rest("GET", "/host/v1/keys", who, None).await,
            Self::Grpc(_) => reduced_grpc(
                self.keys()
                    .await
                    .list_key_rings(Self::grpc_request(
                        who,
                        host_v1::ListKeyRingsRequest::default(),
                    ))
                    .await,
            ),
        }
    }

    async fn key_bundle(
        &self,
        who: Option<&str>,
        resource: &str,
        frontier: Option<&str>,
        cursor: Option<&str>,
    ) -> Outcome {
        match self {
            Self::Rest(_) => {
                let mut path = format!("/host/v1/keys/bundle?resource={resource}&limit=2");
                if let Some(frontier) = frontier {
                    path.push_str(&format!("&frontier={frontier}"));
                }
                if let Some(cursor) = cursor {
                    path.push_str(&format!("&cursor={cursor}"));
                }
                self.rest("GET", &path, who, None).await
            }
            Self::Grpc(_) => reduced_grpc(
                self.keys()
                    .await
                    .get_key_bundle(Self::grpc_request(
                        who,
                        host_v1::GetKeyBundleRequest {
                            resource: resource.to_owned(),
                            frontier: frontier.unwrap_or_default().to_owned(),
                            cursor: cursor.unwrap_or_default().to_owned(),
                            limit: Some(2),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn ring(&self, ring: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest("GET", &format!("/host/v1/keys/{ring}"), None, None)
                    .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.keys()
                    .await
                    .get_key_ring(Self::grpc_request(
                        None,
                        host_v1::GetKeyRingRequest {
                            ring: ring.to_owned(),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn rotate_ring(
        &self,
        who: Option<&str>,
        ring: &str,
        request_id: &str,
        expected_epoch: u64,
    ) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/keys/{ring}/rotate"),
                    who,
                    request_id,
                    Some(json!({ "expected_epoch": expected_epoch })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.keys()
                    .await
                    .rotate_key_ring(Self::grpc_request(
                        who,
                        host_v1::RotateKeyRingRequest {
                            ring: ring.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            expected_epoch,
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn plan_key_revoke(
        &self,
        who: Option<&str>,
        ring: &str,
        request_id: &str,
        kid: &str,
    ) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/keys/{ring}/revoke/plan"),
                    who,
                    request_id,
                    Some(json!({
                        "kid": kid,
                        "reason": "key-compromise" })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.keys()
                    .await
                    .plan_key_revoke(Self::grpc_request(
                        who,
                        host_v1::PlanKeyRevokeRequest {
                            ring: ring.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            kid: kid.to_owned(),
                            reason: "key-compromise".to_owned(),
                            compromised_at: None,
                            expected_epoch: None,
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn run_key_revoke(
        &self,
        who: Option<&str>,
        ring: &str,
        request_id: &str,
        receipt: &str,
    ) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/keys/{ring}/revoke/run"),
                    who,
                    request_id,
                    Some(json!({
                        "receipt": receipt })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.keys()
                    .await
                    .run_key_revoke(Self::grpc_request(
                        who,
                        host_v1::RunKeyRevokeRequest {
                            ring: ring.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            receipt: receipt_bytes(receipt),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn list_plans(&self, who: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => self.rest("GET", "/host/v1/plans", who, None).await,
            Self::Grpc(_) => reduced_grpc(
                self.operations()
                    .await
                    .list_plans(Self::grpc_request(
                        who,
                        host_v1::ListPlansRequest::default(),
                    ))
                    .await,
            ),
        }
    }

    async fn approve_plan(&self, who: Option<&str>, plan_id: &str, request_id: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/plans/{plan_id}/approve"),
                    who,
                    request_id,
                    Some(json!({})),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.operations()
                    .await
                    .approve_plan(Self::grpc_request(
                        who,
                        host_v1::ApprovePlanRequest {
                            plan_id: plan_id.to_owned(),
                            idempotency_key: request_id.to_owned(),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn status(&self, who: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => self.rest("GET", "/host/v1/status", who, None).await,
            Self::Grpc(_) => reduced_grpc(
                self.operations()
                    .await
                    .get_status(Self::grpc_request(
                        who,
                        host_v1::GetStatusRequest::default(),
                    ))
                    .await,
            ),
        }
    }

    async fn effective_config(&self, who: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest("GET", "/host/v1/config/effective", who, None)
                    .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.operations()
                    .await
                    .get_effective_config(Self::grpc_request(
                        who,
                        host_v1::GetEffectiveConfigRequest::default(),
                    ))
                    .await,
            ),
        }
    }

    async fn plan_gc(&self, who: Option<&str>, job: &str, request_id: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/gc/{job}/plan"),
                    who,
                    request_id,
                    Some(json!({})),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.operations()
                    .await
                    .plan_gc(Self::grpc_request(
                        who,
                        host_v1::PlanGcRequest {
                            job: job.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            resource: String::new(),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn run_gc(
        &self,
        who: Option<&str>,
        job: &str,
        request_id: &str,
        receipt: &str,
    ) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/gc/{job}/run"),
                    who,
                    request_id,
                    Some(json!({"receipt": receipt})),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.operations()
                    .await
                    .run_gc(Self::grpc_request(
                        who,
                        host_v1::RunGcRequest {
                            job: job.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            receipt: receipt_bytes(receipt),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn prepare_backup(&self, who: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest("POST", "/host/v1/backup/prepare", who, Some(json!({})))
                    .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.operations()
                    .await
                    .prepare_backup(Self::grpc_request(
                        who,
                        host_v1::PrepareBackupRequest::default(),
                    ))
                    .await,
            ),
        }
    }

    async fn finalize_backup(&self, who: Option<&str>, token: &str, snapshot_id: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest(
                    "POST",
                    "/host/v1/backup/finalize",
                    who,
                    Some(json!({"token": token, "snapshot_id": snapshot_id})),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.operations()
                    .await
                    .finalize_backup(Self::grpc_request(
                        who,
                        host_v1::FinalizeBackupRequest {
                            token: token.to_owned(),
                            snapshot_id: snapshot_id.to_owned(),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn abort_backup(&self, who: Option<&str>, token: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest(
                    "POST",
                    "/host/v1/backup/abort",
                    who,
                    Some(json!({"token": token})),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.operations()
                    .await
                    .abort_backup(Self::grpc_request(
                        who,
                        host_v1::AbortBackupRequest {
                            token: token.to_owned(),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn list_backups(&self, who: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => self.rest("GET", "/host/v1/backups", who, None).await,
            Self::Grpc(_) => reduced_grpc(
                self.operations()
                    .await
                    .list_backups(Self::grpc_request(
                        who,
                        host_v1::ListBackupsRequest::default(),
                    ))
                    .await,
            ),
        }
    }

    async fn rotate_identity(
        &self,
        who: Option<&str>,
        request_id: &str,
        expected_epoch: u64,
    ) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    "/host/v1/identity/rotate",
                    who,
                    request_id,
                    Some(json!({ "expected_epoch": expected_epoch })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.identity()
                    .await
                    .rotate_identity(Self::grpc_request(
                        who,
                        host_v1::RotateIdentityRequest {
                            idempotency_key: request_id.to_owned(),
                            expected_epoch,
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn identity_document(&self, who: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => self.rest("GET", "/host/v1/identity", who, None).await,
            Self::Grpc(_) => reduced_grpc(
                self.identity()
                    .await
                    .get_identity(Self::grpc_request(
                        who,
                        host_v1::GetIdentityRequest::default(),
                    ))
                    .await,
            ),
        }
    }
}

fn member<'a>(outcome: &'a Outcome, path: &[&str]) -> &'a str {
    let Outcome::Answered(value) = outcome else {
        panic!("expected an answer, got {outcome:?}")
    };
    let mut at = value;
    for step in path {
        at = &at[*step];
    }
    at.as_str()
        .unwrap_or_else(|| panic!("{path:?} is not a string in {value}"))
}

/// Every step of the script, named, with what this transport answered. The retried mutations
/// are compared with their first answers here, unmasked: the replay window returns what was
/// stored, operation id included.
async fn script(transport: &Transport) -> Vec<(&'static str, Outcome)> {
    let admin = Some(ADMIN);
    let mut steps = Vec::new();
    steps.push(("list the key rings", transport.list_rings(admin).await));
    steps.push((
        "list the key rings as nobody",
        transport.list_rings(None).await,
    ));
    steps.push((
        "read the operations ring",
        transport.ring(HOST_OPERATIONS.as_str()).await,
    ));
    steps.push(("read an unknown ring", transport.ring("nope").await));
    let page = transport.key_bundle(admin, "host", None, None).await;
    let Outcome::Answered(first) = &page else {
        panic!("the bundle reads: {page:?}")
    };
    // The manifest is the frontier a later page names, base64url: REST answers it so, gRPC as
    // bytes.
    let frontier = match &first["manifest"] {
        Value::String(text) => text.clone(),
        Value::Array(bytes) => {
            use base64::Engine as _;
            let bytes: Vec<u8> = bytes
                .iter()
                .map(|byte| {
                    byte.as_u64()
                        .and_then(|byte| u8::try_from(byte).ok())
                        .expect("a byte")
                })
                .collect();
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
        }
        other => panic!("a manifest: {other}"),
    };
    steps.push(("read the verification bundle", page.clone()));
    steps.push((
        "read the next page of the bundle",
        transport
            .key_bundle(admin, "host", Some(&frontier), Some("2"))
            .await,
    ));
    steps.push((
        "read the bundle of a resource out of the grammar",
        transport.key_bundle(admin, "zone:x", None, None).await,
    ));
    steps.push((
        "read the bundle from a cursor without its frontier",
        transport.key_bundle(admin, "host", None, Some("2")).await,
    ));
    steps.push((
        "read the audit records",
        transport.audit_records(admin, "operations", "host").await,
    ));
    steps.push((
        "read the audit records of an unknown class",
        transport.audit_records(admin, "bogus", "host").await,
    ));
    steps.push((
        "read the audit records as a stranger",
        transport
            .audit_records(Some(STRANGER), "operations", "host")
            .await,
    ));
    steps.push((
        "read the audit records of a resource out of the grammar",
        transport.audit_records(admin, "operations", "zone:x").await,
    ));
    steps.push((
        "read the audit checkpoints",
        transport.audit_checkpoints(admin, "operations").await,
    ));
    steps.push((
        "export the audit trail",
        transport.audit_export(admin, "operations").await,
    ));
    // The stream reads (WP-5.7a), over a fixed engine.
    let ledger = "plane/data/tenant/platform/profile/native/zone/z/ledger/l";
    for (case, what) in [
        ("list the streams", "list"),
        ("read a stream's frontier", "frontier"),
        ("read a stream's signers", "signers"),
        ("read a stream's subscriptions", "subscriptions"),
        ("read a stream's gaps", "gaps"),
        ("read a stream's anchors", "anchors"),
    ] {
        steps.push((
            case,
            transport
                .stream_read(admin, what, "data/decisions", ledger, None, None)
                .await,
        ));
    }
    steps.push((
        "read a stream's records",
        transport
            .stream_read(admin, "records", "data/decisions", ledger, Some(5), Some(2))
            .await,
    ));
    steps.push((
        "read a stream's records below its low watermark",
        transport
            .stream_read(admin, "records", "data/decisions", ledger, Some(1), None)
            .await,
    ));
    steps.push((
        "read a stream's records with a limit out of range",
        transport
            .stream_read(admin, "records", "data/decisions", ledger, None, Some(1001))
            .await,
    ));
    steps.push((
        "read an unknown stream's frontier",
        transport
            .stream_read(admin, "frontier", "data/nothing", ledger, None, None)
            .await,
    ));
    steps.push((
        "read a stream's frontier as a stranger",
        transport
            .stream_read(
                Some(STRANGER),
                "frontier",
                "data/decisions",
                ledger,
                None,
                None,
            )
            .await,
    ));
    steps.push((
        "read an unknown stream's frontier as a stranger",
        transport
            .stream_read(
                Some(STRANGER),
                "frontier",
                "data/nothing",
                ledger,
                None,
                None,
            )
            .await,
    ));
    steps.push((
        "read a stream's frontier out of the grammar",
        transport
            .stream_read(admin, "frontier", "data/decisions", "zone:x", None, None)
            .await,
    ));
    steps.push(("read the status", transport.status(admin).await));
    steps.push((
        "read the status as a stranger",
        transport.status(Some(STRANGER)).await,
    ));
    steps.push((
        "read the effective configuration",
        transport.effective_config(admin).await,
    ));
    // The application-consistent snapshot (WP-7.8): a prepare, a mutation held, a token no
    // backup answers to, the finalize, the list, a prepare aborted.
    steps.push((
        "list the backups as a stranger",
        transport.list_backups(Some(STRANGER)).await,
    ));
    let prepared = transport.prepare_backup(admin).await;
    let token = member(&prepared, &["token"]).to_owned();
    // Masked in the parity comparison, so asserted here on each transport: a manifest that is a
    // COSE_Sign1, and an RFC 3339 deadline.
    let manifest = {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(member(&prepared, &["manifest"]))
            .expect("a base64url manifest")
    };
    // An untagged COSE_Sign1: an array of four, its protected header a byte string first.
    assert_eq!(manifest[0], 0x84, "a COSE_Sign1");
    assert_eq!(manifest[1] & 0xe0, 0x40, "its protected header");
    assert!(
        chrono_like(member(&prepared, &["expires_at"])),
        "an RFC 3339 deadline: {prepared:?}"
    );
    steps.push(("prepare a backup", prepared));
    steps.push((
        "prepare a second backup",
        transport.prepare_backup(admin).await,
    ));
    steps.push((
        "grant under the barrier",
        transport.create_grant(admin, "barrier").await,
    ));
    steps.push((
        "finalize with another token",
        transport
            .finalize_backup(
                admin,
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "snap-1",
            )
            .await,
    ));
    steps.push((
        "finalize the backup",
        transport.finalize_backup(admin, &token, "snap-1").await,
    ));
    let second = transport.prepare_backup(admin).await;
    let second_token = member(&second, &["token"]).to_owned();
    steps.push((
        "abort a backup",
        transport.abort_backup(admin, &second_token).await,
    ));
    steps.push(("list the backups", transport.list_backups(admin).await));
    // An operator's object sweep (WP-7.11b): refused to a stranger and for a job nobody serves,
    // granted on the Plane, planned, run, and its spent receipt refused.
    steps.push((
        "plan a sweep as a stranger",
        transport.plan_gc(Some(STRANGER), "objects", "gc").await,
    ));
    steps.push((
        "plan a sweep nobody serves",
        transport.plan_gc(admin, "everything", "gc").await,
    ));
    let planned = transport.plan_gc(admin, "objects", "gc").await;
    let sweep = receipt_of(&planned);
    steps.push(("plan the object sweep", planned));
    steps.push((
        "run the object sweep",
        transport.run_gc(admin, "objects", "gc-run", &sweep).await,
    ));
    steps.push((
        "run the spent object sweep",
        transport.run_gc(admin, "objects", "gc-again", &sweep).await,
    ));
    steps.push((
        "read the identity",
        transport.identity_document(admin).await,
    ));
    steps.push((
        "read the identity as nobody",
        transport.identity_document(None).await,
    ));
    steps.push((
        "read the ring bindings",
        transport.ring_bindings(admin).await,
    ));

    // The key ring mutations (WP-3.1), on the operations ring of each facade.
    let ring = HOST_OPERATIONS.as_str();
    let read = transport.ring(ring).await;
    let Outcome::Answered(view) = &read else {
        panic!("the ring reads: {read:?}")
    };
    let first = view["keys"][0]["kid"].as_str().expect("a kid").to_owned();
    steps.push((
        "rotate a ring as a stranger",
        transport.rotate_ring(Some(STRANGER), ring, "k0", 1).await,
    ));
    steps.push((
        "rotate the identity ring",
        transport.rotate_ring(admin, "host.identity", "k0", 1).await,
    ));
    steps.push((
        "rotate the operations ring",
        transport.rotate_ring(admin, ring, "k1", 1).await,
    ));
    steps.push((
        "rotate the operations ring again",
        transport.rotate_ring(admin, ring, "k1", 1).await,
    ));
    steps.push((
        "rotate while a successor waits",
        transport.rotate_ring(admin, ring, "k2", 2).await,
    ));
    let planned = transport.plan_key_revoke(admin, ring, "kp1", &first).await;
    let receipt = receipt_of(&planned);
    let plan_id = member(&planned, &["plan_id"]).to_owned();
    steps.push(("plan a key revocation", planned));
    // Listed by plan id, which each stack mints at random: compared in revision order.
    steps.push((
        "list the plans",
        by_revision(transport.list_plans(admin).await),
    ));
    steps.push((
        "list the plans as a stranger",
        transport.list_plans(Some(STRANGER)).await,
    ));
    steps.push((
        "approve the own plan",
        transport.approve_plan(admin, &plan_id, "a0").await,
    ));
    steps.push((
        "run the key revocation",
        transport.run_key_revoke(admin, ring, "kr1", &receipt).await,
    ));
    steps.push((
        "plan the revocation of a revoked key",
        transport.plan_key_revoke(admin, ring, "kp2", &first).await,
    ));

    // The memberships (WP-4.1): what a Host answers before any peer enrolled.
    steps.push((
        "list the memberships",
        transport.list_members(admin, None).await,
    ));
    steps.push((
        "list the memberships of an unknown status",
        transport.list_members(admin, Some("gone")).await,
    ));
    steps.push((
        "list the grants as a stranger",
        transport.list_grants(Some(STRANGER)).await,
    ));
    let granted = transport.create_grant(admin, "g1").await;
    steps.push(("make a grant", granted.clone()));
    steps.push((
        "make it again under the same request id",
        transport.create_grant(admin, "g1").await,
    ));
    steps.push(("list the grants", transport.list_grants(admin).await));
    let grant_id = member(&granted, &["grant", "grant_id"]).to_owned();
    let revoked = transport.revoke_grant(admin, &grant_id, "r1").await;
    let retried = transport.revoke_grant(admin, &grant_id, "r1").await;
    assert_eq!(
        retried, revoked,
        "a retried revocation returns the stored answer"
    );
    steps.push(("revoke the grant", revoked));
    steps.push((
        "revoke an unknown grant",
        transport
            .revoke_grant(admin, "0190a5c3-0000-7000-8000-000000000011", "r2")
            .await,
    ));
    steps.push((
        "read an unknown membership",
        transport
            .get_member(admin, "0190a5c3-0000-7000-8000-000000000022")
            .await,
    ));
    steps.push((
        "read a malformed membership id",
        transport.get_member(admin, "not-an-id").await,
    ));
    steps.push((
        "suspend an unknown membership",
        transport
            .suspend_member(admin, "0190a5c3-0000-7000-8000-000000000022", "s1")
            .await,
    ));
    steps.push((
        "list the sessions of an unknown membership",
        transport
            .member_sessions(admin, "0190a5c3-0000-7000-8000-000000000022")
            .await,
    ));
    steps.push((
        "list sessions as a stranger",
        transport
            .member_sessions(Some(STRANGER), "0190a5c3-0000-7000-8000-000000000022")
            .await,
    ));
    steps.push((
        "approve an unknown membership bringing an approval and evidence",
        transport
            .approve_member_assured(admin, "0190a5c3-0000-7000-8000-000000000022", "ap1")
            .await,
    ));
    steps.push((
        "appraise an unknown membership",
        transport
            .appraise_member(
                admin,
                "0190a5c3-0000-7000-8000-000000000022",
                "a1",
                permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL,
            )
            .await,
    ));
    steps.push((
        "appraise with an approval of no control",
        transport
            .appraise_member(
                admin,
                "0190a5c3-0000-7000-8000-000000000022",
                "a2",
                "custody.magic",
            )
            .await,
    ));

    // The identity rotation (WP-2.2, WP-2.10): refused to a stranger and on a stale epoch, then
    // the next epoch, a retry answering what the rotation answered.
    steps.push((
        "rotate the identity as a stranger",
        transport.rotate_identity(Some(STRANGER), "ri0", 1).await,
    ));
    steps.push((
        "rotate the identity from a stale epoch",
        transport.rotate_identity(admin, "ri1", 9).await,
    ));
    let rotated = transport.rotate_identity(admin, "ri2", 1).await;
    let retried = transport.rotate_identity(admin, "ri2", 1).await;
    assert_eq!(
        retried, rotated,
        "a retried rotation answers what it answered"
    );
    let Outcome::Answered(answer) = &rotated else {
        panic!("the rotation answers: {rotated:?}")
    };
    assert_eq!(answer["receipt"]["revision"], 2, "the next epoch: {answer}");
    steps.push(("rotate the identity", rotated));
    steps.push((
        "rotate the identity again from the epoch it left",
        transport.rotate_identity(admin, "ri3", 1).await,
    ));
    let after = transport.identity_document(admin).await;
    let Outcome::Answered(view) = &after else {
        panic!("the identity reads: {after:?}")
    };
    assert_eq!(
        view["successions"].as_array().map(Vec::len),
        Some(1),
        "the identity names its one succession: {view}"
    );
    steps.push(("read the identity after its rotation", after));

    // The identity reset (WP-4.1), last: it leaves the facade's identity retired.
    steps.push((
        "plan an identity reset as a stranger",
        transport.plan_identity_reset(Some(STRANGER), "ir0").await,
    ));
    let planned = transport.plan_identity_reset(admin, "ir1").await;
    let receipt = receipt_of(&planned);
    steps.push(("plan an identity reset", planned));
    steps.push((
        "run an identity reset with a wrong digest",
        transport
            .run_identity_reset(admin, "rr0", &tampered(&receipt))
            .await,
    ));
    let reset = transport.run_identity_reset(admin, "rr1", &receipt).await;
    let retried = transport.run_identity_reset(admin, "rr1", &receipt).await;
    assert_eq!(retried, reset, "a retried reset answers what it answered");
    steps.push(("run the identity reset", reset));
    steps.push((
        "read the identity after its reset",
        transport.identity_document(admin).await,
    ));
    steps
}

/// The vectors of the common envelope: the same script, once per transport, every step the same
/// outcome. Each transport has its own facade, since a mutation mints what cannot be shared.
#[tokio::test(flavor = "multi_thread")]
async fn both_transports_answer_the_same_vectors_and_replay_the_same_mutations() {
    let rest = Transport::Rest(
        rest_routes(
            facade("vectors-rest"),
            Disclosure::Minimal,
            permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
        )
        .into_router()
        .layer(ActorLayer::new(Arc::new(Bearers))),
    );
    let mut grpc = tonic::service::RoutesBuilder::default();
    let api = facade("vectors-grpc");
    let served = host_api::Served::new(
        Arc::clone(api.host()),
        Disclosure::Minimal,
        permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
    );
    let memberships = host_api::grpc::ServedMemberships::new(served.clone(), api);
    // The server halves are the server crate's own; the client halves below are the
    // conformance crate's, generated from the same proto, as any caller's would be.
    use permguard_server::host_api::membership_v1 as served_membership_v1;
    use permguard_server::host_api::stream_v1 as served_stream_v1;
    use permguard_server::host_api::v1 as served_v1;
    grpc.add_service(
        served_v1::identity_service_server::IdentityServiceServer::with_interceptor(
            served.clone(),
            bearer_interceptor,
        ),
    );
    grpc.add_service(
        served_v1::key_service_server::KeyServiceServer::with_interceptor(
            served.clone(),
            bearer_interceptor,
        ),
    );
    grpc.add_service(
        served_membership_v1::membership_service_server::MembershipServiceServer::with_interceptor(
            memberships.clone(),
            bearer_interceptor,
        ),
    );
    grpc.add_service(
        served_membership_v1::grant_service_server::GrantServiceServer::with_interceptor(
            memberships,
            bearer_interceptor,
        ),
    );
    grpc.add_service(
        served_stream_v1::stream_service_server::StreamServiceServer::with_interceptor(
            served.clone(),
            bearer_interceptor,
        ),
    );
    grpc.add_service(
        served_v1::evidence_service_server::EvidenceServiceServer::with_interceptor(
            served.clone(),
            bearer_interceptor,
        ),
    );
    grpc.add_service(
        served_v1::operations_service_server::OperationsServiceServer::with_interceptor(
            served,
            bearer_interceptor,
        ),
    );
    let served = serve(axum::Router::new(), grpc.routes());
    let grpc = Transport::Grpc(served.grpc);

    let over_rest = script(&rest).await;
    let over_grpc = script(&grpc).await;
    assert_eq!(over_rest.len(), over_grpc.len());
    for ((case, rest), (_, grpc)) in over_rest.into_iter().zip(over_grpc) {
        assert_parity(case, rest.masked(MINTED), grpc.masked(MINTED));
    }
}

/// A plans list in revision order, which both transports share.
fn by_revision(outcome: Outcome) -> Outcome {
    let Outcome::Answered(mut value) = outcome else {
        return outcome;
    };
    if let Some(plans) = value.get_mut("plans").and_then(Value::as_array_mut) {
        plans.sort_by_key(|plan| plan.get("revision").and_then(Value::as_u64));
    }
    Outcome::Answered(value)
}

/// The documents of the Operations API's operations: the Host's own, its memberships' and its
/// streams'.
const DOCUMENTS: [&str; 3] = ["host.json", "membership.json", "streams.json"];

/// The schema of [`DOCUMENTS`] each answered step of the script conforms to.
fn schema_of(case: &str) -> &'static str {
    match case {
        "list the key rings" | "list the key rings as nobody" => "KeyRings",
        "read the operations ring" => "KeyRing",
        "read the verification bundle" | "read the next page of the bundle" => "KeyBundlePage",
        "list the plans" => "PlanList",
        "read the audit records" => "AuditRecordPage",
        "read the audit checkpoints" => "AuditCheckpoints",
        "export the audit trail" => "AuditExportPage",
        "list the streams" => "StreamList",
        "read a stream's frontier" => "StreamFrontier",
        "read a stream's records" | "read a stream's records below its low watermark" => {
            "StreamRecordPage"
        }
        "read a stream's signers" => "StreamSignerList",
        "read a stream's subscriptions" => "StreamSubscriptionList",
        "read a stream's gaps" => "StreamGapList",
        "read a stream's anchors" => "StreamAnchorList",
        "read the status" => "HostStatus",
        "read the effective configuration" => "EffectiveConfig",
        "prepare a backup" => "BackupPrepared",
        "finalize the backup" => "BackupEnded",
        "abort a backup" => "BackupAborted",
        "list the backups" => "BackupList",
        "plan the object sweep" => "GcPlanned",
        "run the object sweep" => "GcRan",
        "read the identity" | "read the identity after its rotation" => "HostIdentity",
        "rotate the identity" => "IdentityRotated",
        "read the ring bindings" => "RingBindings",
        "rotate the operations ring" | "rotate the operations ring again" => "RingRotated",
        "plan a key revocation" => "KeyRevokePlan",
        "run the key revocation" => "KeyRevoked",
        "list the memberships" => "Members",
        "make a grant" | "make it again under the same request id" | "revoke the grant" => {
            "GrantChanged"
        }
        "list the grants" => "Grants",
        "plan an identity reset" => "IdentityResetPlan",
        "run the identity reset" => "IdentityReset",
        other => panic!("`{other}` answered and names no schema"),
    }
}

/// Every REST answer of the script is an instance of its schema in [`DOCUMENTS`], and every REST
/// refusal is a `HostWireError` or a `WireDenial`: the document describes the wire, not a wish.
#[tokio::test]
async fn every_rest_answer_conforms_to_the_operations_api_document() {
    use permguard_conformance::schema::Document;

    let rest = Transport::Rest(
        rest_routes(
            facade("schemas"),
            Disclosure::Minimal,
            permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
        )
        .into_router()
        .layer(ActorLayer::new(Arc::new(Bearers))),
    );
    let documents = DOCUMENTS.map(Document::load);
    let document = &documents[0];
    let common = Document::load("common.json");
    let mut answered = 0;
    for (case, outcome) in script(&rest).await {
        if let Outcome::Answered(value) = &outcome {
            let schema = schema_of(case);
            documents
                .iter()
                .find(|document| document.value()["components"]["schemas"][schema].is_object())
                .unwrap_or_else(|| panic!("no document states `{schema}`"))
                .check_json(schema, value);
            answered += 1;
        }
    }
    assert!(answered >= 9, "{answered} answers were checked");

    // The refusal bodies, read raw: a conflict with its revision, a denial. On a facade of their
    // own, since the script ends by resetting the identity of its own.
    let router = rest_routes(
        facade("schemas-raw"),
        Disclosure::Minimal,
        permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
    )
    .into_router()
    .layer(ActorLayer::new(Arc::new(Bearers)));
    let router = &router;
    let raw = |method: &'static str,
               path: &'static str,
               who: Option<&'static str>,
               body: Option<Value>| {
        let router = router.clone();
        async move {
            let mut request = Request::builder().method(method).uri(path);
            if let Some(who) = who {
                request = request.header("authorization", format!("Bearer {who}"));
            }
            if body.is_some() {
                request = request.header("content-type", "application/json");
            }
            let response = router
                .oneshot(
                    request
                        .body(axum::body::Body::from(
                            body.map(|body| body.to_string()).unwrap_or_default(),
                        ))
                        .expect("a request"),
                )
                .await
                .expect("answered");
            let bytes = response
                .into_body()
                .collect()
                .await
                .expect("reads")
                .to_bytes();
            serde_json::from_slice::<Value>(&bytes).expect("a JSON body")
        }
    };
    // The identity's own ring: a view, never bound (WP-3.1).
    let identity_ring = raw("GET", "/host/v1/keys/host.identity", None, None).await;
    document.check_json("KeyRing", &identity_ring);
    assert!(identity_ring["binding"].is_null(), "{identity_ring}");
    // A rotation's body and answer (WP-2.2): the stale epoch is a conflict with the current one.
    let stale = raw(
        "POST",
        "/host/v1/identity/rotate",
        Some(ADMIN),
        Some(json!({ "expected_epoch": 9 })),
    )
    .await;
    assert_eq!(
        stale["revision"], 1,
        "the current revision travels beside the conflict: {stale}"
    );
    common.check_json("HostWireError", &stale);
    let rotated = raw(
        "POST",
        "/host/v1/identity/rotate",
        Some(ADMIN),
        Some(json!({ "expected_epoch": 1 })),
    )
    .await;
    document.check_json("IdentityRotated", &rotated);
    document.check_json("RotateIdentityBody", &json!({ "expected_epoch": 1 }));
    let denied = raw("GET", "/host/v1/status", None, None).await;
    common.check_json("WireDenial", &denied);
    // And the bodies the routes accept are instances of their request schemas.
    document.check_json("RunKeyRevokeBody", &json!({ "receipt": "r" }));
}

/// The refusals the script expects, by step: a vector whose class or code drifts fails here,
/// before parity could pass with two identical mistakes.
#[tokio::test]
async fn the_rest_vectors_refuse_with_the_contract_codes() {
    let rest = Transport::Rest(
        rest_routes(
            facade("codes"),
            Disclosure::Minimal,
            permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
        )
        .into_router()
        .layer(ActorLayer::new(Arc::new(Bearers))),
    );
    let steps = script(&rest).await;
    let refused = |case: &str| -> (String, String) {
        match steps.iter().find(|(name, _)| *name == case) {
            Some((_, Outcome::Refused { class, code })) => (class.clone(), code.clone()),
            other => panic!("`{case}` was not refused: {other:?}"),
        }
    };
    use permguard_core::codes::{common, host};
    // The object sweep's refusals (WP-7.11b).
    assert_eq!(
        refused("plan a sweep as a stranger"),
        (String::new(), common::FORBIDDEN.to_owned())
    );
    assert_eq!(
        refused("plan a sweep nobody serves"),
        ("not_found".to_owned(), common::NOT_FOUND.to_owned())
    );
    assert_eq!(refused("run the spent object sweep").1, host::PLAN_EXPIRED);
    // The backup's refusals (WP-7.8).
    assert_eq!(
        refused("list the backups as a stranger"),
        (String::new(), common::FORBIDDEN.to_owned())
    );
    assert_eq!(
        refused("prepare a second backup"),
        ("conflict".to_owned(), common::CONFLICT.to_owned())
    );
    assert_eq!(
        refused("grant under the barrier"),
        ("unavailable".to_owned(), common::UNAVAILABLE.to_owned())
    );
    assert_eq!(
        refused("finalize with another token"),
        ("not_found".to_owned(), common::NOT_FOUND.to_owned())
    );
    assert_eq!(
        refused("read the audit records of an unknown class"),
        ("validation".to_owned(), common::INVALID_ARGUMENT.to_owned())
    );
    assert_eq!(
        refused("read the audit records as a stranger"),
        (String::new(), common::FORBIDDEN.to_owned())
    );
    // A bound that does not read is refused once the resource is admitted, never before.
    for (who, expected) in [
        (
            Some(STRANGER),
            (String::new(), common::FORBIDDEN.to_owned()),
        ),
        (
            Some(ADMIN),
            ("validation".to_owned(), common::INVALID_ARGUMENT.to_owned()),
        ),
    ] {
        let answer = rest
            .rest(
                "GET",
                "/host/v1/audit/operations/records?resource=host&from=yesterday",
                who,
                None,
            )
            .await;
        match answer {
            Outcome::Refused { class, code } => assert_eq!((class, code), expected),
            other => panic!("not refused: {other:?}"),
        }
    }
    assert_eq!(
        refused("read an unknown ring"),
        ("not_found".to_owned(), host::RING_UNKNOWN.to_owned())
    );
    assert!(
        matches!(
            steps.iter().find(|(name, _)| *name == "read the identity"),
            Some((_, Outcome::Answered(_)))
        ),
        "the identity is served (WP-2.2)"
    );
    assert_eq!(
        refused("read the identity as nobody"),
        (String::new(), common::UNAUTHENTICATED.to_owned())
    );
    assert!(
        matches!(
            steps
                .iter()
                .find(|(name, _)| *name == "read the ring bindings"),
            Some((_, Outcome::Answered(_)))
        ),
        "the ring bindings are served (WP-3.1)"
    );
    assert_eq!(
        refused("rotate a ring as a stranger"),
        (String::new(), common::FORBIDDEN.to_owned())
    );
    assert_eq!(
        refused("rotate the identity as a stranger"),
        (String::new(), common::FORBIDDEN.to_owned())
    );
    assert_eq!(
        refused("rotate the identity from a stale epoch"),
        ("conflict".to_owned(), host::REVISION_MISMATCH.to_owned())
    );
    assert_eq!(
        refused("rotate the identity again from the epoch it left"),
        ("conflict".to_owned(), host::REVISION_MISMATCH.to_owned())
    );
    assert_eq!(
        refused("rotate the identity ring"),
        ("validation".to_owned(), host::RING_NOT_MUTABLE.to_owned())
    );
    assert_eq!(
        refused("rotate while a successor waits"),
        ("conflict".to_owned(), host::KEY_ROTATION_PENDING.to_owned())
    );
    assert_eq!(
        refused("plan the revocation of a revoked key"),
        ("conflict".to_owned(), host::KEY_REVOKED.to_owned())
    );
    // `keys.read` is public on this facade, as a deployment may declare it: nobody lists.
    assert!(matches!(
        steps
            .iter()
            .find(|(name, _)| *name == "list the key rings as nobody"),
        Some((_, Outcome::Answered(_)))
    ));
    // The memberships (WP-4.1).
    for (case, class, code) in [
        (
            "list the memberships of an unknown status",
            "validation",
            common::INVALID_ARGUMENT,
        ),
        ("revoke an unknown grant", "not_found", host::GRANT_UNKNOWN),
        (
            "read an unknown membership",
            "not_found",
            host::MEMBERSHIP_UNKNOWN,
        ),
        (
            "read a malformed membership id",
            "validation",
            common::INVALID_ARGUMENT,
        ),
        (
            "suspend an unknown membership",
            "not_found",
            host::MEMBERSHIP_UNKNOWN,
        ),
    ] {
        assert_eq!(refused(case), (class.to_owned(), code.to_owned()), "{case}");
    }
    assert_eq!(
        refused("list the grants as a stranger"),
        (String::new(), common::FORBIDDEN.to_owned())
    );
    for (case, class, code) in [
        (
            "plan an identity reset as a stranger",
            "",
            common::FORBIDDEN,
        ),
        (
            "run an identity reset with a wrong digest",
            "validation",
            host::PLAN_DIGEST_MISMATCH,
        ),
        (
            "read the identity after its reset",
            "unavailable",
            host::IDENTITY_UNAVAILABLE,
        ),
    ] {
        assert_eq!(refused(case), (class.to_owned(), code.to_owned()), "{case}");
    }
    // An enrollment is never a request of its own.
    let Transport::Rest(router) = &rest else {
        unreachable!("the REST transport")
    };
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/host/v1/members/enroll")
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{}"))
                .expect("a request"),
        )
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("reads")
        .to_bytes();
    assert_eq!(
        reduced_http(StatusCode::SERVICE_UNAVAILABLE, &body),
        Outcome::Refused {
            class: "unavailable".to_owned(),
            code: host::PEER_SESSIONS_UNSERVEABLE.to_owned(),
        }
    );
    // Nor is a task session (WP-4.3): it runs on the PeerChannel, opened by its lease request.
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/host/v1/tasks/decisions/session")
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{}"))
                .expect("a request"),
        )
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("reads")
        .to_bytes();
    assert_eq!(
        reduced_http(StatusCode::SERVICE_UNAVAILABLE, &body),
        Outcome::Refused {
            class: "unavailable".to_owned(),
            code: host::PEER_SESSIONS_UNSERVEABLE.to_owned(),
        }
    );
}

/// The REST binding's own shapes: a stale revision carries the current one, a closed body
/// refuses a stranger member, and the ring carries its cache policy as a header.
#[tokio::test]
async fn the_rest_binding_carries_the_revision_the_cache_policy_and_refuses_an_open_body() {
    let router = rest_routes(
        facade("rest-shapes"),
        Disclosure::Minimal,
        permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
    )
    .into_router()
    .layer(ActorLayer::new(Arc::new(Bearers)));
    let send =
        |method: &'static str, path: String, body: Option<Value>, who: Option<&'static str>| {
            let router = router.clone();
            async move {
                let mut request = Request::builder().method(method).uri(path);
                if let Some(who) = who {
                    request = request.header("authorization", format!("Bearer {who}"));
                }
                if body.is_some() {
                    request = request.header("content-type", "application/json");
                }
                let response = router
                    .oneshot(
                        request
                            .body(axum::body::Body::from(
                                body.map(|body| body.to_string()).unwrap_or_default(),
                            ))
                            .expect("a request"),
                    )
                    .await
                    .expect("answered");
                let status = response.status();
                let headers = response.headers().clone();
                let bytes = response
                    .into_body()
                    .collect()
                    .await
                    .expect("reads")
                    .to_bytes();
                let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                (status, headers, value)
            }
        };
    let (status, _, body) = send(
        "POST",
        "/host/v1/identity/rotate".to_owned(),
        Some(json!({ "expected_epoch": 77 })),
        Some(ADMIN),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body["revision"],
        json!(1),
        "the current revision travels beside the conflict"
    );

    let (status, _, body) = send(
        "POST",
        "/host/v1/identity/rotate".to_owned(),
        Some(json!({ "expected_epoch": 1, "surprise": true })),
        Some(ADMIN),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["code"],
        permguard_core::codes::common::INVALID_ARGUMENT
    );

    let (status, _, body) = send(
        "POST",
        "/host/v1/identity/rotate".to_owned(),
        Some(json!({ "request_id": "s3", "expected_epoch": 1 })),
        Some(ADMIN),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a key travels as the `Idempotency-Key` header, never as a member of the body: {body}"
    );
    assert_eq!(
        body["code"],
        permguard_core::codes::common::INVALID_ARGUMENT
    );

    let (status, headers, body) = send(
        "GET",
        format!("/host/v1/keys/{}", HOST_OPERATIONS.as_str()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        headers
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("max-age=300")
    );
    // The ring's own key under `<ring>:<thumbprint>`, its epoch and its identity binding
    // (WP-3.1).
    assert!(
        body["keys"][0]["kid"]
            .as_str()
            .is_some_and(|kid| kid.starts_with("host.operations:")),
        "{body}"
    );
    assert_eq!(body["epoch"], 1, "{body}");
    assert!(body["binding"].is_string(), "{body}");

    let (status, headers, body) = send("GET", "/host/v1/status".to_owned(), None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(headers.contains_key("www-authenticate"));

    let (status, _, body) = send("GET", "/host/v1/nothing".to_owned(), None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

/// A configuration for the listener over the material the provisioner generates.
fn listener_config(root: &std::path::Path, address: &str, tls: bool) -> Config {
    let mut settings = vec![
        (SETTING_WORKING_DIR, root.to_string_lossy().into_owned()),
        (SETTING_ADMIN_ADDR, address.to_owned()),
        (SETTING_AUTOGENERATE, "true".to_owned()),
        (SETTING_DEVELOPMENT_MODE, "true".to_owned()),
        (SETTING_ASSURANCE_PROFILE, "development".to_owned()),
    ];
    if tls {
        settings.push((SETTING_ADMIN_TLS_CERT, "tls/server.pem".to_owned()));
        settings.push((SETTING_ADMIN_TLS_KEY, "tls/server.key".to_owned()));
    }
    Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(
            settings
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect::<Vec<_>>(),
        ),
    )
    .expect("the config builds")
}

/// Speaks one HTTP/1.1 request over TLS to `address`, trusting `authority`.
async fn speak_tls(
    address: std::net::SocketAddr,
    authority: &std::path::Path,
    request: &str,
) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut roots = rustls::RootCertStore::empty();
    for certificate in
        permguard_transport::load_certificates(authority).expect("the authority reads")
    {
        roots.add(certificate).expect("the root is added");
    }
    // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("the ring provider offers the default versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let stream = tokio::net::TcpStream::connect(address)
        .await
        .expect("the listener answers");
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("a server name");
    let mut stream = connector
        .connect(name, stream)
        .await
        .expect("the handshake completes");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("the request is written");
    let mut said = Vec::new();
    stream
        .read_to_end(&mut said)
        .await
        .expect("the answer reads");
    String::from_utf8_lossy(&said).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_listener_binds_admin_addr_over_tls_and_serves_the_public_ring() {
    let root = scratch("listener");
    let config = listener_config(&root, "127.0.0.1:0", true);
    permguard_std::provision::prepare(&config, &[]).expect("the material is generated");
    config
        .validate()
        .expect("a loopback development listener over plain TLS validates");
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let api = facade("listener-facade");
    let context = holding(
        ServerContext::new(
            ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>"),
            &config,
            &storage,
            &audit,
        ),
        api,
    );

    let service = OperationsApiService::new();
    service.start(&context).await.expect("the listener starts");
    let address = {
        // The bound address is only known through the surface the service holds; the log says it
        // too, but a test reads the socket. Ephemeral ports are read back by connecting to the
        // address the OS chose, which the service does not expose: the test asks the volume for
        // nothing and the service for its surface instead.
        service.bound().expect("the listener is bound")
    };
    let authority = root.join("tls").join("ca.pem");
    let answered = speak_tls(
        address,
        &authority,
        &format!(
            "GET /host/v1/keys/{} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            HOST_OPERATIONS.as_str()
        ),
    )
    .await;
    assert!(answered.starts_with("HTTP/1.1 200"), "{answered}");
    assert!(
        answered.contains("\"ring\":\"host.operations\""),
        "{answered}"
    );

    let refused = speak_tls(
        address,
        &authority,
        "GET /host/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(refused.starts_with("HTTP/1.1 401"), "{refused}");

    service.stop(&context).await.expect("the listener stops");
    service
        .stop(&context)
        .await
        .expect("stopping again is harmless");
}

#[tokio::test]
async fn the_listener_is_a_no_op_without_an_address_and_refuses_to_start_without_tls_or_facade() {
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let identity = ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>");

    let idle = Config::default();
    let context = ServerContext::new(identity, &idle, &storage, &audit);
    OperationsApiService::new()
        .start(&context)
        .await
        .expect("no address, nothing to bind");

    let root = scratch("listener-no-facade");
    let configured = listener_config(&root, "127.0.0.1:0", true);
    permguard_std::provision::prepare(&configured, &[]).expect("the material is generated");
    let context = ServerContext::new(identity, &configured, &storage, &audit);
    let refused = OperationsApiService::new()
        .start(&context)
        .await
        .expect_err("an address and no facade is a composition error");
    assert!(
        format!("{refused:#}").contains("no Operations API"),
        "{refused:#}"
    );

    let root = scratch("listener-no-tls");
    let clear = listener_config(&root, "127.0.0.1:0", false);
    let context = holding(
        ServerContext::new(identity, &clear, &storage, &audit),
        facade("listener-no-tls-facade"),
    );
    let refused = OperationsApiService::new()
        .start(&context)
        .await
        .expect_err("never in the clear");
    assert!(format!("{refused:#}").contains("TLS"), "{refused:#}");

    // Plain TLS off loopback: validation refuses it, and so does the listener where it binds,
    // for a composition that skipped validation.
    let root = scratch("listener-plain-off-loopback");
    let exposed = listener_config(&root, "0.0.0.0:0", true);
    permguard_std::provision::prepare(&exposed, &[]).expect("the material is generated");
    let context = holding(
        ServerContext::new(identity, &exposed, &storage, &audit),
        facade("listener-plain-off-loopback-facade"),
    );
    let refused = OperationsApiService::new()
        .start(&context)
        .await
        .expect_err("plain TLS is for loopback development only");
    assert!(
        format!("{refused:#}").contains("client_auth: credential"),
        "{refused:#}"
    );
}

/// Whether `text` reads as an RFC 3339 UTC second, as every Operations API time is written.
fn chrono_like(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.len() == 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'Z'
        && text
            .chars()
            .enumerate()
            .all(|(at, held)| [4, 7, 10, 13, 16, 19].contains(&at) || held.is_ascii_digit())
}

/// What one call of the walk answered: the HTTP status, or the gRPC status code.
type Answered = (u16, String);

/// The paths of `documents` with their operations, each with the document its schemas are in.
fn operations_of(documents: &[Value]) -> impl Iterator<Item = (&Value, &String, &Value)> {
    documents.iter().flat_map(|document| {
        document["paths"]
            .as_object()
            .expect("paths")
            .iter()
            .map(move |(path, operations)| (document, path, operations))
    })
}

/// A body for `schema`, every required member filled with a value of its type: the walk asks
/// whether a route authorizes, not whether the body is meaningful, so a refusal for the body
/// would hide the answer. `seed` keeps request ids distinct.
fn walk_body(document: &Value, schema: &Value, seed: usize) -> Value {
    let schema = match schema.get("$ref").and_then(Value::as_str) {
        Some(reference) => {
            let name = reference.rsplit('/').next().expect("a schema name");
            &document["components"]["schemas"][name]
        }
        None => schema,
    };
    let kinds: Vec<&str> = match &schema["type"] {
        Value::String(kind) => vec![kind.as_str()],
        Value::Array(kinds) => kinds.iter().filter_map(Value::as_str).collect(),
        _ => vec!["object"],
    };
    if kinds.contains(&"null") {
        return Value::Null;
    }
    if let Some(first) = schema["enum"].as_array().and_then(|values| values.first()) {
        return first.clone();
    }
    match kinds.first().copied().unwrap_or("object") {
        // Of a width that decodes as base64url too, which a member of bytes is read as.
        "string" => json!(format!("walk-{seed:03}")),
        "integer" | "number" => json!(0),
        "boolean" => json!(false),
        "array" => {
            if schema["minItems"].as_u64().unwrap_or(0) > 0 {
                json!([walk_body(document, &schema["items"], seed)])
            } else {
                json!([])
            }
        }
        _ => {
            let mut object = serde_json::Map::new();
            for name in schema["required"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                // A body that names its resource names `host`, as the walked queries and gRPC
                // messages do: the route is then asked about authorization, not the grammar.
                let value = if name == "resource" {
                    json!("host")
                } else {
                    walk_body(document, &schema["properties"][name], seed)
                };
                object.insert(name.to_owned(), value);
            }
            Value::Object(object)
        }
    }
}

async fn walk_rest(
    router: &axum::Router,
    method: &str,
    path: &str,
    body: Option<&Value>,
    who: Option<&str>,
) -> Answered {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(who) = who {
        request = request.header("authorization", format!("Bearer {who}"));
    }
    if body.is_some() {
        request = request.header("content-type", "application/json");
    }
    let request = request
        .body(axum::body::Body::from(
            body.map(Value::to_string).unwrap_or_default(),
        ))
        .expect("a request");
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        router.clone().oneshot(request),
    )
    .await
    .unwrap_or_else(|_| panic!("{method} {path} as {who:?}: no answer within 10 s"))
    .expect("answered");
    let status = response.status().as_u16();
    let challenge = response
        .headers()
        .get_all(axum::http::header::WWW_AUTHENTICATE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join(", ");
    (status, challenge)
}

/// One message of `fields`, `(type, name, number)` as `host.proto` declares them, with every
/// `string resource` set to `host`: a route that names its resource first is authorized on it,
/// and every other field stays at its default.
fn walk_message(fields: &[(String, String, u32)]) -> Vec<u8> {
    let mut message = Vec::new();
    for (kind, name, number) in fields {
        if kind == "string" && name == "resource" {
            message.push(u8::try_from(number << 3 | 2).expect("a one-byte tag"));
            message.push(4);
            message.extend_from_slice(b"host");
        }
    }
    let mut framed = vec![0u8];
    framed.extend_from_slice(&u32::try_from(message.len()).expect("small").to_be_bytes());
    framed.extend_from_slice(&message);
    framed
}

async fn walk_grpc(
    router: &axum::Router,
    rpc: &str,
    message: &[u8],
    who: Option<&str>,
) -> Answered {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/{rpc}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(who) = who {
        request = request.header("authorization", format!("Bearer {who}"));
    }
    let request = request
        .body(axum::body::Body::from(message.to_vec()))
        .expect("a request");
    let answered = async {
        let response = router.clone().oneshot(request).await.expect("answered");
        let (parts, body) = response.into_parts();
        let header = |headers: &axum::http::HeaderMap, name: &str| {
            headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        if let Some(status) = header(&parts.headers, "grpc-status") {
            return (status, header(&parts.headers, "grpc-message"));
        }
        let collected = body.collect().await.expect("the body reads");
        let trailers = collected.trailers().cloned().unwrap_or_default();
        (
            header(&trailers, "grpc-status").unwrap_or_else(|| "none".to_owned()),
            header(&trailers, "grpc-message"),
        )
    };
    let (status, message) = tokio::time::timeout(std::time::Duration::from_secs(10), answered)
        .await
        .unwrap_or_else(|_| panic!("{rpc} as {who:?}: no answer within 10 s"));
    (
        status.parse().unwrap_or(u16::MAX),
        message.unwrap_or_default(),
    )
}

/// How a route outside the Host's grants answers, checked for every caller.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Open {
    /// The same refusal to nobody, a stranger and the administrator: nothing is behind it.
    RefusedToEveryone,
    /// Open by the deployment's own public grant, `keys.read` on the Host in this facade: to nobody,
    /// never to a token that holds no such scope.
    Public,
}

/// The routes a caller reaches without a grant of its own, each with why. Everything else in
/// [`DOCUMENTS`] and [`PROTOS`] is behind the Host's grants.
const OPEN_ROUTES: &[(&str, Open, &str)] = &[
    (
        "POST /host/v1/sessions/hello",
        Open::RefusedToEveryone,
        "a peer session runs on the peer channel only (WP-2.3)",
    ),
    (
        "POST /host/v1/sessions/prove",
        Open::RefusedToEveryone,
        "a peer session runs on the peer channel only (WP-2.3)",
    ),
    (
        "POST /host/v1/members/enroll",
        Open::RefusedToEveryone,
        "an enrollment runs inside a proven peer session (WP-4.1)",
    ),
    (
        "POST /host/v1/tasks/{task}/session",
        Open::RefusedToEveryone,
        "a task session runs inside a proven peer session (WP-4.3)",
    ),
    (
        "permguard.membership.v1.PeerSessionService/PeerChannel",
        Open::RefusedToEveryone,
        "the peer channel proves the peer Host itself, on a listener that serves it (WP-2.3)",
    ),
    (
        "GET /host/v1/keys",
        Open::Public,
        "keys.read is public in this facade",
    ),
    (
        "GET /host/v1/keys/bundle",
        Open::Public,
        "keys.read is public in this facade",
    ),
    (
        "GET /host/v1/keys/{ring}",
        Open::Public,
        "keys.read is public in this facade",
    ),
    (
        "permguard.host.v1.KeyService/ListKeyRings",
        Open::Public,
        "keys.read is public in this facade",
    ),
    (
        "permguard.host.v1.KeyService/GetKeyRing",
        Open::Public,
        "keys.read is public in this facade",
    ),
    (
        "GET /host/v1/keys/{ring}/states",
        Open::Public,
        "keys.read is public in this facade",
    ),
    (
        "permguard.host.v1.KeyService/GetKeyRingStates",
        Open::Public,
        "keys.read is public in this facade",
    ),
    (
        "permguard.host.v1.KeyService/GetKeyBundle",
        Open::Public,
        "keys.read is public in this facade",
    ),
];

/// Routes whose resource lies outside the administrator's selector, `under(host)`, in this facade:
/// it is refused there for what it names, as anybody would be, which is the point.
const OUTSIDE_THE_ADMINISTRATOR: &[(&str, &str)] = &[
    (
        "POST /host/v1/gc/{job}/plan",
        "without `resource` the sweep covers the whole Plane, `plane/control`, outside `host`",
    ),
    (
        "POST /host/v1/registrations/challenge",
        REGISTRATION_IS_NO_OPERATORS,
    ),
    (
        "POST /host/v1/registrations/enroll",
        REGISTRATION_IS_NO_OPERATORS,
    ),
    (
        "POST /host/v1/registrations/register",
        REGISTRATION_IS_NO_OPERATORS,
    ),
    (
        "permguard.host.v1.RegistrationService/Challenge",
        REGISTRATION_IS_NO_OPERATORS,
    ),
    (
        "permguard.host.v1.RegistrationService/Enroll",
        REGISTRATION_IS_NO_OPERATORS,
    ),
    (
        "permguard.host.v1.RegistrationService/Register",
        REGISTRATION_IS_NO_OPERATORS,
    ),
    ("POST /host/v1/audit-ship", SHIPPING_IS_NO_OPERATORS),
    (
        "POST /host/v1/audit-ship/heartbeat",
        SHIPPING_IS_NO_OPERATORS,
    ),
    ("POST /host/v1/inventory-report", SHIPPING_IS_NO_OPERATORS),
    (
        "POST /host/v1/inventory-report/heartbeat",
        SHIPPING_IS_NO_OPERATORS,
    ),
    (
        "permguard.host.v1.SharedPlaneService/Ship",
        SHIPPING_IS_NO_OPERATORS,
    ),
    (
        "permguard.host.v1.SharedPlaneService/ShipHeartbeat",
        SHIPPING_IS_NO_OPERATORS,
    ),
    (
        "permguard.host.v1.SharedPlaneService/Report",
        SHIPPING_IS_NO_OPERATORS,
    ),
    (
        "permguard.host.v1.SharedPlaneService/ReportHeartbeat",
        SHIPPING_IS_NO_OPERATORS,
    ),
];

/// Why the administrator is refused `audit.ship` and `inventory.report`: they are a Host's own, to
/// an Audit or Inventory Plane its token's `aud` names, and an operator's token toward the Host
/// names none.
const SHIPPING_IS_NO_OPERATORS: &str =
    "shipping and reports are made with a token toward an Audit or Inventory Plane, never the Host";

/// Why the administrator is refused Key registration: it is the Host's and its spaces' own, at a
/// Control Plane its token's `aud` names, and an operator's token toward the Host names none.
const REGISTRATION_IS_NO_OPERATORS: &str =
    "Key registration is made with a token toward a Control Plane of the Host, never the Host's";

/// The contracts of the Operations API's gRPC half, each with its package.
const PROTOS: [(&str, &str); 3] = [
    ("permguard.host.v1", "proto/permguard/host/v1/host.proto"),
    (
        "permguard.membership.v1",
        "proto/permguard/membership/v1/membership.proto",
    ),
    (
        "permguard.stream.v1",
        "proto/permguard/stream/v1/stream.proto",
    ),
];

/// The services `host.proto` states that the Peer API alone serves (`req1-iam-community.md`
/// APIs): walked on its router, not the Operations API's.
const PEER_API_SERVICES: [&str; 2] = ["RegistrationService", "SharedPlaneService"];

/// The offence, if any, of an open route's three answers. `refused` are the codes that turn a
/// caller away for who it is.
fn open_offence(
    route: &str,
    open: Open,
    answers: [&Answered; 3],
    refused: [u16; 2],
) -> Option<String> {
    let [nobody, stranger, admin] = answers;
    let fine = match open {
        Open::RefusedToEveryone => {
            nobody.0 == stranger.0
                && stranger.0 == admin.0
                && !(200..300).contains(&admin.0)
                && admin.0 != 0
        }
        // A public grant opens the route to nobody; a token decides alone, so the stranger's,
        // which holds no scope, is refused where the route authorizes at all.
        Open::Public => [nobody, admin]
            .iter()
            .all(|answer| !refused.contains(&answer.0)),
    };
    (!fine).then(|| format!("{route} ({open:?}): answered {nobody:?}, {stranger:?}, {admin:?}"))
}

/// G5 (WP-8.1): every route of the Operations API, REST from [`DOCUMENTS`] and gRPC from
/// [`PROTOS`], served on one router behind the authentication boundary as the server serves it.
/// Nobody is refused `401` (`UNAUTHENTICATED`), a principal without a grant `403`
/// (`PERMISSION_DENIED`), and the administrator is never refused for who it is. A route added
/// without authorizing fails here, unless `OPEN_ROUTES` says why it is open.
#[tokio::test(flavor = "multi_thread")]
async fn every_route_on_both_bindings_refuses_nobody_and_strangers_and_admits_the_administrator() {
    let router = routes(
        facade("walk"),
        Disclosure::Minimal,
        permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
    )
    .into_router()
    .layer(ActorLayer::new(Arc::new(Bearers)));
    // What the Peer API alone serves is walked on its own router.
    let peer = peer_routes(
        facade("walk-peer"),
        Disclosure::Minimal,
        permguard_host::blocking::for_tests(permguard_host::blocking::Store::PeerApi),
    )
    .into_router()
    .layer(ActorLayer::new(Arc::new(Bearers)));
    let root = permguard_conformance::contracts::root();
    let documents = DOCUMENTS.map(|name| -> Value {
        serde_json::from_slice(
            &std::fs::read(root.join("openapi").join(name)).expect("the document reads"),
        )
        .expect("the document is JSON")
    });
    let open = |route: &str| {
        OPEN_ROUTES
            .iter()
            .find(|(open, _, _)| *open == route)
            .map(|(_, open, _)| *open)
    };

    let mut offences = Vec::new();
    let mut walked = 0;
    let mut seed = 0;
    for (document, path, operations) in operations_of(&documents) {
        for (method, operation) in operations.as_object().expect("operations") {
            if !["get", "post", "put", "patch", "delete"].contains(&method.as_str()) {
                continue;
            }
            let method = method.to_uppercase();
            let route = format!("{method} {path}");
            // Path parameters take their schema's first value, or a well-formed name; required
            // query parameters a resource or a request id: a route that validates them before it
            // authorizes is then asked about authorization, not about its arguments.
            let parameters = operation["parameters"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let mut concrete = path
                .split('/')
                .map(|segment| {
                    let Some(name) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                    else {
                        return segment.to_owned();
                    };
                    parameters
                        .iter()
                        .find(|parameter| parameter["name"] == name)
                        .and_then(|parameter| parameter["schema"]["enum"][0].as_str())
                        .map_or_else(
                            || match name {
                                "class" => "security".to_owned(),
                                "plane" => "data".to_owned(),
                                _ => "walk".to_owned(),
                            },
                            str::to_owned,
                        )
                })
                .collect::<Vec<_>>()
                .join("/");
            let query: Vec<String> = parameters
                .iter()
                .filter(|parameter| parameter["in"] == "query" && parameter["required"] == true)
                .map(|parameter| {
                    let name = parameter["name"].as_str().expect("a name");
                    if name == "resource" {
                        "resource=host".to_owned()
                    } else {
                        format!("{name}=walk-query")
                    }
                })
                .collect();
            if !query.is_empty() {
                concrete = format!("{concrete}?{}", query.join("&"));
            }
            let schema = &operation["requestBody"]["content"]["application/json"]["schema"];
            let body = |seed: &mut usize| {
                *seed += 1;
                (!schema.is_null()).then(|| walk_body(document, schema, *seed))
            };
            walked += 1;
            let router = if operation["x-permguard-endpoint"]["category"] == "peer"
                && operation["x-permguard-endpoint"]["credential"] == "access token"
            {
                &peer
            } else {
                &router
            };
            let nobody =
                walk_rest(router, &method, &concrete, body(&mut seed).as_ref(), None).await;
            let stranger = walk_rest(
                router,
                &method,
                &concrete,
                body(&mut seed).as_ref(),
                Some(STRANGER),
            )
            .await;
            let admin = walk_rest(
                router,
                &method,
                &concrete,
                body(&mut seed).as_ref(),
                Some(ADMIN),
            )
            .await;
            if let Some(kind) = open(&route) {
                offences.extend(open_offence(
                    &route,
                    kind,
                    [&nobody, &stranger, &admin],
                    [401, 403],
                ));
                continue;
            }
            if nobody.0 != 401 || !nobody.1.contains("Mutual-TLS") {
                offences.push(format!(
                    "{route}: nobody answered {nobody:?}, not 401 with a challenge"
                ));
            }
            if stranger.0 != 403 {
                offences.push(format!(
                    "{route}: a stranger answered {stranger:?}, not 403"
                ));
            }
            let outside = OUTSIDE_THE_ADMINISTRATOR
                .iter()
                .any(|(outside, _)| *outside == route);
            if admin.0 == 401 || (admin.0 == 403 && !outside) {
                offences.push(format!("{route}: the administrator answered {admin:?}"));
            }
        }
    }
    assert!(walked >= 50, "{walked} REST routes walked");

    let protos = PROTOS.map(|(package, path)| {
        let proto = std::fs::read_to_string(root.join(path)).expect("the proto reads");
        (package, proto)
    });
    // The messages' scalar fields, `type name = number;`, by message.
    let mut messages: std::collections::HashMap<String, Vec<(String, String, u32)>> =
        std::collections::HashMap::new();
    let mut current = None;
    for line in protos
        .iter()
        .flat_map(|(_, proto)| proto.lines())
        .map(str::trim)
    {
        if let Some(name) = line.strip_prefix("message ") {
            current = Some(name.trim_end_matches('{').trim().to_owned());
            continue;
        }
        let words: Vec<&str> = line.trim_end_matches(';').split_whitespace().collect();
        let field = match words.as_slice() {
            ["optional" | "repeated", kind, name, "=", number] | [kind, name, "=", number] => {
                number.parse().ok().map(|number| (*kind, *name, number))
            }
            _ => None,
        };
        if let (Some(message), Some((kind, name, number))) = (&current, field) {
            messages.entry(message.clone()).or_default().push((
                kind.to_owned(),
                name.to_owned(),
                number,
            ));
        }
    }
    let mut rpcs = 0;
    for (package, proto) in &protos {
        let mut service = String::new();
        for line in proto.lines().map(str::trim) {
            if let Some(name) = line.strip_prefix("service ") {
                service = name.trim_end_matches('{').trim().to_owned();
                continue;
            }
            let Some(rest) = line.strip_prefix("rpc ") else {
                continue;
            };
            let method = rest.split('(').next().expect("a method").trim();
            let input = rest
                .split('(')
                .nth(1)
                .and_then(|input| input.split(')').next())
                .expect("an input")
                .trim_start_matches("stream ")
                .trim();
            let message = walk_message(messages.get(input).map_or(&[][..], Vec::as_slice));
            let rpc = format!("{package}.{service}/{method}");
            rpcs += 1;
            let router = if PEER_API_SERVICES.contains(&service.as_str()) {
                &peer
            } else {
                &router
            };
            let nobody = walk_grpc(router, &rpc, &message, None).await;
            let stranger = walk_grpc(router, &rpc, &message, Some(STRANGER)).await;
            let admin = walk_grpc(router, &rpc, &message, Some(ADMIN)).await;
            if let Some(kind) = open(&rpc) {
                offences.extend(open_offence(
                    &rpc,
                    kind,
                    [&nobody, &stranger, &admin],
                    [16, 7],
                ));
                continue;
            }
            // UNAUTHENTICATED is 16, PERMISSION_DENIED 7.
            if nobody.0 != 16 {
                offences.push(format!(
                    "{rpc}: nobody answered {nobody:?}, not UNAUTHENTICATED"
                ));
            }
            if stranger.0 != 7 {
                offences.push(format!(
                    "{rpc}: a stranger answered {stranger:?}, not PERMISSION_DENIED"
                ));
            }
            let outside = OUTSIDE_THE_ADMINISTRATOR
                .iter()
                .any(|(outside, _)| *outside == rpc);
            if admin.0 == 16 || (admin.0 == 7 && !outside) {
                offences.push(format!("{rpc}: the administrator answered {admin:?}"));
            }
        }
    }
    assert!(rpcs >= 48, "{rpcs} gRPC methods walked");
    assert!(offences.is_empty(), "{}", offences.join("\n"));
}

/// `Bearer token:<principal>` is an access token's bearer acting as `<principal>`, its token
/// holding `lifecycle.read` on the Host; any other bearer is [`Bearers`]'.
struct TokenBearers;

impl Authenticator for TokenBearers {
    fn authenticate(
        &self,
        presented: &permguard_core::authz::Presented<'_>,
    ) -> Result<Actor, AccessDenial> {
        let bearer = presented.bearer;
        // `token:<principal>|<the token's own bytes>`: what follows the bar stands for the token,
        // which no record may carry.
        match bearer
            .and_then(|bearer| bearer.strip_prefix("token:"))
            .and_then(|rest| rest.split_once('|'))
        {
            Some((name, _token)) => Ok(Actor::Authenticated(ActorContext::of_token(
                Principal::of_subject(
                    "https://authority.test",
                    &format!(
                        "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/{}",
                        name.strip_prefix("sa:").unwrap_or(name)
                    ),
                )
                .expect("a principal"),
                permguard_core::authz::TokenGrant {
                    tenant: None,
                    expires_at: u64::MAX,
                    degraded: false,
                    audience: "permguard://cluster.local/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf".to_owned(),
                    confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                    details: vec![permguard_core::authz::AuthorizationDetail {
                        actions: std::iter::once(operations::LIFECYCLE_READ.to_owned()).collect(),
                        selector: permguard_core::authz::Selector::parse("host").expect("host"),
                    }],
                    jti: "0198f2aa-0000-7000-8000-00000000abcd".to_owned(),
                    list_uri: "https://authority.example/authority/v1/status-lists/l".to_owned(),
                    list_iat: 1,
                    list_digest: [0; 32],
                    list_index: 0,
                },
            ))),
            None => Bearers.authenticate(presented),
        }
    }
}

/// WP-12.4: an Operations API call an access token allowed is recorded in the `access` trail with
/// the token's `jti`, never the token, so an administration through a token is traced to the
/// issuance the Authority Plane recorded.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_a_token_allowed_names_its_jti_in_the_access_trail() {
    const OPERATOR: &str = "sa:operator";
    let router = routes(
        facade("token-access"),
        Disclosure::Minimal,
        permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
    )
    .into_router()
    .layer(ActorLayer::new(Arc::new(TokenBearers)));
    const TOKEN_BYTES: &str = "eyJTHEACCESSTOKENITSELF";
    let token_bearer = format!("token:{OPERATOR}|{TOKEN_BYTES}");
    assert_eq!(
        walk_rest(&router, "GET", "/host/v1/status", None, Some(&token_bearer))
            .await
            .0,
        200,
        "the token allows it"
    );
    let mut found = None;
    for _ in 0..100 {
        let response = router
            .clone()
            .oneshot(
                Request::get("/host/v1/audit/access/records?resource=host")
                    .header("authorization", format!("Bearer {ADMIN}"))
                    .body(axum::body::Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("reads")
            .to_bytes();
        let page: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        found = page["records"].as_array().and_then(|records| {
            records
                .iter()
                .find(|record| record.to_string().contains("host.authz.token"))
                .cloned()
        });
        if found.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let found = found.expect("the access trail names the token");
    let bytes = receipt_bytes(found["record"].as_str().expect("the record's bytes"));
    let record = String::from_utf8_lossy(&bytes);
    assert!(
        record.contains("0198f2aa-0000-7000-8000-00000000abcd"),
        "{found}"
    );
    assert!(record.contains(operations::LIFECYCLE_READ), "{found}");
    assert!(!record.contains(TOKEN_BYTES), "never the token: {found}");
}

/// Management APIs, Retry: every Operations API mutation takes its idempotency key as the
/// `Idempotency-Key` header, mapped to the `idempotency_key` of its gRPC message, and no body
/// carries one.
#[test]
fn every_rest_mutation_takes_its_idempotency_key_as_a_header() {
    let root = permguard_conformance::contracts::root().join("openapi");
    let documents = DOCUMENTS.map(|name| -> Value {
        serde_json::from_slice(&std::fs::read(root.join(name)).expect("the document reads"))
            .expect("the document is JSON")
    });
    let mut offences = Vec::new();
    let mut walked = 0;
    for (_, path, operations) in operations_of(&documents) {
        for (method, operation) in operations.as_object().expect("operations") {
            let Some(rpc) = operation["x-grpc-rpc"].as_str() else {
                continue;
            };
            if method == "get" || rpc.ends_with("/Hello") || rpc.ends_with("/Prove") {
                continue;
            }
            let keyed = operation["parameters"]
                .as_array()
                .is_some_and(|parameters| {
                    parameters.iter().any(|parameter| {
                        parameter["name"] == "Idempotency-Key"
                            && parameter["in"] == "header"
                            && parameter["x-grpc-field"] == "idempotency_key"
                    })
                });
            if keyed {
                walked += 1;
            } else if operation["parameters"].to_string().contains("request_id") {
                offences.push(format!("{method} {path}: a request id beside its key"));
            }
        }
    }
    for (name, schema) in documents.iter().flat_map(|document| {
        document["components"]["schemas"]
            .as_object()
            .expect("schemas")
    }) {
        if schema["properties"]["request_id"].is_object()
            || schema["properties"]["idempotency_key"].is_object()
        {
            offences.push(format!("{name}: a key in the body"));
        }
    }
    assert!(walked >= 20, "{walked} mutations keyed");
    assert!(offences.is_empty(), "{}", offences.join("\n"));
}

/// BUG-0167: an Operations API read refuses an unknown, a repeated, an empty or a valueless
/// parameter as `invalid_argument`, to a caller holding its grant only; nobody and strangers are
/// refused as the route refuses them, before anything of the query is read.
#[tokio::test]
async fn a_malformed_query_is_invalid_to_the_admitted_and_denied_to_everyone_else() {
    let router = routes(
        facade("malformed-query"),
        Disclosure::Minimal,
        permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
    )
    .into_router()
    .layer(ActorLayer::new(Arc::new(Bearers)));
    let ask = |path: String, who: Option<&'static str>| {
        let router = router.clone();
        async move {
            let mut request = Request::builder().method("GET").uri(&path);
            if let Some(who) = who {
                request = request.header("authorization", format!("Bearer {who}"));
            }
            let response = router
                .oneshot(request.body(axum::body::Body::empty()).expect("a request"))
                .await
                .expect("answered");
            let status = response.status().as_u16();
            let bytes = response
                .into_body()
                .collect()
                .await
                .expect("reads")
                .to_bytes();
            let answer: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, answer)
        }
    };
    let mut offences = Vec::new();
    for path in [
        "/host/v1/audit/security/records?resource=host&limt=1",
        "/host/v1/audit/security/records?resource=host&limit=1&limit=50",
        "/host/v1/audit/security/records?resource=host&cursor=",
        "/host/v1/audit/security/checkpoints?resource=host&period=",
        "/host/v1/audit/security/export?resource=host&frontier",
        "/host/v1/streams/data/decisions/frontier?resource=host&unknown=1",
        "/host/v1/members?status=",
        "/host/v1/plans?status=pending&status=ready",
    ] {
        let (status, answer) = ask(path.to_owned(), Some(ADMIN)).await;
        if status != 400 || answer["code"] != "invalid_argument" {
            offences.push(format!("{path} as the administrator: {status} {answer}"));
        }
        let (status, _) = ask(path.to_owned(), None).await;
        if status != 401 {
            offences.push(format!("{path} as nobody: {status}"));
        }
        let (status, _) = ask(path.to_owned(), Some(STRANGER)).await;
        if status != 403 {
            offences.push(format!("{path} as a stranger: {status}"));
        }
    }
    // `keys.read` on the Host is public in this facade: anyone is admitted, and told.
    let (status, answer) = ask(
        "/host/v1/keys/bundle?resource=host&resource=host".to_owned(),
        None,
    )
    .await;
    if status != 400 || answer["code"] != "invalid_argument" {
        offences.push(format!("/host/v1/keys/bundle as nobody: {status} {answer}"));
    }
    // Absent parameters keep their meaning.
    let (status, answer) = ask("/host/v1/members".to_owned(), Some(ADMIN)).await;
    if status != 200 {
        offences.push(format!(
            "/host/v1/members as the administrator: {status} {answer}"
        ));
    }
    assert!(offences.is_empty(), "{}", offences.join("\n"));
}

/// One gRPC call of `method` on the Host's identity service, through `router`, with an empty
/// message: the `grpc-status` it answers.
async fn grpc_status(router: axum::Router, method: &str) -> Option<String> {
    let service = permguard_core::domains::grpc::HOST_IDENTITY_SERVICE;
    grpc_status_at(router, &format!("/{service}/{method}")).await
}

/// The Host's two APIs (`req1-iam-community.md` APIs): the PeerChannel, on which membership
/// requests, joins, key registration, task sessions and audit shipping run, is the Peer API's and
/// `UNIMPLEMENTED` on the Operations API; the Peer API serves nothing an operator asks.
#[tokio::test]
async fn the_peer_channel_is_the_peer_apis_and_the_operations_are_not() {
    let unimplemented = Some("12".to_owned());
    let api = facade("two-apis");
    let operations = || {
        routes(
            Arc::clone(&api),
            Disclosure::Minimal,
            permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
        )
        .into_router()
        .layer(ActorLayer::new(Arc::new(permguard_core::authz::NoRules)))
    };
    let peer = || {
        peer_routes(
            Arc::clone(&api),
            Disclosure::Minimal,
            permguard_host::blocking::for_tests(permguard_host::blocking::Store::PeerApi),
        )
        .into_router()
        .layer(ActorLayer::new(Arc::new(permguard_core::authz::NoRules)))
    };
    let channel = &host_api::peer::channel_path();
    assert_eq!(grpc_status_at(operations(), channel).await, unimplemented);
    for method in ["RotateIdentity", "ListRingBindings", "ListCredentials"] {
        assert_eq!(grpc_status(peer(), method).await, unimplemented, "{method}");
        assert_ne!(
            grpc_status(operations(), method).await,
            unimplemented,
            "{method} is the Operations API's"
        );
    }
    // The Host identity's document is read on both: a peer reads whom the channel proves.
    assert_ne!(grpc_status(peer(), "GetIdentity").await, unimplemented);
    // The PeerChannel answers on the Peer API: its handshake asks a peer session of it.
    assert_ne!(grpc_status_at(peer(), channel).await, unimplemented);
    // Where the service of the Host's identity had it, up to 0.4.4, there is none: a member of that
    // release asks it there.
    assert_eq!(grpc_status(peer(), "PeerChannel").await, unimplemented);
    let rest = peer()
        .oneshot(
            Request::builder()
                .uri("/host/v1/status")
                .body(axum::body::Body::empty())
                .expect("a request"),
        )
        .await
        .expect("answered");
    assert_eq!(rest.status(), StatusCode::NOT_FOUND, "no operator route");
}

/// One gRPC call of `path` through `router`, with an empty message: the `grpc-status` it answers.
async fn grpc_status_at(router: axum::Router, path: &str) -> Option<String> {
    grpc_status_as(router, path, None).await
}

/// [`grpc_status_at`], asked by `bearer` when one is given.
async fn grpc_status_as(router: axum::Router, path: &str, bearer: Option<&str>) -> Option<String> {
    let mut builder = Request::builder().method("POST").uri(path);
    if let Some(bearer) = bearer {
        builder = builder.header("authorization", format!("Bearer {bearer}"));
    }
    let request = builder
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(axum::body::Body::from(vec![0u8, 0, 0, 0, 0]))
        .expect("a request");
    let response = router.oneshot(request).await.expect("answered");
    if let Some(status) = response.headers().get("grpc-status") {
        return status.to_str().ok().map(str::to_owned);
    }
    let collected = response.into_body().collect().await.expect("the body");
    collected
        .trailers()
        .and_then(|trailers| trailers.get("grpc-status"))
        .and_then(|status| status.to_str().ok())
        .map(str::to_owned)
}

/// SEC-047 (`req1-iam-community.md` APIs, Key registration): Key registration at a Control Plane
/// of this Host is served on the Peer API alone, over REST and gRPC, and only to a caller with a
/// token; the Operations API serves none of it.
#[tokio::test]
async fn sec_047_key_registration_is_served_on_the_peer_api_alone_to_a_caller_with_a_token() {
    let api = facade("registrations");
    let operations = || {
        routes(
            Arc::clone(&api),
            Disclosure::Minimal,
            permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
        )
        .into_router()
        .layer(ActorLayer::new(Arc::new(permguard_core::authz::NoRules)))
    };
    let peer = || {
        peer_routes(
            Arc::clone(&api),
            Disclosure::Minimal,
            permguard_host::blocking::for_tests(permguard_host::blocking::Store::PeerApi),
        )
        .into_router()
        .layer(ActorLayer::new(Arc::new(permguard_core::authz::NoRules)))
    };
    for method in ["Challenge", "Enroll", "Register"] {
        let path = format!("/permguard.host.v1.RegistrationService/{method}");
        assert_eq!(
            grpc_status_at(operations(), &path).await.as_deref(),
            Some("12"),
            "{method} is no operator's"
        );
        // UNAUTHENTICATED: served, to no caller without a token.
        assert_eq!(
            grpc_status_at(peer(), &path).await.as_deref(),
            Some("16"),
            "{method}"
        );
    }
    for (route, body) in [
        ("/host/v1/registrations/challenge", "{}"),
        ("/host/v1/registrations/enroll", r#"{"enrollment":"AA"}"#),
        (
            "/host/v1/registrations/register",
            r#"{"registration":"AA"}"#,
        ),
    ] {
        let request = |router: axum::Router| async move {
            router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(route)
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(body))
                        .expect("a request"),
                )
                .await
                .expect("answered")
                .status()
        };
        assert_eq!(
            request(operations()).await,
            StatusCode::NOT_FOUND,
            "{route}"
        );
        assert_eq!(request(peer()).await, StatusCode::UNAUTHORIZED, "{route}");
    }
}

/// SEC-047 (`req1-iam-community.md` APIs; Audit Plane; Inventory Plane): `audit.ship` and
/// `inventory.report` to the Audit and Inventory Plane of this Host are served on the Peer API
/// alone, over REST and gRPC, and only to a caller with a token; the Operations API serves none of
/// it.
#[tokio::test]
async fn sec_047_shipping_and_reports_are_served_on_the_peer_api_alone_to_a_caller_with_a_token() {
    let api = facade("shared-planes");
    let operations = || {
        routes(
            Arc::clone(&api),
            Disclosure::Minimal,
            permguard_host::blocking::for_tests(permguard_host::blocking::Store::OperationsApi),
        )
        .into_router()
        .layer(ActorLayer::new(Arc::new(permguard_core::authz::NoRules)))
    };
    let peer = || {
        peer_routes(
            Arc::clone(&api),
            Disclosure::Minimal,
            permguard_host::blocking::for_tests(permguard_host::blocking::Store::PeerApi),
        )
        .into_router()
        .layer(ActorLayer::new(Arc::new(permguard_core::authz::NoRules)))
    };
    for method in ["Ship", "ShipHeartbeat", "Report", "ReportHeartbeat"] {
        let path = format!("/permguard.host.v1.SharedPlaneService/{method}");
        assert_eq!(
            grpc_status_at(operations(), &path).await.as_deref(),
            Some("12"),
            "{method} is no operator's"
        );
        // UNAUTHENTICATED: served, to no caller without a token.
        assert_eq!(
            grpc_status_at(peer(), &path).await.as_deref(),
            Some("16"),
            "{method}"
        );
    }
    for (route, body) in [
        ("/host/v1/audit-ship", r#"{"batch":"AA"}"#),
        ("/host/v1/audit-ship/heartbeat", r#"{"heartbeat":"AA"}"#),
        ("/host/v1/inventory-report", r#"{"report":"AA"}"#),
        (
            "/host/v1/inventory-report/heartbeat",
            r#"{"heartbeat":"AA"}"#,
        ),
    ] {
        let request = |router: axum::Router| async move {
            router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(route)
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(body))
                        .expect("a request"),
                )
                .await
                .expect("answered")
                .status()
        };
        assert_eq!(
            request(operations()).await,
            StatusCode::NOT_FOUND,
            "{route}"
        );
        assert_eq!(request(peer()).await, StatusCode::UNAUTHORIZED, "{route}");
    }
}

/// The configuration of a Host whose Peer API binds a free loopback port, on `root`.
fn peer_config(root: &std::path::Path) -> Config {
    Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(vec![
            (
                SETTING_WORKING_DIR.to_owned(),
                root.to_string_lossy().into_owned(),
            ),
            (
                permguard_core::config::SETTING_PEER_ADDR.to_owned(),
                // `peer.addr` names a port: one free and reserved for this test.
                format!(
                    "127.0.0.1:{}",
                    permguard_conformance::ports::free_port().expect("a free loopback port")
                ),
            ),
        ]),
    )
    .expect("the config builds")
}

/// A space the Peer API serves, by a certificate of `names` written on `root` as `stem`.
fn peer_space(
    root: &std::path::Path,
    names: Vec<String>,
    stem: &str,
) -> permguard_host::credential::PeerApiSpaces {
    use permguard_host::credential::{KeyAt, PeerApiSpaces, Source, SpaceCredential};

    let billing = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
    let mut params = rcgen::CertificateParams::new(names).expect("params");
    params.subject_alt_names.push(rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(billing).expect("a URI"),
    ));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let certificate = root.join(format!("{stem}.pem"));
    let key_path = root.join(format!("{stem}.key"));
    std::fs::write(
        &certificate,
        params.self_signed(&key).expect("signed").pem(),
    )
    .expect("written");
    std::fs::write(&key_path, key.serialize_pem()).expect("written");
    PeerApiSpaces(vec![SpaceCredential {
        space: Some(permguard_host_core::ids::PlaneId::from_bytes([3; 16])),
        identifier: permguard_core::identifier::PermguardId::parse(billing).expect("parsed"),
        source: Source::Files {
            certificate,
            chain: None,
            key: KeyAt::File(key_path),
        },
    }])
}

/// D-040: a Host no Plane brought a part to still serves its own API, on both its listeners.
#[tokio::test]
async fn a_host_of_no_part_starts_both_its_listeners() {
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let identity = ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>");

    let root = scratch("no-part-operations");
    let config = listener_config(&root, "127.0.0.1:0", true);
    permguard_std::provision::prepare(&config, &[]).expect("the material is generated");
    let (api, _, _) = host_with("no-part-operations-facade", Parts::NONE);
    let context = ServerContext::new(identity, &config, &storage, &audit).with_host_handles(api);
    let operations = OperationsApiService::new();
    operations
        .start(&context)
        .await
        .expect("the Operations API binds");
    let authority = root.join("tls/ca.pem");
    let bound = operations.bound().expect("listening");
    let answered = speak_tls(
        bound,
        &authority,
        "GET /host/v1/keys/host.operations HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(answered.starts_with("HTTP/1.1 200"), "{answered}");
    operations.stop(&context).await.expect("stops");

    let root = scratch("no-part-peer");
    let config = peer_config(&root);
    let (api, _, _) = host_with("no-part-peer-facade", Parts::NONE);
    let context = ServerContext::new(identity, &config, &storage, &audit)
        .with_host_handles(api)
        .with_extension(Arc::new(peer_space(
            &root,
            vec!["cp.billing.acme.internal".to_owned()],
            "billing",
        )));
    let peer = host_api::PeerApiService::new();
    peer.start(&context).await.expect("the Peer API binds");
    assert!(peer.bound().is_some(), "listening");
    peer.stop(&context).await.expect("stops");
}

/// D-040: the Host's API is served whatever parts its Planes brought. Without the memberships their
/// routes, their services and the PeerChannel are not there, to the administrator either; without
/// the reads of the streams those are `unavailable`, which is what a Host of no stream answers.
#[tokio::test]
async fn the_host_api_serves_what_the_parts_of_the_host_bring() {
    let served_as_the_listeners_do = |routes: Routes, surface: &str, api: &Arc<HostApi>| {
        let stated =
            permguard_server::plane::admission::Stated::of_the_host(Vec::new()).expect("stated");
        let admission = Arc::clone(api.authorization());
        permguard_server::plane::admission::admitted(routes, surface, &stated, admission)
            .expect("the contracts state every route")
            .layer(ActorLayer::new(Arc::new(Bearers)))
    };
    let unimplemented = Some("12");

    for (memberships, streams) in [(false, false), (true, false), (false, true), (true, true)] {
        let parts = Parts {
            memberships,
            streams,
        };
        let (api, members, _) = host_with(&format!("parts-{memberships}-{streams}"), parts);
        let operations = served_as_the_listeners_do(
            host_api::routes(&served(&api, Store::OperationsApi), members.clone()),
            "Operations API",
            &api,
        );
        let peer = served_as_the_listeners_do(
            host_api::peer_routes(&served(&api, Store::PeerApi), members),
            "Peer API",
            &api,
        );
        let get = |router: &axum::Router, path: &'static str| {
            let asked = router.clone().oneshot(
                Request::builder()
                    .uri(path)
                    .header("authorization", format!("Bearer {ADMIN}"))
                    .body(axum::body::Body::empty())
                    .expect("a request"),
            );
            async move { asked.await.expect("answered").status() }
        };
        let when =
            |there: bool, otherwise: StatusCode| if there { StatusCode::OK } else { otherwise };

        // The Operations API over REST.
        for (path, expected) in [
            ("/host/v1/status", StatusCode::OK),
            ("/host/v1/identity", StatusCode::OK),
            ("/host/v1/keys/host.operations", StatusCode::OK),
            (
                "/host/v1/audit/operations/records?resource=host",
                StatusCode::OK,
            ),
            ("/host/v1/plans", StatusCode::OK),
            ("/host/v1/members", when(memberships, StatusCode::NOT_FOUND)),
            (
                "/host/v1/streams",
                when(streams, StatusCode::SERVICE_UNAVAILABLE),
            ),
        ] {
            assert_eq!(get(&operations, path).await, expected, "{path}, {parts:?}");
        }
        // And over gRPC.
        for (method, expected) in [
            ("host.v1.OperationsService/GetStatus", Some("0")),
            ("host.v1.IdentityService/GetIdentity", Some("0")),
            (
                "membership.v1.MembershipService/ListMembers",
                if memberships {
                    Some("0")
                } else {
                    unimplemented
                },
            ),
            (
                "stream.v1.StreamService/ListStreams",
                if streams { Some("0") } else { Some("14") },
            ),
            // The Peer API's, whatever the Host has.
            (
                "membership.v1.PeerSessionService/PeerChannel",
                unimplemented,
            ),
        ] {
            let path = format!("/permguard.{method}");
            let answered = grpc_status_as(operations.clone(), &path, Some(ADMIN)).await;
            assert_eq!(answered.as_deref(), expected, "{method}, {parts:?}");
        }
        let grants = grpc_status_as(
            operations.clone(),
            "/permguard.membership.v1.GrantService/ListGrants",
            Some(ADMIN),
        )
        .await;
        assert_eq!(
            grants.as_deref() == unimplemented,
            !memberships,
            "{parts:?}"
        );

        // The Peer API: the Host's identity always, and the PeerChannel of its memberships.
        assert_eq!(
            get(&peer, "/host/v1/identity").await,
            StatusCode::OK,
            "{parts:?}"
        );
        assert_eq!(
            grpc_status_as(
                peer.clone(),
                "/permguard.host.v1.IdentityService/GetIdentity",
                Some(ADMIN)
            )
            .await
            .as_deref(),
            Some("0"),
            "{parts:?}"
        );
        let channel = grpc_status_as(
            peer.clone(),
            "/permguard.membership.v1.PeerSessionService/PeerChannel",
            None,
        )
        .await;
        assert_eq!(
            channel.as_deref() == unimplemented,
            !memberships,
            "{parts:?}"
        );
    }
}

/// D-040: without the memberships no operation of theirs is there, whichever it is: what the Host's
/// API serves only with them is every route below their resources and the services of their gRPC package, and
/// each of those is answered as one that does not exist, to the administrator.
#[tokio::test]
async fn a_host_without_the_memberships_serves_no_operation_of_theirs() {
    use permguard_server::plane::routes::Served;

    let served_with = |memberships: bool| {
        let parts = Parts {
            memberships,
            streams: true,
        };
        let (api, members, _) = host_with(&format!("memberships-{memberships}"), parts);
        host_api::routes(&served(&api, Store::OperationsApi), members)
    };
    let of_theirs = |served: &Served| match served {
        Served::Route(_, path) => path
            .strip_prefix("/host/v1/")
            .and_then(|rest| rest.split('/').next())
            .is_some_and(|resource| {
                ["members", "memberships", "imports", "tasks", "sessions"].contains(&resource)
            }),
        Served::Service(name) => name.starts_with("permguard.membership.v1."),
    };
    let (with, without) = (served_with(true), served_with(false));
    let left: Vec<&Served> = without
        .served()
        .iter()
        .filter(|one| of_theirs(one))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    let theirs: Vec<&Served> = with
        .served()
        .iter()
        .filter(|one| !without.served().contains(one))
        .collect();
    assert!(theirs.iter().all(|one| of_theirs(one)), "{theirs:?}");

    let router = without
        .into_router()
        .layer(ActorLayer::new(Arc::new(Bearers)));
    let mut operations = 0;
    let mut services = Vec::new();
    for served in theirs {
        let (method, path) = match served {
            Served::Route(method, path) => (method, path),
            Served::Service(name) => {
                services.push(*name);
                continue;
            }
        };
        let named: Vec<&str> = path
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') {
                    "one"
                } else {
                    segment
                }
            })
            .collect();
        let request = Request::builder()
            .method(method.clone())
            .uri(named.join("/"))
            .header("authorization", format!("Bearer {ADMIN}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{}"))
            .expect("a request");
        let answered = router.clone().oneshot(request).await.expect("answered");
        assert_eq!(answered.status(), StatusCode::NOT_FOUND, "{method} {path}");
        operations += 1;
    }
    assert_eq!(operations, 27, "the routes of the memberships");

    services.sort_unstable();
    assert_eq!(
        services,
        [
            "permguard.membership.v1.GrantService",
            "permguard.membership.v1.MembershipService",
            "permguard.membership.v1.PeerSessionService"
        ]
    );
    let contract =
        include_str!("../../../contracts/proto/permguard/membership/v1/membership.proto");
    for service in services {
        let name = service.rsplit('.').next().expect("its name");
        let (_, stated) = contract
            .split_once(&format!("service {name} {{"))
            .expect("the contract states it");
        let (stated, _) = stated.split_once("\n}").expect("its end");
        let methods: Vec<&str> = stated
            .lines()
            .filter_map(|line| line.trim().strip_prefix("rpc ")?.split('(').next())
            .collect();
        assert!(!methods.is_empty(), "{service}");
        for method in methods {
            let path = format!("/{service}/{method}");
            let answered = grpc_status_as(router.clone(), &path, Some(ADMIN)).await;
            assert_eq!(answered.as_deref(), Some("12"), "{path}");
        }
    }
}

/// The Peer API listener: none without `peer.addr`; with it, refused at start when no Control,
/// Audit or Inventory Plane of the Host serves there, or when a space's certificate names no DNS
/// name, since a caller picks a space's credential by its server name.
#[tokio::test]
async fn the_peer_api_binds_peer_addr_and_serves_the_spaces_that_coordinate() {
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let identity = ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>");
    let idle = Config::default();
    let context = ServerContext::new(identity, &idle, &storage, &audit);
    host_api::PeerApiService::new()
        .start(&context)
        .await
        .expect("no address, no Peer API");

    let root = scratch("peer-api");
    let config = peer_config(&root);
    let context = holding(
        ServerContext::new(identity, &config, &storage, &audit),
        facade("peer-api-facade"),
    );
    let refused = host_api::PeerApiService::new()
        .start(&context)
        .await
        .expect_err("no space to serve");
    assert!(
        format!("{refused:#}").contains("no space serves"),
        "{refused:#}"
    );

    let context = holding(
        ServerContext::new(identity, &config, &storage, &audit),
        facade("peer-api-nameless"),
    )
    .with_extension(Arc::new(peer_space(&root, Vec::new(), "nameless")));
    let refused = host_api::PeerApiService::new()
        .start(&context)
        .await
        .expect_err("no DNS name");
    assert!(
        format!("{refused:#}").contains("names no DNS name"),
        "{refused:#}"
    );

    let context = holding(
        ServerContext::new(identity, &config, &storage, &audit),
        facade("peer-api-served"),
    )
    .with_extension(Arc::new(peer_space(
        &root,
        vec!["cp.billing.acme.internal".to_owned()],
        "billing",
    )));
    let service = host_api::PeerApiService::new();
    service.start(&context).await.expect("the Peer API binds");
    assert!(service.bound().is_some(), "listening");
    service.stop(&context).await.expect("stops");
}

/// What the log says, kept for a test to read.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("the log is kept")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Each of the Host's two APIs records a refusal under the name of its own listener, over REST and
/// over gRPC: an operator looks for it where it was answered.
#[tokio::test]
async fn each_api_records_a_refusal_under_its_own_name() {
    let api = facade("refusals-by-name");
    let pool = || permguard_host::blocking::for_tests(permguard_host::blocking::Store::PeerApi);
    for (routes, component) in [
        (
            routes(Arc::clone(&api), Disclosure::Full, pool()),
            "operations-api",
        ),
        (
            peer_routes(Arc::clone(&api), Disclosure::Full, pool()),
            "peer-api",
        ),
    ] {
        let router = routes
            .into_router()
            .layer(ActorLayer::new(Arc::new(Bearers)));
        for grpc in [false, true] {
            let captured = Captured::default();
            let writer = captured.clone();
            let _logging = tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::DEBUG)
                    .with_writer(move || writer.clone())
                    .with_ansi(false)
                    .finish(),
            );
            // A second dispatcher keeps tracing asking this one, whatever a sibling test cached.
            let _beside = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
            if grpc {
                let asked = "/permguard.host.v1.IdentityService/GetIdentity";
                let answered = grpc_status_as(router.clone(), asked, None).await;
                assert_eq!(answered.as_deref(), Some("16"), "{component}");
            } else {
                let asked = Request::builder()
                    .uri("/host/v1/identity")
                    .body(axum::body::Body::empty())
                    .expect("a request");
                let answered = router.clone().oneshot(asked).await.expect("answered");
                assert_eq!(answered.status(), StatusCode::UNAUTHORIZED, "{component}");
            }
            let said = String::from_utf8(captured.0.lock().expect("the log is kept").clone())
                .expect("the log is text");
            assert!(
                said.contains(&format!("component=\"{component}\"")),
                "gRPC {grpc}, {component}: {said}"
            );
        }
    }
}

/// req5 P8: the Operations API's blocking calls run in the Operations API's store pool. Behind a store
/// call that holds the pool's one slot, a backup listing is refused at once, `overloaded` (503),
/// and never queued, while the runtime keeps answering; once the slot is back it is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_full_host_api_pool_sheds_a_blocking_call_at_once() {
    let pool = permguard_host::blocking::Blocking::store(
        permguard_host::blocking::Store::OperationsApi,
        1,
        permguard_core::Metrics::none(),
    );
    let router = routes(facade("host-api-pool"), Disclosure::Minimal, pool.clone())
        .into_router()
        .layer(ActorLayer::new(Arc::new(Bearers)));
    let ask = || {
        let router = router.clone();
        async move {
            let request = Request::builder()
                .method("GET")
                .uri("/host/v1/backups")
                .header("authorization", format!("Bearer {ADMIN}"))
                .body(axum::body::Body::empty())
                .expect("a request");
            let response = router.oneshot(request).await.expect("answered");
            let status = response.status().as_u16();
            let bytes = response
                .into_body()
                .collect()
                .await
                .expect("reads")
                .to_bytes();
            (
                status,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        }
    };

    // A store call that does not answer holds the pool's one slot.
    let (release, held) = std::sync::mpsc::channel::<()>();
    let occupying = {
        let pool = pool.clone();
        tokio::spawn(async move {
            pool.run(&[], move || {
                held.recv().ok();
            })
            .await
        })
    };
    for _ in 0..200 {
        if pool.in_flight() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(pool.in_flight(), 1, "the slow call holds the pool");

    let started = std::time::Instant::now();
    let (status, answer) = tokio::time::timeout(std::time::Duration::from_secs(5), ask())
        .await
        .expect("answered while the store call blocks: the worker is free");
    assert_eq!(status, 503, "{answer}");
    assert_eq!(answer["code"], permguard_core::codes::common::UNAVAILABLE);
    assert_eq!(answer["message"], permguard_core::limits::OVERLOADED);
    assert!(started.elapsed() < std::time::Duration::from_secs(1));

    drop(release);
    occupying.await.expect("joins").expect("it ran");
    let (status, answer) = ask().await;
    assert_ne!(status, 503, "served once the slot is back: {answer}");
    assert!(status < 500, "{status}: {answer}");
}

/// req5 P8: behind a slow disk, every flush of the volume taking a second and a half, grant
/// creations of the Operations API, as many at once as its store pool holds and more than the
/// runtime's workers, hold threads of the pool and never a worker; one more is refused at once,
/// `overloaded` (503), and each held one is answered once its store calls return.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_store_holds_the_operations_api_pool_and_never_the_workers() {
    const SLOW: std::time::Duration = std::time::Duration::from_millis(1500);
    let (api, root) = facade_on("slow-store");
    let pool = permguard_host::blocking::Blocking::store(
        permguard_host::blocking::Store::OperationsApi,
        3,
        permguard_core::Metrics::none(),
    );
    let router = routes(api, Disclosure::Minimal, pool.clone())
        .into_router()
        .layer(ActorLayer::new(Arc::new(Bearers)));
    let _slow = permguard_core::fault::inject(
        &root,
        permguard_core::fault::Fault::SlowFsync { delay: SLOW },
    );
    let next = std::sync::atomic::AtomicUsize::new(0);
    permguard_host::blocking::testing::a_slow_store_holds_the_pool_and_never_the_workers(
        &pool,
        SLOW,
        permguard_core::limits::OVERLOADED,
        || {
            let key = format!(
                "slow-store-{}",
                next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            let router = router.clone();
            async move {
                let (task, _) = Transport::task();
                let request = Request::builder()
                    .method("POST")
                    .uri("/host/v1/members/grants")
                    .header("authorization", format!("Bearer {ADMIN}"))
                    .header("content-type", "application/json")
                    .header("idempotency-key", key)
                    .body(axum::body::Body::from(
                        json!({
                            "prefix": "permguard://cluster.local/global/local-region/platform/data-plane/",
                            "selector": "plane/data/*",
                            "tasks": [task],
                            "approval": "manual",
                            "min_assurance": "production",
                        })
                        .to_string(),
                    ))
                    .expect("a request");
                let response = router.oneshot(request).await.expect("answered");
                let status = response.status().as_u16();
                let body = response
                    .into_body()
                    .collect()
                    .await
                    .expect("reads")
                    .to_bytes()
                    .to_vec();
                (status, body)
            }
        },
    )
    .await;
}
