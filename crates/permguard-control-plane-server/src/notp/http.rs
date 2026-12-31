// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! NOTP's HTTP shape: routes, CBOR bodies, and nothing else.
//!
//! Every body is `application/vnd.permguard.notp.v1+cbor` — the one codec of
//! the whole stack — decoded by the shared message module, so this file
//! cannot disagree with gRPC or with any client about a single byte.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use permguard_core::{ApiError, ErrorClass, Refusal};
use permguard_notp::{
    self, CommitPushRequest, FetchObjectsRequest, NegotiatePullRequest, NegotiatePushRequest,
    UploadObjectsRequest,
};
use permguard_server::plane::routes::{Routes, get, post};

use super::NotpFacade;
use crate::WIRE;

/// The routes the control plane answers about ledger contents.
pub(crate) fn routes(facade: NotpFacade) -> Routes {
    Routes::new()
        .route(
            "/notp/v1/zones/{zone}/ledgers/{ledger}/refs/{*name}",
            get(get_ref),
        )
        .route(
            "/notp/v1/zones/{zone}/ledgers/{ledger}/push/negotiate",
            post(negotiate_push),
        )
        .route(
            "/notp/v1/zones/{zone}/ledgers/{ledger}/objects",
            post(upload),
        )
        .route(
            "/notp/v1/zones/{zone}/ledgers/{ledger}/push/commit",
            post(commit_push),
        )
        .route(
            "/notp/v1/zones/{zone}/ledgers/{ledger}/pull/negotiate",
            post(negotiate_pull),
        )
        .route(
            "/notp/v1/zones/{zone}/ledgers/{ledger}/objects/fetch",
            post(fetch),
        )
        .route("/control-plane/v1/ring-statement", get(ring_statement))
        .route_layer(axum::middleware::from_fn_with_state(
            facade.clone(),
            declared_notp,
        ))
        .with_state(facade)
}

/// Refuses a request body not declared `application/vnd.permguard.notp.v1+cbor`, before the
/// handler reads it.
///
/// A browser sends a `text/plain` POST cross-site without a preflight, carrying the client
/// certificate the listener authenticates with; a body read whatever its declared type would let
/// any page push to a ledger. A request without a body, the ref read, is not affected.
async fn declared_notp(
    State(facade): State<NotpFacade>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if request.method() == axum::http::Method::POST {
        let declared = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|media| {
                media
                    .trim()
                    .eq_ignore_ascii_case(permguard_notp::MEDIA_TYPE)
            });
        if !declared {
            return WIRE.http_error(
                &bad_body(format!(
                    "the body must be declared `Content-Type: {}`",
                    permguard_notp::MEDIA_TYPE
                )),
                facade.disclosure,
            );
        }
    }
    next.run(request).await
}

/// Shapes a CBOR answer, or the taxonomy's refusal.
fn answer(facade: &NotpFacade, outcome: Result<Vec<u8>, Refusal>) -> Response {
    match outcome {
        Ok(body) => cbor_response(StatusCode::OK, body),
        Err(refusal) => WIRE.http_refusal(&refusal, facade.disclosure),
    }
}

fn cbor_response(status: StatusCode, body: Vec<u8>) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static(permguard_notp::MEDIA_TYPE),
        )],
        body,
    )
        .into_response()
}

fn bad_body(detail: impl std::fmt::Display) -> ApiError {
    ApiError::new(
        ErrorClass::Validation,
        permguard_core::codes::notp::BODY_REJECTED,
        format!("the request body is not a valid NOTP message: {detail}"),
    )
}

async fn get_ref(
    State(facade): State<NotpFacade>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    Path((zone, ledger, name)): Path<(String, String, String)>,
) -> Response {
    let outcome = facade
        .pooled(move |facade| async move { facade.get_ref(&actor, &zone, &ledger, &name).await })
        .await
        .and_then(|answered| {
            // The advertised ref rides the same framing as everything else.
            answered.encode().map_err(|error| unencodable(error).into())
        });
    answer(&facade, outcome)
}

/// `GET /control-plane/v1/ring-statement`, open as the key ring (iteration 06, D9): the Host's
/// presentation and the statement of `control.attest`, each the canonical CBOR `GetRingStatement`
/// carries, base64url without padding in a JSON document. Never cached: a rotation is followed
/// on the next read.
///
/// With `?challenge=`, a workspace's first contact (`req1-iam-community.md` Workspace remotes): the
/// same document and `proof`, which binds it to this Control Plane's identifier for that challenge.
async fn ring_statement(
    State(facade): State<NotpFacade>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Response {
    use base64::Engine as _;
    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let presented = match crate::query::parse(query.as_deref(), &["challenge"], &[]) {
        // The ring statement is read from the Host's key registry: in the store pool (req5 P1).
        Ok(query) => {
            let challenge = query.value("challenge");
            let held = facade.clone();
            facade
                .pool
                .run(&[], move || match challenge {
                    Some(challenge) => held
                        .first_contact(&challenge)
                        .map(|(presented, proof)| (presented, Some(proof))),
                    None => held.ring_statement().map(|presented| (presented, None)),
                })
                .await
                .unwrap_or_else(|refused| Err(refused.refusal(permguard_control_plane::COMPONENT)))
        }
        Err(error) => Err(error),
    };
    match presented {
        Ok((presented, proof)) => {
            let mut document = serde_json::json!({
                "presentation": encode(&presented.presentation),
                "statement": encode(&presented.statement),
            });
            if let Some(proof) = proof {
                document["proof"] = proof.into();
            }
            (
                [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                axum::Json(document),
            )
                .into_response()
        }
        Err(error) => WIRE.http_error(&error, facade.disclosure),
    }
}

/// An answer that could not be encoded: a fault of this plane, never of the request.
fn unencodable(error: impl std::fmt::Display) -> permguard_core::ApiError {
    permguard_core::ApiError::new(
        permguard_core::ErrorClass::Internal,
        permguard_core::codes::common::INTERNAL,
        "the answer could not be encoded",
    )
    .with_internal(error.to_string())
}

async fn negotiate_push(
    State(facade): State<NotpFacade>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let outcome = match NegotiatePushRequest::decode(&body) {
        Ok(request) => facade
            .pooled(move |facade| async move {
                facade
                    .negotiate_push(&actor, &zone, &ledger, &request)
                    .await
            })
            .await
            .and_then(|response| response.encode().map_err(|error| unencodable(error).into())),
        Err(error) => Err(bad_body(error).into()),
    };
    answer(&facade, outcome)
}

async fn upload(
    State(facade): State<NotpFacade>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let outcome = match UploadObjectsRequest::decode(&body) {
        Ok(request) => facade
            .pooled(
                move |facade| async move { facade.upload(&actor, &zone, &ledger, &request).await },
            )
            .await
            .and_then(|response| response.encode().map_err(|error| unencodable(error).into())),
        Err(error) => Err(bad_body(error).into()),
    };
    answer(&facade, outcome)
}

async fn commit_push(
    State(facade): State<NotpFacade>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let outcome = match CommitPushRequest::decode(&body) {
        Ok(request) => facade
            .pooled(move |facade| async move {
                facade.commit_push(&actor, &zone, &ledger, &request).await
            })
            .await
            .and_then(|response| response.encode().map_err(|error| unencodable(error).into())),
        Err(error) => Err(bad_body(error).into()),
    };
    answer(&facade, outcome)
}

async fn negotiate_pull(
    State(facade): State<NotpFacade>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let outcome = match NegotiatePullRequest::decode(&body) {
        Ok(request) => facade
            .pooled(move |facade| async move {
                facade
                    .negotiate_pull(&actor, &zone, &ledger, &request)
                    .await
            })
            .await
            .and_then(|response| response.encode().map_err(|error| unencodable(error).into())),
        Err(error) => Err(bad_body(error).into()),
    };
    answer(&facade, outcome)
}

async fn fetch(
    State(facade): State<NotpFacade>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let outcome = match FetchObjectsRequest::decode(&body) {
        Ok(request) => facade
            .pooled(
                move |facade| async move { facade.fetch(&actor, &zone, &ledger, &request).await },
            )
            .await
            .and_then(|response| response.encode().map_err(|error| unencodable(error).into())),
        Err(error) => Err(bad_body(error).into()),
    };
    answer(&facade, outcome)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use axum::Router;
    use permguard_core::identifier::{HostId, LedgerId, ZoneId};

    /// The routes behind the boundary every served surface has (WP-2.4): every request here is
    /// anonymous, and the permissive authorization admits it.
    fn routes(facade: NotpFacade) -> Router {
        super::routes(facade)
            .into_router()
            .layer(permguard_transport::ActorLayer::new(std::sync::Arc::new(
                permguard_core::NoRules,
            )))
    }
    use crate::engine::{
        ANNOTATION_POLICY_ID, ANNOTATION_POLICY_KIND, EngineLimits, MEDIA_TYPE_MANIFEST,
        MEDIA_TYPE_POLICY_CEDAR,
    };
    use axum::body::Body;
    use http::Request as HttpRequest;
    use permguard_control_plane::catalog::Catalog;
    use permguard_control_plane::catalog::files::FileCatalog;
    use permguard_core::Disclosure;
    use permguard_notp::{
        CommitPushResponse, NegotiatePullResponse, NegotiatePushResponse, ObjectClaim,
        UploadObjectsResponse,
    };
    use permguard_objects::digest::Digest;
    use permguard_objects::manifest::{
        KIND_POLICY, Manifest, PROFILE_PDP_V1, Partition, Profile, Requirement, Runtime,
    };
    use permguard_objects::object::{Blob, Commit, Kind, Tree, TreeEntry};
    use permguard_objects::policy_id::derive_policy_id;
    use permguard_objects::semver::Constraint;
    use permguard_std::keys::testing::TestRing;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Duration;
    use tower::util::ServiceExt;

    fn testing_routes() -> (Router, String, String) {
        testing_routes_with(None)
    }

    fn testing_routes_with(recorder: Option<crate::handles::Audit>) -> (Router, String, String) {
        let (facade, zone, ledger) = testing_facade_with(recorder, None);
        (routes(facade), zone, ledger)
    }

    /// The facade every surface of a test shares, with the zone and ledger names it serves.
    fn testing_facade_with(
        recorder: Option<crate::handles::Audit>,
        hints: Option<permguard_host::composition::Hints>,
    ) -> (NotpFacade, String, String) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);

        let root = std::env::temp_dir().join(format!(
            "permguard-notp-http-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);

        let catalog = Arc::new(FileCatalog::new(root.join("zones")));
        let zone = catalog
            .create_zone("delivery", permguard_core::identifier::Tenant::Platform)
            .expect("a zone");
        let ledger = catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &permguard_core::catalog::Selector::Id(zone.id),
                "main-ledger",
            )
            .expect("a ledger");

        // A signing ring whose key activates on the first maintenance pass.
        let keys = Arc::new(TestRing::new("control.attest"));
        let keys = crate::testing::head_signer_for_tests(keys);

        let facade = NotpFacade::new(
            catalog,
            permguard_control_plane::fences::Fences::open_for_tests(),
            Arc::new(permguard_control_plane::store::FileLedgers::new(
                root.join("zones"),
            )),
            keys,
            HostId::from_bytes([0x11; 16]),
            EngineLimits {
                max_batch_bytes: 8 * 1024 * 1024,
                max_batch_objects: 1000,
                max_push_objects: 1000,
                max_push_bytes: 64 * 1024 * 1024,
                ledger_quota_bytes: 256 * 1024 * 1024,
            },
            crate::engine::TransferPolicy {
                ttl: Duration::from_secs(900),
                grace: Duration::from_secs(3600),
            },
            crate::testing::ref_mutations_for_tests(&root.join("volume")),
            hints,
            permguard_languages::registry::Enabled::everything(),
            true,
            recorder,
            Disclosure::Minimal,
            false,
            permguard_core::metrics::Metrics::none(),
            std::sync::Arc::new(permguard_host::composition::Authorization::permissive()),
            permguard_host::blocking::for_tests(permguard_host::blocking::Store::ControlPlane),
        );

        (facade, zone.name, ledger.name)
    }

    /// Negotiates, uploads and commits `objects` through `routes`, as a REST client does.
    async fn rest_push(routes: &Router, base: &str, objects: &[Vec<u8>], head: &Digest) {
        let negotiate = NegotiatePushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            closure: objects
                .iter()
                .map(|bytes| ObjectClaim {
                    digest: Digest::compute(bytes),
                    size: bytes.len() as u64,
                })
                .collect(),
            request_id: "push-1".into(),
        };
        let (status, body) = post(
            routes,
            &format!("{base}/push/negotiate"),
            negotiate.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let transfer_id = NegotiatePushResponse::decode(&body)
            .expect("decodes")
            .transfer_id;
        let upload = UploadObjectsRequest {
            objects: objects.to_vec(),
            compression: None,
            transfer_id,
        };
        let (status, body) = post(
            routes,
            &format!("{base}/objects"),
            upload.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let commit = CommitPushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            transfer_id,
            request_id: "push-1".into(),
        };
        let (status, body) = post(
            routes,
            &format!("{base}/push/commit"),
            commit.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    }

    /// A ledger named by an id that names nothing, or by a text that is no id, is not found over
    /// REST and over gRPC alike; an id in upper case names the same ledger as in lower case.
    #[tokio::test]
    async fn a_ledger_named_by_what_is_not_its_id_is_not_found() {
        use permguard_core::identifier::Tenant;

        use crate::v1::git_like_store_server::GitLikeStore as _;

        let (facade, zone, ledger) = testing_facade_with(None, None);
        let routes = routes(facade.clone());
        let (objects, head) = build_commit();
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");
        rest_push(&routes, &base, &objects, &head).await;
        let (zone_id, ledger_id) = facade
            .ledger_ids(Tenant::Platform, &zone, &ledger)
            .expect("the ledger");
        let (zone_id, ledger_id) = (zone_id.to_string(), ledger_id.to_string());
        let read = |zone: &str, ledger: &str| {
            let mut request = tonic::Request::new(crate::v1::GetRefRequest {
                zone: zone.to_owned(),
                ledger: ledger.to_owned(),
                r#ref: "main".to_owned(),
            });
            request
                .extensions_mut()
                .insert(Arc::new(permguard_core::authz::Actor::Anonymous));
            let served = crate::served::Served(facade.clone());
            async move { served.get_ref(request).await }
        };

        let (upper_zone, upper_ledger) =
            (zone_id.to_ascii_uppercase(), ledger_id.to_ascii_uppercase());
        for (zone, ledger) in [(&zone_id, &ledger_id), (&upper_zone, &upper_ledger)] {
            let path = format!("/notp/v1/zones/{zone}/ledgers/{ledger}/refs/main");
            assert_eq!(get_of(&routes, &path).await.0, 200, "{path}");
            assert!(read(zone, ledger).await.is_ok(), "{path}");
        }

        for named in [
            "0198f2aa-0000-7000-8000-000000000099",
            "0198f2aa000070008000000000000099",
            "0198f2aa-0000-7000-8000-00000000009g",
            "zone-1",
        ] {
            for (zone, ledger, kind) in [
                (named, ledger_id.as_str(), "zone"),
                (zone_id.as_str(), named, "ledger"),
            ] {
                let message = format!("no {kind} answers to `{named}`");
                let path = format!("/notp/v1/zones/{zone}/ledgers/{ledger}/refs/main");
                let (status, body) = get_of(&routes, &path).await;
                let body: serde_json::Value = serde_json::from_slice(&body).expect("a refusal");
                assert_eq!(status, 404, "{path}: {body}");
                assert_eq!(body["code"], "not_found", "{path}");
                assert_eq!(body["message"], message.as_str(), "{path}");
                let refused = read(zone, ledger).await.expect_err("nothing of that name");
                assert_eq!(refused.code(), tonic::Code::NotFound, "{path}");
                assert_eq!(refused.message(), message, "{path}");
                assert_eq!(
                    refused
                        .metadata()
                        .get(permguard_core::GRPC_ERROR_CODE)
                        .and_then(|code| code.to_str().ok()),
                    Some("not_found"),
                    "{path}"
                );
            }
        }
    }

    /// BUG-0208: under a backup barrier a push is refused at its negotiation and at its upload,
    /// before any session or object is written, so the ledger's storage holds nothing new; once
    /// the barrier lowers the same push lands.
    #[tokio::test]
    async fn a_push_under_a_backup_barrier_writes_nothing() {
        let (routes, zone, ledger) = testing_routes();
        let engine = crate::testing::last_ref_mutations();
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");
        let (objects, head) = build_commit();
        engine
            .quiesce(
                std::time::Instant::now() + Duration::from_secs(60),
                Duration::from_secs(1),
            )
            .expect("the barrier");
        let negotiate = NegotiatePushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            closure: objects
                .iter()
                .map(|bytes| ObjectClaim {
                    digest: Digest::compute(bytes),
                    size: bytes.len() as u64,
                })
                .collect(),
            request_id: "push-1".into(),
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/push/negotiate"),
            negotiate.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
        assert!(
            String::from_utf8_lossy(&body).contains("backup"),
            "{}",
            String::from_utf8_lossy(&body)
        );
        let upload = UploadObjectsRequest {
            objects: objects.clone(),
            compression: None,
            transfer_id: [7; 16],
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/objects"),
            upload.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
        engine.release();
        rest_push(&routes, &base, &objects, &head).await;
    }

    /// BUG-0446, BUG-0448: a listing over the `policy.mirror` task comes in pages, each within
    /// what one task answer carries; asked page after page with `after`, it names every ledger
    /// once — 63-character names, and a zone created after them — and its last page says it is
    /// complete. The task's bound is small here so that a few hundred ledgers take several pages,
    /// as several thousand take within the task message bound.
    #[tokio::test]
    async fn a_listing_over_the_task_comes_in_pages_that_name_every_ledger() {
        use permguard_core::catalog::Selector;
        use permguard_host::membership::task::TaskHandler as _;
        use permguard_notp::{
            LedgerIds, ListLedgersAnswer, ListLedgersRequest, MAX_LISTED_LEDGERS, MirrorOperation,
            MirrorRequest,
        };

        const BOUND: usize = 16 * 1024;
        let (facade, _, _) = testing_facade_with(None, None);
        let catalog = &facade.catalog;
        let crowded = catalog
            .create_zone(
                &format!("z{}", "0".repeat(62)),
                permguard_core::identifier::Tenant::Platform,
            )
            .expect("a zone");
        for at in 0..300 {
            catalog
                .create_ledger(
                    permguard_core::identifier::Tenant::Platform,
                    &Selector::Id(crowded.id),
                    &format!("l{at:062}"),
                )
                .expect("a ledger");
        }
        let later = catalog
            .create_zone("bbb", permguard_core::identifier::Tenant::Platform)
            .expect("a later zone");
        let later_ledger = catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(later.id),
                "main",
            )
            .expect("its ledger");
        let mirror = crate::notp::mirror::Mirror {
            facade: Arc::new(facade.clone()),
        };
        let session = permguard_host::membership::task::TaskContext {
            selector: permguard_core::authz::Selector::under(
                permguard_core::authz::Resource::host(),
            ),
            membership_id: [0x42; 16],
            task_id: "mirror".to_owned(),
            task_type: permguard_host::membership::record::TaskType::POLICY_MIRROR,
            version: 1,
            epoch: 1,
            resource: "plane/control".to_owned(),
            member: HostId::from_bytes([0x43; 16]),
            member_plane_id: [0x5a; 16],
            request_id: "r".to_owned(),
            limits: permguard_host::membership::record::Limits {
                max_body_bytes: BOUND as u64,
                max_concurrency: 1,
                max_rate_per_minute: 60,
                max_batch_records: 1000,
                retention_seconds: 60,
            },
            channel_binding: [0; 32],
        };

        let mut listed = Vec::new();
        let mut after: Option<LedgerIds> = None;
        let mut pages = 0;
        loop {
            let body = ListLedgersRequest {
                round: None,
                held: Vec::new(),
                after: after.clone(),
            }
            .encode()
            .expect("it encodes");
            let message = MirrorRequest {
                operation: MirrorOperation::ListLedgers,
                zone: String::new(),
                ledger: String::new(),
                body,
            }
            .encode()
            .expect("it encodes");
            let answer = mirror.handle(&session, &message).expect("a page");
            assert!(
                answer.len() <= BOUND,
                "page {pages}: {} bytes",
                answer.len()
            );
            let page = ListLedgersAnswer::decode(&answer).expect("a listing");
            assert!(page.ledgers.len() <= MAX_LISTED_LEDGERS);
            pages += 1;
            listed.extend(page.ledgers);
            if page.complete {
                break;
            }
            after = listed.last().map(|last| LedgerIds {
                zone_id: last.zone_id,
                ledger_id: last.ledger_id,
            });
            assert!(pages < 100, "the pages end");
        }
        assert!(pages > 3, "several pages: {pages}");
        // The fixture's own ledger, the crowded zone's and the later zone's, each once.
        assert_eq!(listed.len(), 302);
        let mut ids: Vec<_> = listed
            .iter()
            .map(|ledger| (ledger.zone_id, ledger.ledger_id))
            .collect();
        ids.dedup();
        assert_eq!(ids.len(), listed.len(), "sorted, each once");
        assert!(
            listed
                .iter()
                .any(|ledger| ledger.zone_id == later.id && ledger.ledger_id == later_ledger.id),
            "the zone created last is listed"
        );
    }

    /// BUG-0443: a fetch over the `policy.mirror` task is answered within what one task answer
    /// carries, the task's signed bound: the longest prefix of the objects asked, the rest still
    /// the transfer's and asked again, until the closure has come whole. An object that alone does
    /// not fit is refused, naming its size.
    #[tokio::test]
    async fn a_fetch_over_the_task_is_answered_within_the_task_bound() {
        use permguard_host::membership::task::TaskHandler as _;
        use permguard_notp::{MirrorOperation, MirrorRequest};

        let (facade, zone, ledger) = testing_facade_with(None, None);
        let routes = routes(facade.clone());
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");
        let (objects, head) = build_commit();
        rest_push(&routes, &base, &objects, &head).await;
        let (zone_id, ledger_id) = facade
            .ledger_ids(permguard_core::identifier::Tenant::Platform, &zone, &ledger)
            .expect("the ledger");
        let mirror = crate::notp::mirror::Mirror {
            facade: Arc::new(facade.clone()),
        };
        let largest = objects.iter().map(Vec::len).max().expect("objects");
        let total: usize = objects.iter().map(Vec::len).sum();
        let context = |max_body_bytes: usize| permguard_host::membership::task::TaskContext {
            selector: permguard_core::authz::Selector::under(
                permguard_core::authz::Resource::host(),
            ),
            membership_id: [0x42; 16],
            task_id: "mirror".to_owned(),
            task_type: permguard_host::membership::record::TaskType::POLICY_MIRROR,
            version: 1,
            epoch: 1,
            resource: format!("plane/control/tenant/platform/profile/native/zone/{zone_id}"),
            member: HostId::from_bytes([0x43; 16]),
            member_plane_id: [0x5a; 16],
            request_id: "r".to_owned(),
            limits: permguard_host::membership::record::Limits {
                max_body_bytes: max_body_bytes as u64,
                max_concurrency: 1,
                max_rate_per_minute: 60,
                max_batch_records: 1000,
                retention_seconds: 60,
            },
            channel_binding: [0; 32],
        };
        let message = |operation, body: Vec<u8>| {
            MirrorRequest {
                operation,
                zone: zone_id.clone().to_string(),
                ledger: ledger_id.clone().to_string(),
                body,
            }
            .encode()
            .expect("it encodes")
        };
        let negotiate = |session: &permguard_host::membership::task::TaskContext| {
            NegotiatePullResponse::decode(
                &mirror
                    .handle(
                        session,
                        &message(
                            MirrorOperation::NegotiatePull,
                            NegotiatePullRequest {
                                r#ref: "main".into(),
                                at: None,
                                have: vec![],
                                checkpoint: None,
                            }
                            .encode()
                            .expect("it encodes"),
                        ),
                    )
                    .expect("the pull negotiates"),
            )
            .expect("a pull answer")
        };
        let fetch = |session: &permguard_host::membership::task::TaskContext,
                     digests: &[Digest],
                     transfer_id: [u8; 16]| {
            mirror.handle(
                session,
                &message(
                    MirrorOperation::FetchObjects,
                    FetchObjectsRequest {
                        digests: digests.to_vec(),
                        accept_compression: None,
                        transfer_id,
                    }
                    .encode()
                    .expect("it encodes"),
                ),
            )
        };

        // A bound that holds the largest object but not the whole closure.
        let bound = largest + 64 + 9 + 16;
        assert!(bound < total, "the closure does not fit one answer");
        let session = context(bound);
        let negotiated = negotiate(&session);
        let mut pending = negotiated.missing.clone();
        let mut fetched = Vec::new();
        let mut answers = 0;
        while !pending.is_empty() {
            let answer = fetch(&session, &pending, negotiated.transfer_id).expect("answered");
            assert!(answer.len() <= bound, "{} over {bound}", answer.len());
            let answer =
                permguard_notp::FetchObjectsResponse::decode(&answer).expect("a fetch answer");
            assert!(!answer.objects.is_empty(), "every answer brings something");
            let arrived: Vec<Digest> = answer.objects.iter().map(|o| Digest::compute(o)).collect();
            assert_eq!(
                arrived,
                pending[..arrived.len()],
                "a prefix of what was asked"
            );
            fetched.extend(answer.objects);
            pending.drain(..arrived.len());
            answers += 1;
        }
        assert!(answers > 1, "the closure came in more than one answer");
        let mut whole = objects.clone();
        whole.sort();
        fetched.sort();
        assert_eq!(fetched, whole);

        // An object that alone does not fit one answer is refused, and named.
        let session = context(largest + 64);
        let negotiated = negotiate(&session);
        let largest_digest = objects
            .iter()
            .find(|object| object.len() == largest)
            .map(|object| Digest::compute(object))
            .expect("the largest");
        let refused = fetch(
            &session,
            std::slice::from_ref(&largest_digest),
            negotiated.transfer_id,
        )
        .expect_err("too large for one answer");
        assert_eq!(refused.code, permguard_core::codes::stream::BATCH_REJECTED);
        assert!(
            refused.reason.contains(&largest_digest.to_string()),
            "{}",
            refused.reason
        );
    }

    /// WP-7.12: a member pulls over the `policy.mirror` task what a REST client pushed, through
    /// the same facade, within the resource its session reads; its transfer is its membership's,
    /// which a REST caller cannot name.
    #[tokio::test]
    async fn test_a_member_pulls_over_the_task_what_rest_pushed() {
        use permguard_host::membership::task::TaskHandler as _;
        use permguard_notp::{GetRefRequest, MirrorOperation, MirrorRequest};

        let (facade, zone, ledger) = testing_facade_with(None, None);
        let routes = routes(facade.clone());
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");
        let (objects, head) = build_commit();
        rest_push(&routes, &base, &objects, &head).await;

        let (zone_id, ledger_id) = facade
            .ledger_ids(permguard_core::identifier::Tenant::Platform, &zone, &ledger)
            .expect("the ledger");
        let mirror = crate::notp::mirror::Mirror {
            facade: Arc::new(facade.clone()),
        };
        let context = |resource: String| permguard_host::membership::task::TaskContext {
            selector: permguard_core::authz::Selector::under(
                permguard_core::authz::Resource::host(),
            ),
            membership_id: [0x42; 16],
            task_id: "mirror".to_owned(),
            task_type: permguard_host::membership::record::TaskType::POLICY_MIRROR,
            version: 1,
            epoch: 1,
            resource,
            member: HostId::from_bytes([0x43; 16]),
            member_plane_id: [0x5a; 16],
            request_id: "r".to_owned(),
            limits: permguard_host::membership::record::Limits {
                max_body_bytes: 1 << 24,
                max_concurrency: 1,
                max_rate_per_minute: 60,
                max_batch_records: 1000,
                retention_seconds: 60,
            },
            channel_binding: [0; 32],
        };
        let message = |operation, body: Vec<u8>| {
            MirrorRequest {
                operation,
                zone: zone_id.clone().to_string(),
                ledger: ledger_id.clone().to_string(),
                body,
            }
            .encode()
            .expect("it encodes")
        };
        let session = context(format!(
            "plane/control/tenant/platform/profile/native/zone/{zone_id}"
        ));

        let advertised = permguard_notp::GetRefResponse::decode(
            &mirror
                .handle(
                    &session,
                    &message(
                        MirrorOperation::GetRef,
                        GetRefRequest {
                            r#ref: "main".into(),
                        }
                        .encode()
                        .expect("it encodes"),
                    ),
                )
                .expect("the ref reads"),
        )
        .expect("a ref answer");
        assert_eq!(advertised.head, head);

        let negotiated = NegotiatePullResponse::decode(
            &mirror
                .handle(
                    &session,
                    &message(
                        MirrorOperation::NegotiatePull,
                        NegotiatePullRequest {
                            r#ref: "main".into(),
                            at: None,
                            have: vec![],
                            checkpoint: None,
                        }
                        .encode()
                        .expect("it encodes"),
                    ),
                )
                .expect("the pull negotiates"),
        )
        .expect("a pull answer");
        assert_eq!(negotiated.missing.len(), objects.len());
        let fetch = FetchObjectsRequest {
            digests: negotiated.missing.clone(),
            accept_compression: None,
            transfer_id: negotiated.transfer_id,
        };
        let fetched = permguard_notp::FetchObjectsResponse::decode(
            &mirror
                .handle(
                    &session,
                    &message(
                        MirrorOperation::FetchObjects,
                        fetch.encode().expect("it encodes"),
                    ),
                )
                .expect("the objects come"),
        )
        .expect("a fetch answer");
        assert_eq!(fetched.objects.len(), objects.len());
        let keys = mirror
            .handle(&session, &message(MirrorOperation::KeyRing, Vec::new()))
            .expect("the key ring");
        assert!(String::from_utf8_lossy(&keys).contains("\"keys\""));

        // The member's transfer is its membership's: a REST caller naming it learns nothing.
        let (status, body) = post(
            &routes,
            &format!("{base}/objects/fetch"),
            fetch.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 404, "{}", String::from_utf8_lossy(&body));
        assert!(String::from_utf8_lossy(&body).contains("transfer_unknown"));
        // Nor does another membership.
        let mut stranger = context(format!(
            "plane/control/tenant/platform/profile/native/zone/{zone_id}"
        ));
        stranger.membership_id = [0x44; 16];
        assert_eq!(
            mirror
                .handle(
                    &stranger,
                    &message(
                        MirrorOperation::FetchObjects,
                        fetch.encode().expect("it encodes"),
                    ),
                )
                .expect_err("another membership's transfer")
                .code,
            "transfer_unknown"
        );

        // A ledger outside the session's resource is refused before it is read.
        let elsewhere =
            context("plane/control/tenant/platform/profile/native/zone/another-zone".to_owned());
        assert_eq!(
            mirror
                .handle(&elsewhere, &message(MirrorOperation::KeyRing, Vec::new()))
                .expect_err("outside the session's resource")
                .code,
            permguard_core::codes::common::FORBIDDEN
        );
        // A ledger named by its name, not its id, is not one the session's resource names.
        let by_name = MirrorRequest {
            operation: MirrorOperation::KeyRing,
            zone: zone.clone(),
            ledger: ledger.clone(),
            body: Vec::new(),
        }
        .encode()
        .expect("it encodes");
        assert_eq!(
            mirror
                .handle(&context("plane/control".to_owned()), &by_name)
                .expect_err("names are not ids")
                .code,
            permguard_core::codes::common::FORBIDDEN
        );
        // WP-7.2a: the listing names every ledger under the session's resource, by ids and names,
        // and nothing beside it; a listing that names a ledger is refused.
        let listing = MirrorRequest {
            operation: MirrorOperation::ListLedgers,
            zone: String::new(),
            ledger: String::new(),
            body: Vec::new(),
        }
        .encode()
        .expect("it encodes");
        let listed = permguard_notp::ListLedgersAnswer::decode(
            &mirror.handle(&session, &listing).expect("the ledgers list"),
        )
        .expect("a listing");
        assert!(listed.complete);
        assert_eq!(
            listed.ledgers,
            vec![permguard_notp::ListedLedger {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone_id,
                zone_name: zone.clone(),
                ledger_id,
                ledger_name: ledger.clone(),
            }]
        );
        let none = permguard_notp::ListLedgersAnswer::decode(
            &mirror
                .handle(&elsewhere, &listing)
                .expect("an empty listing"),
        )
        .expect("a listing");
        assert!(none.ledgers.is_empty() && none.complete);
        // A task whose signed selector is exact reads exactly its resource: a zone's session lists
        // none of its ledgers and reads none of them.
        let mut exact = context(format!(
            "plane/control/tenant/platform/profile/native/zone/{zone_id}"
        ));
        exact.selector = permguard_core::authz::Selector::exactly(
            permguard_core::authz::Resource::parse(&exact.resource).expect("a resource"),
        );
        let listed_exactly = permguard_notp::ListLedgersAnswer::decode(
            &mirror.handle(&exact, &listing).expect("an exact listing"),
        )
        .expect("a listing");
        assert!(
            listed_exactly.ledgers.is_empty(),
            "nothing below an exact selector"
        );
        assert_eq!(
            mirror
                .handle(&exact, &message(MirrorOperation::KeyRing, Vec::new()))
                .expect_err("a ledger below an exact selector")
                .code,
            permguard_core::codes::common::FORBIDDEN
        );
        assert_eq!(
            mirror
                .handle(&session, &message(MirrorOperation::ListLedgers, Vec::new()))
                .expect_err("a listing names no ledger")
                .code,
            permguard_core::codes::notp::BODY_REJECTED
        );
        // BUG-0192: a listing that names the ledgers the member mirrors is answered with those
        // among them deleted, under the session's resource only.
        let asking = |held: Vec<permguard_notp::LedgerIds>| {
            MirrorRequest {
                operation: MirrorOperation::ListLedgers,
                zone: String::new(),
                ledger: String::new(),
                body: permguard_notp::ListLedgersRequest {
                    held,
                    after: None,
                    round: None,
                }
                .encode()
                .expect("it encodes"),
            }
            .encode()
            .expect("it encodes")
        };
        let held = vec![permguard_notp::LedgerIds { zone_id, ledger_id }];
        let deleted_of = |context: &permguard_host::membership::task::TaskContext| {
            permguard_notp::ListLedgersAnswer::decode(
                &mirror
                    .handle(context, &asking(held.clone()))
                    .expect("the ledgers list"),
            )
            .expect("a listing")
            .deleted
        };
        assert_eq!(deleted_of(&session), Some(Vec::new()), "none deleted yet");
        assert_eq!(
            listed.deleted, None,
            "an empty body asks nothing of deletions"
        );
        facade
            .catalog
            .delete_ledger(
                permguard_core::identifier::Tenant::Platform,
                &permguard_core::catalog::Selector::Id(zone_id),
                &permguard_core::catalog::Selector::Id(ledger_id),
            )
            .expect("deleted");
        assert_eq!(deleted_of(&session), Some(held.clone()));
        assert_eq!(
            deleted_of(&elsewhere),
            Some(Vec::new()),
            "nothing of a ledger outside the session's resource"
        );
        // A message that is not one is refused as such.
        assert_eq!(
            mirror
                .handle(&session, b"not cbor")
                .expect_err("not a message")
                .code,
            permguard_core::codes::notp::BODY_REJECTED
        );
    }

    /// The presentation of `contracts/vectors/ring-statement.json`, through the Host's handle as
    /// the Control Plane declares it.
    fn golden_presentation() -> (
        permguard_host::composition::RingPresentation,
        serde_json::Value,
    ) {
        use permguard_host::composition::{
            CONTROL_ATTEST, Declaration, HeadStatementV1, Host, Presenter, RingCustody,
        };

        struct Golden {
            presentation: Vec<u8>,
            statement: Vec<u8>,
        }
        impl Presenter for Golden {
            fn presentation(&self) -> Result<Vec<u8>, String> {
                Ok(self.presentation.clone())
            }
            fn ring_statement(&self, ring: &str) -> Result<Vec<u8>, String> {
                assert!(
                    permguard_host_core::rings::of_kind(ring, CONTROL_ATTEST.as_str()),
                    "the Plane presents its own space's set"
                );
                Ok(self.statement.clone())
            }
        }

        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../contracts/vectors/ring-statement.json"
        ))
        .expect("the vectors parse");
        let hex = |name: &str| {
            let text = vectors[name].as_str().expect("hex text");
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
                .collect::<Vec<u8>>()
        };
        // The Control Plane runs in a space of its own, whose set it presents.
        let space = permguard_host::spaces::Space::new(
            permguard_host_core::ids::PlaneId::from_bytes([0x11; 16]),
            permguard_core::identifier::PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/control-plane/local",
            )
            .expect("an identifier"),
        )
        .expect("a space");
        let presentation = Host::builder()
            .presenter(Arc::new(Golden {
                presentation: hex("presentation"),
                statement: hex("statement"),
            }))
            .space(permguard_control_plane::PLANE, space)
            .build()
            .register(
                Declaration::new(permguard_control_plane::PLANE)
                    .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
                    .signs::<HeadStatementV1>()
                    .presents_ring(CONTROL_ATTEST),
            )
            .expect("the declaration registers")
            .ring_presentation(CONTROL_ATTEST)
            .expect("the ring is declared")
            .expect("a presenter is composed");
        (presentation, vectors)
    }

    async fn ring_statement_over_rest(facade: NotpFacade) -> (StatusCode, Option<String>, Vec<u8>) {
        let answer = routes(facade)
            .oneshot(
                HttpRequest::get("/control-plane/v1/ring-statement")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("the route answers");
        let status = answer.status();
        let cache = answer
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .expect("a body");
        (status, cache, body.to_vec())
    }

    /// Iteration 06, D9: both transports answer the bytes the independent generator computed,
    /// to a caller nothing authenticated, and REST never lets a cache keep them.
    #[tokio::test]
    async fn test_both_transports_answer_the_ring_statement_of_the_golden_vector() {
        use crate::v1::git_like_store_server::GitLikeStore;

        let (presentation, vectors) = golden_presentation();
        let (facade, _, _) = testing_facade_with(None, None);
        let facade = facade.with_presentation(Some(presentation));

        let (status, cache, body) = ring_statement_over_rest(facade.clone()).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(cache.as_deref(), Some("no-store"));
        assert_eq!(
            String::from_utf8(body).expect("JSON text"),
            vectors["rest"].as_str().expect("the REST document")
        );

        let answered = GitLikeStore::get_ring_statement(
            &crate::served::Served(facade),
            tonic::Request::new(crate::v1::GetRingStatementRequest {
                challenge: String::new(),
            }),
        )
        .await
        .expect("the gRPC method answers")
        .into_inner();
        let text = vectors["grpc"].as_str().expect("hex text");
        let expected: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect();
        assert_eq!(prost::Message::encode_to_vec(&answered), expected);
    }

    /// Iteration 06, D9: a Control Plane no Host identity presents answers that it cannot, on both
    /// transports, never an empty or a made-up statement.
    #[tokio::test]
    async fn test_a_plane_without_a_presented_identity_refuses_the_ring_statement() {
        use crate::v1::git_like_store_server::GitLikeStore;

        let (facade, _, _) = testing_facade_with(None, None);
        let (status, _, body) = ring_statement_over_rest(facade.clone()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            String::from_utf8_lossy(&body)
                .contains(permguard_core::codes::host::IDENTITY_UNAVAILABLE),
            "{}",
            String::from_utf8_lossy(&body)
        );
        let refused = GitLikeStore::get_ring_statement(
            &crate::served::Served(facade),
            tonic::Request::new(crate::v1::GetRingStatementRequest {
                challenge: String::new(),
            }),
        )
        .await
        .expect_err("nothing is presented");
        assert_eq!(refused.code(), tonic::Code::Unavailable);
    }

    /// `req1-iam-community.md` Workspace remotes, CL Memberships ("Serve the first-contact proof on
    /// a Control Plane's public listener"): with a challenge, both transports answer the
    /// presentation, the statement and a proof that verifies under the Control Plane's
    /// credential and binds the challenge, its identifier, the Host identity's fingerprint and
    /// the statement's digest; a malformed challenge is the caller's, and a Control Plane without
    /// a credential proves nothing.
    #[tokio::test]
    async fn test_both_transports_answer_the_first_contact_proof() {
        use crate::v1::git_like_store_server::GitLikeStore;
        use base64::Engine as _;
        use permguard_host::first_contact;

        const BILLING: &str =
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
        let dir = std::env::temp_dir().join(format!("pg-first-contact-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory");
        let ca = permguard_host_core::x509::testing::Ca::new("acme", None);
        let (der, key) = ca.issue_server(BILLING, &["localhost"]);
        let pem = {
            let body = base64::engine::general_purpose::STANDARD.encode(&der);
            let lines: Vec<&str> = body
                .as_bytes()
                .chunks(64)
                .map(|line| std::str::from_utf8(line).expect("ASCII"))
                .collect();
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                lines.join("\n")
            )
        };
        let (certificate, key_file) = (dir.join("cp.pem"), dir.join("cp.key"));
        std::fs::write(&certificate, pem).expect("written");
        std::fs::write(&key_file, key.serialize_pem()).expect("written");

        let (presentation, _) = golden_presentation();
        let (facade, _, _) = testing_facade_with(None, None);
        let without_credential = facade.clone().with_presentation(Some(presentation.clone()));
        let facade = without_credential.clone().with_credential(Some(
            permguard_host::first_contact::SigningCredential::at(certificate, key_file),
        ));
        let challenge = first_contact::challenge().expect("a challenge");

        let answer = routes(facade.clone())
            .oneshot(
                HttpRequest::get(format!(
                    "/control-plane/v1/ring-statement?challenge={challenge}"
                ))
                .body(Body::empty())
                .expect("a request"),
            )
            .await
            .expect("the route answers");
        assert_eq!(answer.status(), StatusCode::OK);
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .expect("a body");
        let rest: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        let decode = |text: &serde_json::Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(text.as_str().expect("text"))
                .expect("base64url")
        };
        let grpc = GitLikeStore::get_ring_statement(
            &crate::served::Served(facade.clone()),
            tonic::Request::new(crate::v1::GetRingStatementRequest {
                challenge: challenge.clone(),
            }),
        )
        .await
        .expect("the gRPC method answers")
        .into_inner();
        for (statement, presented, proof) in [
            (
                decode(&rest["statement"]),
                decode(&rest["presentation"]),
                rest["proof"].as_str().expect("a proof").to_owned(),
            ),
            (grpc.statement, grpc.presentation, grpc.proof),
        ] {
            let (claims, chain) = first_contact::verify(&proof).expect("the proof verifies");
            assert_eq!(chain[0], der);
            assert_eq!(claims.challenge, challenge);
            assert_eq!(claims.identifier, BILLING);
            assert_eq!(claims.key_ring, first_contact::ring_digest(&statement));
            let presented = permguard_host_core::published::Presentation::decode(&presented)
                .expect("a presentation");
            let identity = permguard_host_core::published::verify_published(
                &presented.document,
                &presented.successions,
                &presented.first_public_key,
            )
            .expect("the identity");
            assert_eq!(claims.host_identity, identity.first_fingerprint());
        }

        let malformed = routes(facade.clone())
            .oneshot(
                HttpRequest::get("/control-plane/v1/ring-statement?challenge=short")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("the route answers");
        assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
        let refused = GitLikeStore::get_ring_statement(
            &crate::served::Served(without_credential),
            tonic::Request::new(crate::v1::GetRingStatementRequest { challenge }),
        )
        .await
        .expect_err("no credential proves nothing");
        assert_eq!(refused.code(), tonic::Code::Unavailable);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// WP-7.12: the other direction: negotiated and uploaded over gRPC, committed over REST.
    #[tokio::test]
    async fn test_a_transfer_negotiated_over_grpc_commits_over_rest() {
        use crate::v1::git_like_store_server::GitLikeStore;

        /// The request as the anonymous caller the REST routes of this test see.
        fn anonymous<T>(message: T) -> tonic::Request<T> {
            let mut request = tonic::Request::new(message);
            request
                .extensions_mut()
                .insert(Arc::new(permguard_core::authz::Actor::Anonymous));
            request
        }

        let (facade, zone, ledger) = testing_facade_with(None, None);
        let routes = routes(facade.clone());
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");
        let (objects, head) = build_commit();
        let negotiated = GitLikeStore::negotiate_push(
            &crate::served::Served(facade.clone()),
            anonymous(crate::v1::NegotiatePushRequest {
                zone: zone.clone(),
                ledger: ledger.clone(),
                r#ref: "main".into(),
                new_head: head.to_string(),
                expected_ref: None,
                closure: objects
                    .iter()
                    .map(|bytes| crate::v1::ObjectClaim {
                        digest: Digest::compute(bytes).to_string(),
                        size: bytes.len() as u64,
                    })
                    .collect(),
                request_id: "push-1".into(),
            }),
        )
        .await
        .expect("the gRPC negotiation answers")
        .into_inner();
        let transfer_id: [u8; 16] = negotiated.transfer_id.clone().try_into().expect("16 bytes");
        GitLikeStore::upload_objects(
            &crate::served::Served(facade.clone()),
            anonymous(crate::v1::UploadObjectsRequest {
                zone: zone.clone(),
                ledger: ledger.clone(),
                objects: objects.clone(),
                compression: String::new(),
                transfer_id: negotiated.transfer_id,
            }),
        )
        .await
        .expect("the gRPC upload lands");
        let commit = CommitPushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            transfer_id,
            request_id: "push-1".into(),
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/push/commit"),
            commit.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        assert_eq!(
            CommitPushResponse::decode(&body).expect("decodes").counter,
            1
        );
    }

    /// WP-7.12: a commit tells the watches of its ledger (`WatchRefs`): the hint names the ref
    /// and its new head and counter.
    #[tokio::test]
    async fn test_a_commit_hints_the_watches_of_its_ledger() {
        use permguard_host::membership::record::{
            Lease, Limits, TaskType, WatchHint, WatchRequest,
        };

        let hub = Arc::new(permguard_host::membership::watch::Hub::default());
        let hints = permguard_host::composition::Host::builder()
            .watch_hub(Arc::clone(&hub))
            .build()
            .register(
                permguard_host::composition::Declaration::new("control").task(
                    &permguard_host::membership::contracts::POLICY_MIRROR,
                    permguard_host::membership::record::ContractRole::Provider,
                ),
            )
            .expect("registers")
            .hints();
        let (facade, zone, ledger) = testing_facade_with(None, hints);
        let (zone_id, ledger_id) = facade
            .ledger_ids(permguard_core::identifier::Tenant::Platform, &zone, &ledger)
            .expect("the ledger");
        let lease = Lease {
            membership_id: [1; 16],
            task_id: "mirror".to_owned(),
            epoch: 1,
            coordinator: HostId::from_bytes([2; 16]),
            member: HostId::from_bytes([3; 16]),
            coordinator_boot_id: [4; 16],
            member_boot_id: [5; 16],
            coordinator_plane_id: [7; 16],
            member_plane_id: [8; 16],
            selector: permguard_core::authz::Selector::parse("plane/control/*")
                .expect("a selector"),
            resource: format!("plane/control/tenant/platform/profile/native/zone/{zone_id}"),
            limits: Limits {
                max_body_bytes: 1024,
                max_concurrency: 1,
                max_rate_per_minute: 60,
                max_batch_records: 10,
                retention_seconds: 60,
            },
            issued_at: 0,
            expires_at: 60,
            channel_binding: [6; 32],
            binding_digest: None,
        };
        let queue = hub
            .subscribe(
                TaskType::POLICY_MIRROR,
                &lease,
                &WatchRequest {
                    positions: Vec::new(),
                },
            )
            .expect("subscribes");
        let routes = routes(facade);
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");
        let (objects, head) = build_commit();
        rest_push(&routes, &base, &objects, &head).await;
        assert_eq!(
            queue.take(),
            Some(vec![WatchHint {
                key: format!("{zone_id}/{ledger_id}/main"),
                head: head.to_string(),
                counter: 1,
            }])
        );
    }

    /// WP-7.12: one transfer, two surfaces: negotiated and uploaded over REST, committed over
    /// gRPC, through one facade and one compare-and-swap.
    #[tokio::test]
    async fn test_a_transfer_negotiated_over_rest_commits_over_grpc() {
        let (facade, zone, ledger) = testing_facade_with(None, None);
        let routes = routes(facade.clone());
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");
        let (objects, head) = build_commit();
        let negotiate = NegotiatePushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            closure: objects
                .iter()
                .map(|bytes| ObjectClaim {
                    digest: Digest::compute(bytes),
                    size: bytes.len() as u64,
                })
                .collect(),
            request_id: "push-1".into(),
        };
        let (_, body) = post(
            &routes,
            &format!("{base}/push/negotiate"),
            negotiate.encode().expect("it encodes"),
        )
        .await;
        let transfer_id = NegotiatePushResponse::decode(&body)
            .expect("decodes")
            .transfer_id;
        let upload = UploadObjectsRequest {
            objects: objects.clone(),
            compression: None,
            transfer_id,
        };
        let (status, _) = post(
            &routes,
            &format!("{base}/objects"),
            upload.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200);

        // The same caller on both surfaces: the transfer is bound to it.
        let mut request = tonic::Request::new(crate::v1::CommitPushRequest {
            zone: zone.clone(),
            ledger: ledger.clone(),
            r#ref: "main".into(),
            new_head: head.to_string(),
            expected_ref: None,
            transfer_id: transfer_id.to_vec(),
            request_id: "push-1".into(),
        });
        request
            .extensions_mut()
            .insert(Arc::new(permguard_core::authz::Actor::Anonymous));
        let committed = crate::v1::git_like_store_server::GitLikeStore::commit_push(
            &crate::served::Served(facade.clone()),
            request,
        )
        .await
        .expect("the gRPC commit lands")
        .into_inner();
        assert_eq!((committed.head, committed.counter), (head.to_string(), 1));

        // The same commit asked again over REST is the transfer's answer, not a second update.
        let commit = CommitPushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            transfer_id,
            request_id: "push-1".into(),
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/push/commit"),
            commit.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        assert_eq!(
            CommitPushResponse::decode(&body).expect("decodes").counter,
            1
        );
    }

    /// A NOTP body not declared as one is refused before it is read: a cross-site `text/plain`
    /// POST needs no preflight.
    #[tokio::test]
    async fn test_a_body_not_declared_notp_is_refused_before_it_is_read() {
        let (routes, zone, ledger) = testing_routes();
        let body = NegotiatePullRequest {
            r#ref: "main".to_owned(),
            at: None,
            have: Vec::new(),
            checkpoint: None,
        }
        .encode()
        .expect("encodes");
        for media in [Some("text/plain"), Some("application/json"), None] {
            let mut request = HttpRequest::builder().method("POST").uri(format!(
                "/notp/v1/zones/{zone}/ledgers/{ledger}/pull/negotiate"
            ));
            if let Some(media) = media {
                request = request.header("content-type", media);
            }
            let answer = routes
                .clone()
                .oneshot(request.body(Body::from(body.clone())).expect("builds"))
                .await
                .expect("the router answers");
            assert_eq!(answer.status().as_u16(), 400, "{media:?}");
            let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
                .await
                .expect("reads");
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                text.contains(r#""code":"body_rejected""#),
                "{media:?}: {text}"
            );
        }
    }

    /// `(status, body)` of a `GET` of `path`.
    async fn get_of(routes: &Router, path: &str) -> (u16, Vec<u8>) {
        let request = HttpRequest::builder()
            .method("GET")
            .uri(path)
            .body(Body::empty())
            .expect("a request builds");
        let answer = routes.clone().oneshot(request).await.expect("answers");
        let status = answer.status().as_u16();
        let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .expect("a body");
        (status, bytes.to_vec())
    }

    /// A ref's name takes every segment left: each spelling of it is asked under what the contract
    /// states of `refs/{name}`, before the handler, which here would answer anybody.
    #[tokio::test]
    async fn iso_007_a_ref_of_several_segments_is_admitted_as_any_ref() {
        use permguard_server::plane::admission;

        let (facade, zone, ledger) = testing_facade_with(None, None);
        let stated = admission::Stated::of(crate::service::module().as_ref()).expect("it reads");
        let served = admission::admitted(
            super::routes(facade),
            "control plane",
            &stated,
            Arc::new(permguard_host::composition::Authorization::closed()),
        )
        .expect("each route is stated")
        .layer(permguard_transport::ActorLayer::new(Arc::new(
            permguard_core::NoRules,
        )));
        for name in ["main", "heads/main", "heads/team/main", "heads%2Fmain"] {
            let path = format!("/notp/v1/zones/{zone}/ledgers/{ledger}/refs/{name}");
            let (status, body) = get_of(&served, &path).await;
            assert_eq!(status, 401, "{name}: {}", String::from_utf8_lossy(&body));
        }
        let (status, _) = get_of(&served, "/control-plane/v1/ring-statement").await;
        assert_ne!(status, 401, "an open route is asked by anybody");
    }

    /// A push negotiation of `head` as a REST client sends it.
    fn negotiation(objects: &[Vec<u8>], head: &Digest, request_id: &str) -> Vec<u8> {
        NegotiatePushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            closure: objects
                .iter()
                .map(|bytes| ObjectClaim {
                    digest: Digest::compute(bytes),
                    size: bytes.len() as u64,
                })
                .collect(),
            request_id: request_id.into(),
        }
        .encode()
        .expect("it encodes")
    }

    /// WP-7.3b, owner decision of 2026-10-21: an archived ledger refuses a push `409`
    /// `ledger_archived` and keeps answering its refs; restored, it takes pushes again.
    #[tokio::test]
    async fn an_archived_ledger_refuses_a_push_and_still_serves() {
        use permguard_control_plane::catalog::Write;
        use permguard_core::catalog::{LedgerState, Selector};

        let (facade, zone, ledger) = testing_facade_with(None, None);
        let routes = routes(facade.clone());
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");
        let (objects, head) = build_commit();
        rest_push(&routes, &base, &objects, &head).await;
        let state = |state| {
            facade
                .catalog
                .set_ledger_state_with(
                    permguard_core::identifier::Tenant::Platform,
                    &Selector::parse(&zone),
                    &Selector::parse(&ledger),
                    state,
                    &Write::default(),
                )
                .expect("the state is set")
        };

        // A transfer negotiated while the ledger was active, to upload and commit once it is not.
        let (status, body) = post(
            &routes,
            &format!("{base}/push/negotiate"),
            negotiation(&objects, &head, "push-before"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let transfer_id = NegotiatePushResponse::decode(&body)
            .expect("decodes")
            .transfer_id;

        state(LedgerState::Archived);
        let archived = |body: &[u8]| {
            let body: serde_json::Value = serde_json::from_slice(body).expect("a refusal");
            assert_eq!(body["code"], "ledger_archived", "{body}");
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/push/negotiate"),
            negotiation(&objects, &head, "push-archived"),
        )
        .await;
        assert_eq!(status, 409, "{}", String::from_utf8_lossy(&body));
        archived(&body);
        let upload = UploadObjectsRequest {
            objects: objects.clone(),
            compression: None,
            transfer_id,
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/objects"),
            upload.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 409, "{}", String::from_utf8_lossy(&body));
        archived(&body);
        let commit = CommitPushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            transfer_id,
            request_id: "push-before".into(),
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/push/commit"),
            commit.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 409, "{}", String::from_utf8_lossy(&body));
        archived(&body);
        let (status, _) = get_of(&routes, &format!("{base}/refs/main")).await;
        assert_eq!(status, 200, "an archived ledger still serves its refs");

        state(LedgerState::Active);
        let (status, body) = post(
            &routes,
            &format!("{base}/push/negotiate"),
            negotiation(&objects, &head, "push-restored"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    }

    /// BUG-0390: a re-homed ledger its re-home has not filled serves no ref, no pull and no
    /// fetch, and takes no push, each refused `409 import_incomplete`; once its objects landed and
    /// its imported head is kept as a root, it serves that head and takes a push.
    #[tokio::test]
    async fn a_ledger_its_rehome_did_not_fill_serves_nothing_and_takes_nothing() {
        use permguard_control_plane::catalog::Write;
        use permguard_core::catalog::Selector;

        let (facade, zone, _) = testing_facade_with(None, None);
        let routes = routes(facade.clone());
        let (objects, head) = build_commit();
        let provenance = permguard_core::Provenance {
            manifest_digest: format!("sha256:{}", "ab".repeat(32)),
            source_host_id: HostId::from_bytes([0x07; 16]),
            source_zone_id: ZoneId::from_bytes([0xa4; 16]),
            source_ledger_id: LedgerId::from_bytes([0xba; 16]),
            exported_at: 1_700_000_000,
            heads: vec![permguard_core::ImportedHead {
                r#ref: "main".into(),
                head: head.to_string(),
            }],
        };
        facade
            .catalog
            .create_ledger_with(
                permguard_core::identifier::Tenant::Platform,
                &Selector::parse(&zone),
                "rehomed",
                &Write {
                    provenance: Some(&provenance),
                    ..Write::default()
                },
            )
            .expect("a re-homed ledger, created and not filled");
        let base = format!("/notp/v1/zones/{zone}/ledgers/rehomed");
        let imported_pull = NegotiatePullRequest {
            r#ref: "main".into(),
            at: Some(head.clone()),
            have: Vec::new(),
            checkpoint: None,
        }
        .encode()
        .expect("encodes");
        let incomplete = |status: u16, body: &[u8]| {
            assert_eq!(status, 409, "{}", String::from_utf8_lossy(body));
            let body: serde_json::Value = serde_json::from_slice(body).expect("a refusal");
            assert_eq!(body["code"], "import_incomplete", "{body}");
        };

        let (status, body) = post(
            &routes,
            &format!("{base}/pull/negotiate"),
            imported_pull.clone(),
        )
        .await;
        incomplete(status, &body);
        let (status, body) = get_of(&routes, &format!("{base}/refs/main")).await;
        incomplete(status, &body);
        let fetch = FetchObjectsRequest {
            transfer_id: [7; 16],
            digests: vec![head.clone()],
            accept_compression: None,
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/objects/fetch"),
            fetch.encode().expect("encodes"),
        )
        .await;
        incomplete(status, &body);
        let (status, body) = post(
            &routes,
            &format!("{base}/push/negotiate"),
            negotiation(&objects, &head, "push-hollow"),
        )
        .await;
        incomplete(status, &body);

        // What the same import run again does: the objects landed, then the head kept.
        let (zone_id, ledger_id) = facade
            .ledger_ids(
                permguard_core::identifier::Tenant::Platform,
                &zone,
                "rehomed",
            )
            .expect("the ledger");
        let store = facade.ledgers.ledger(
            permguard_core::identifier::Tenant::Platform,
            zone_id,
            ledger_id,
        );
        for bytes in &objects {
            store.publish_object(bytes).expect("landed");
        }
        let (status, body) = post(
            &routes,
            &format!("{base}/pull/negotiate"),
            imported_pull.clone(),
        )
        .await;
        incomplete(status, &body);
        store.keep_roots(std::slice::from_ref(&head)).expect("kept");
        let (status, body) = post(&routes, &format!("{base}/pull/negotiate"), imported_pull).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let (status, body) = post(
            &routes,
            &format!("{base}/push/negotiate"),
            negotiation(&objects, &head, "push-filled"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    }

    /// WP-7.3b, owner decision of 2026-10-20: a deleted ledger serves no ref and takes no push,
    /// and what it held stays on disk.
    #[tokio::test]
    async fn a_deleted_ledger_serves_no_ref() {
        use permguard_core::catalog::Selector;

        let (facade, zone, ledger) = testing_facade_with(None, None);
        let routes = routes(facade.clone());
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");
        let (objects, head) = build_commit();
        rest_push(&routes, &base, &objects, &head).await;
        let (zone_id, ledger_id) = facade
            .ledger_ids(permguard_core::identifier::Tenant::Platform, &zone, &ledger)
            .expect("the ledger");
        facade
            .catalog
            .delete_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(zone_id),
                &Selector::Id(ledger_id),
            )
            .expect("deleted");

        let (status, _) = get_of(&routes, &format!("{base}/refs/main")).await;
        assert_eq!(status, 404);
        let (status, _) = get_of(
            &routes,
            &format!("/notp/v1/zones/{zone_id}/ledgers/{ledger_id}/refs/main"),
        )
        .await;
        assert_eq!(status, 404, "not by its ids either");
        let (status, _) = post(
            &routes,
            &format!("{base}/push/negotiate"),
            negotiation(&objects, &head, "push-deleted"),
        )
        .await;
        assert_eq!(status, 404);
        let kept = facade
            .ledgers
            .ledger(
                permguard_core::identifier::Tenant::Platform,
                zone_id,
                ledger_id,
            )
            .read_ref("main")
            .expect("the store reads");
        assert!(
            kept.is_some(),
            "the deleted ledger's refs stay in its store"
        );
    }

    async fn post(routes: &Router, path: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let request = HttpRequest::builder()
            .method("POST")
            .uri(path)
            .header("content-type", permguard_notp::MEDIA_TYPE)
            .body(Body::from(body))
            .expect("a request builds");
        let answer = routes
            .clone()
            .oneshot(request)
            .await
            .expect("the router answers");
        let status = answer.status().as_u16();
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 24)
            .await
            .expect("the body reads");
        (status, bytes.to_vec())
    }

    fn build_commit() -> (Vec<Vec<u8>>, Digest) {
        let source = "permit(principal, action, resource);";
        let policy = Blob {
            media_type: MEDIA_TYPE_POLICY_CEDAR.into(),
            data: source.as_bytes().to_vec(),
        };
        let policy_bytes = policy.encode().expect("a blob encodes");
        let manifest = Manifest {
            kind: KIND_POLICY.into(),
            name: "test".into(),
            description: String::new(),
            author: String::new(),
            license: String::new(),
            runtimes: BTreeMap::from([(
                "cedar".to_string(),
                Runtime {
                    language: Requirement {
                        name: "cedar".into(),
                        constraint: Constraint::parse(">=4.0.0").unwrap(),
                    },
                    engine: Requirement {
                        name: "permguard".into(),
                        constraint: Constraint::parse(">=0.1.0 <0.2.0").unwrap(),
                    },
                },
            )]),
            partitions: BTreeMap::from([(
                "cedar".to_string(),
                Partition {
                    interfaces: Vec::new(),
                    runtime: "cedar".into(),
                    media_types: vec![MEDIA_TYPE_POLICY_CEDAR.to_string()],
                    schema: false,
                    artifacts: Vec::new(),
                    history: None,
                    input: None,
                },
            )]),
            profiles: BTreeMap::from([(
                "default".to_string(),
                Profile {
                    r#type: PROFILE_PDP_V1.into(),
                    partitions: vec!["cedar".into()],
                },
            )]),
        };
        let manifest_blob = Blob {
            media_type: MEDIA_TYPE_MANIFEST.into(),
            data: manifest.encode().expect("it encodes"),
        };
        let manifest_bytes = manifest_blob.encode().expect("a manifest encodes");
        let mut annotations = BTreeMap::new();
        annotations.insert(
            ANNOTATION_POLICY_ID.to_string(),
            derive_policy_id(source.as_bytes()),
        );
        annotations.insert(ANNOTATION_POLICY_KIND.to_string(), "policy".to_string());
        let partition = Tree {
            entries: vec![TreeEntry {
                kind: Kind::Blob,
                digest: Digest::compute(&policy_bytes),
                name: "billing-view.cedar".into(),
                annotations,
            }],
        };
        let partition_bytes = partition.encode().expect("a tree encodes");
        let root = Tree {
            entries: vec![
                TreeEntry {
                    kind: Kind::Tree,
                    digest: Digest::compute(&partition_bytes),
                    name: "cedar".into(),
                    annotations: BTreeMap::new(),
                },
                TreeEntry {
                    kind: Kind::Blob,
                    digest: Digest::compute(&manifest_bytes),
                    name: "manifest".into(),
                    annotations: BTreeMap::new(),
                },
            ],
        };
        let root_bytes = root.encode().expect("a root encodes");
        let commit = Commit {
            tree: Digest::compute(&root_bytes),
            manifest: Digest::compute(&manifest_bytes),
            predecessors: vec![],
            author: "test".into(),
            author_at: 0,
            message: "first".into(),
        };
        let commit_bytes = commit.encode().expect("a commit encodes");
        let head = Digest::compute(&commit_bytes);
        (
            vec![
                policy_bytes,
                manifest_bytes,
                partition_bytes,
                root_bytes,
                commit_bytes,
            ],
            head,
        )
    }

    /// A CBOR body that nests deeper than the decoder will walk, on every NOTP entry point.
    ///
    /// One array per byte: `0x81` repeated is a legal-looking payload that opens a level for every
    /// byte of it, comfortably inside any body limit, and a recursive decoder walks it until the
    /// stack is gone. That is a remote abort of the control plane, from an unauthenticated socket.
    ///
    /// The decoder's own limit is asserted where it lives. What is asserted here is the thing that
    /// actually matters: the **network path** answers, with a refusal, and the process is still
    /// there to answer the next request.
    #[tokio::test]
    async fn test_a_deeply_nested_body_is_refused_rather_than_taking_the_process_down() {
        let (routes, zone, ledger) = testing_routes();
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");

        // 50 001 bytes, 50 000 levels: the payload that aborted the process before the limit.
        let mut deep = vec![0x81u8; 50_000];
        deep.push(0x00);

        for path in [
            format!("{base}/push/negotiate"),
            format!("{base}/objects"),
            format!("{base}/push/commit"),
            format!("{base}/pull/negotiate"),
            format!("{base}/objects/fetch"),
        ] {
            let (status, body) = post(&routes, &path, deep.clone()).await;

            // 400: the body is well-formed CBOR framing that this decoder will not walk, which
            // is the taxonomy's status for a request that is not the contract's shape.
            assert_eq!(
                status,
                400,
                "{path} did not refuse a body it cannot read: {}",
                String::from_utf8_lossy(&body)
            );
            assert!(
                String::from_utf8_lossy(&body).contains("nests deeper"),
                "{path} refused it for some other reason: {}",
                String::from_utf8_lossy(&body)
            );
            assert!(
                String::from_utf8_lossy(&body).contains("body_rejected"),
                "{path} refused it as something other than a bad body: {}",
                String::from_utf8_lossy(&body)
            );
        }

        // Still serving: the point of the limit is that the next caller is answered.
        let request = NegotiatePushRequest {
            r#ref: "main".into(),
            new_head: build_commit().1,
            expected_ref: None,
            closure: Vec::new(),
            request_id: "push-1".into(),
        };
        let (status, _) = post(
            &routes,
            &format!("{base}/push/negotiate"),
            request.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200, "the plane stopped answering after the refusal");
    }

    /// The whole protocol over HTTP: negotiate, upload, commit, ref, pull.
    #[tokio::test]
    async fn test_push_then_pull_over_http() {
        let (routes, zone, ledger) = testing_routes();
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");
        let (objects, head) = build_commit();

        // Negotiate: everything is missing.
        let request = NegotiatePushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            closure: objects
                .iter()
                .map(|bytes| ObjectClaim {
                    digest: Digest::compute(bytes),
                    size: bytes.len() as u64,
                })
                .collect(),
            request_id: "push-1".into(),
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/push/negotiate"),
            request.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let negotiated = NegotiatePushResponse::decode(&body).expect("a response decodes");
        assert_eq!(negotiated.missing.len(), objects.len());

        // Upload the batch.
        let upload = UploadObjectsRequest {
            objects: objects.clone(),
            compression: None,
            transfer_id: negotiated.transfer_id,
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/objects"),
            upload.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        assert_eq!(
            UploadObjectsResponse::decode(&body)
                .expect("decodes")
                .received
                .len(),
            objects.len()
        );

        // Commit: counter 1, a statement comes back.
        let commit = CommitPushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            transfer_id: negotiated.transfer_id,
            request_id: "push-1".into(),
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/push/commit"),
            commit.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let committed = CommitPushResponse::decode(&body).expect("decodes");
        assert_eq!(committed.head, head);
        assert_eq!(committed.counter, 1);
        assert!(!committed.statement.is_empty());
        let first = permguard_objects::refstate::RefState::first(head.clone());
        assert_eq!(
            committed.ref_digest,
            first.ref_digest().expect("a ref digest"),
            "the answer names the first state's digest"
        );

        // The advertised ref answers.
        let request = HttpRequest::builder()
            .method("GET")
            .uri(format!("{base}/refs/main"))
            .body(Body::empty())
            .expect("a request builds");
        let answer = routes.clone().oneshot(request).await.expect("answers");
        assert_eq!(answer.status().as_u16(), 200);
        let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .expect("a body");
        let advertised = permguard_notp::GetRefResponse::decode(&bytes).expect("a ref answer");
        assert_eq!(advertised.ref_digest, committed.ref_digest);
        let statement = permguard_objects::statement::SignedHead::decode(&advertised.statement)
            .expect("a statement")
            .statement_unverified()
            .expect("a payload");
        assert_eq!(statement.ref_digest, committed.ref_digest);
        assert_eq!(statement.authority_host_id, HostId::from_bytes([0x11; 16]));
        assert_eq!(
            statement.ring_epoch, 1,
            "the ring's epoch, bound by the signer"
        );

        // Pull: full clone gets every object back, hash-verified.
        let pull = NegotiatePullRequest {
            r#ref: "main".into(),
            at: None,
            have: vec![],
            checkpoint: None,
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/pull/negotiate"),
            pull.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let negotiated = NegotiatePullResponse::decode(&body).expect("decodes");
        assert_eq!(negotiated.head, head);
        let fetch = FetchObjectsRequest {
            digests: negotiated.missing.clone(),
            accept_compression: None,
            transfer_id: negotiated.transfer_id,
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/objects/fetch"),
            fetch.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200);
        let fetched = permguard_notp::FetchObjectsResponse::decode(&body).expect("decodes");
        assert_eq!(fetched.objects.len(), negotiated.missing.len());

        // The key ring publishes the key the statement names (the HTTP
        // route lives on the plane's discovery surface, /control/keys).
    }

    /// A push is recorded by the mutation transaction its ref update runs in (WP-7.12), not by
    /// the plane's own audit handle: a handle whose sink refuses every record does not touch it.
    #[tokio::test]
    async fn test_a_push_is_recorded_by_its_mutation_transaction_not_the_planes_handle() {
        use permguard_core::{AuditEvent, AuditRecorder, AuditSink, BoxFuture};

        /// A sink that refuses every record.
        struct Refusing;

        impl AuditSink for Refusing {
            fn name(&self) -> &'static str {
                "refusing"
            }

            fn record<'a>(
                &'a self,
                _event: &'a AuditEvent<'_>,
                _policy: Option<&'a dyn permguard_core::Pseudonymizer>,
            ) -> BoxFuture<'a, Result<(), permguard_core::error::AuditError>> {
                Box::pin(async move {
                    Err(permguard_core::error::AuditError::unavailable(
                        "the trail is full",
                    ))
                })
            }
        }

        let (routes, zone, ledger) = testing_routes_with(Some(crate::testing::audit_for_tests(
            AuditRecorder::new(Arc::new(Refusing)),
        )));
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");
        let (objects, head) = build_commit();
        let negotiate = NegotiatePushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            closure: objects
                .iter()
                .map(|bytes| ObjectClaim {
                    digest: Digest::compute(bytes),
                    size: bytes.len() as u64,
                })
                .collect(),
            request_id: "push-1".into(),
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/push/negotiate"),
            negotiate.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let transfer_id = NegotiatePushResponse::decode(&body)
            .expect("a response decodes")
            .transfer_id;
        let upload = UploadObjectsRequest {
            objects,
            compression: None,
            transfer_id,
        };
        let (status, _) = post(
            &routes,
            &format!("{base}/objects"),
            upload.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 200);
        let commit = CommitPushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            transfer_id,
            request_id: "push-1".into(),
        };
        let (status, body) = post(
            &routes,
            &format!("{base}/push/commit"),
            commit.encode().expect("it encodes"),
        )
        .await;
        let body = String::from_utf8_lossy(&body);
        assert_eq!(status, 200, "{body}");
        let request = HttpRequest::builder()
            .method("GET")
            .uri(format!("{base}/refs/main"))
            .body(Body::empty())
            .expect("a request builds");
        let answer = routes.clone().oneshot(request).await.expect("answers");
        assert_eq!(answer.status().as_u16(), 200, "the push stands");
        let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .expect("a body");
        let permguard_objects::cbor::Value::Map(pairs) =
            permguard_objects::cbor::decode_canonical(&bytes).expect("canonical")
        else {
            panic!("a map");
        };
        assert_eq!(
            pairs[0],
            (
                permguard_objects::cbor::Value::Int(1),
                permguard_objects::cbor::Value::Text(head.to_string())
            ),
            "the ref names the pushed head"
        );
    }

    /// Refusals speak the shared taxonomy: unknown ledger, malformed body.
    #[tokio::test]
    async fn test_a_compressed_batch_cannot_inflate_past_the_ceiling() {
        // Decompression amplifies bytes; the batch ceiling must apply to
        // what comes OUT, while it comes out — a small wire body cannot
        // become an allocation the sender chose.
        let (routes, zone, ledger) = testing_routes();
        let base = format!("/notp/v1/zones/{zone}/ledgers/{ledger}");

        // One legal blob (well under the object limit) whose zlib form is
        // tiny; enough copies that the inflated batch passes 8 MiB.
        let blob = Blob {
            media_type: MEDIA_TYPE_POLICY_CEDAR.into(),
            data: format!(
                "permit(principal, action, resource); // {}",
                "x".repeat(512 * 1024)
            )
            .into_bytes(),
        }
        .encode()
        .expect("a blob encodes");
        let packed = permguard_objects::compress::deflate(&blob);
        let bomb = UploadObjectsRequest {
            objects: vec![packed; 32],
            compression: Some("deflate".into()),
            transfer_id: [0x7a; 16],
        };

        let (status, body) = post(
            &routes,
            &format!("{base}/objects"),
            bomb.encode().expect("it encodes"),
        )
        .await;
        // Validation on the wire: 400, the taxonomy's own status.
        assert_eq!(status, 400, "{}", String::from_utf8_lossy(&body));
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("inflates past"), "{text}");
    }

    #[tokio::test]
    async fn test_refusals_speak_the_taxonomy() {
        let (routes, zone, _) = testing_routes();

        let pull = NegotiatePullRequest {
            r#ref: "main".into(),
            at: None,
            have: vec![],
            checkpoint: None,
        };
        let (status, body) = post(
            &routes,
            &format!("/notp/v1/zones/{zone}/ledgers/ghost/pull/negotiate"),
            pull.encode().expect("it encodes"),
        )
        .await;
        assert_eq!(status, 404, "{}", String::from_utf8_lossy(&body));
        let error: serde_json::Value = serde_json::from_slice(&body).expect("json error");
        assert_eq!(error["class"], "not_found");

        let (status, body) = post(
            &routes,
            &format!("/notp/v1/zones/{zone}/ledgers/ghost/push/negotiate"),
            b"not cbor".to_vec(),
        )
        .await;
        assert_eq!(status, 400, "{}", String::from_utf8_lossy(&body));
    }

    /// The ledgers of a store that answers each read after `delay`, as an S3 bucket past its bound
    /// does: the thread that asks waits, which must never be an async worker.
    struct SlowLedgers {
        inner: Arc<dyn permguard_control_plane::store::Ledgers>,
        delay: Duration,
    }

    impl permguard_control_plane::store::Ledgers for SlowLedgers {
        fn ledger(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone: ZoneId,
            ledger: LedgerId,
        ) -> Arc<dyn permguard_control_plane::store::LedgerStore> {
            std::thread::sleep(self.delay);
            self.inner.ledger(tenant, zone, ledger)
        }

        fn remove_zone(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone: ZoneId,
        ) -> Result<bool, permguard_control_plane::store::StoreError> {
            self.inner.remove_zone(tenant, zone)
        }
    }

    /// req5 P1: behind a store that answers after its bound, more policy reads at once than the
    /// runtime has workers hold threads of the Control Plane's store pool and never a worker, so
    /// another task of the same runtime, as a surface of the same process, runs at once; a read
    /// past the pool's bound is refused at once, `overloaded` (503), and never queued.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_store_holds_the_pool_and_never_the_workers() {
        const SLOW: Duration = Duration::from_millis(1500);
        let (mut facade, zone, ledger) = testing_facade_with(None, None);
        facade.ledgers = Arc::new(SlowLedgers {
            inner: Arc::clone(&facade.ledgers),
            delay: SLOW,
        });
        facade.pool = permguard_host::blocking::Blocking::store(
            permguard_host::blocking::Store::ControlPlane,
            3,
            permguard_core::metrics::Metrics::none(),
        );
        let pool = facade.pool.clone();
        let routes = routes(facade);
        let path = format!("/notp/v1/zones/{zone}/ledgers/{ledger}/refs/main");
        permguard_host::blocking::testing::a_slow_store_holds_the_pool_and_never_the_workers(
            &pool,
            SLOW,
            permguard_core::limits::OVERLOADED,
            || {
                let (routes, path) = (routes.clone(), path.clone());
                async move { get_of(&routes, &path).await }
            },
        )
        .await;
    }
}
