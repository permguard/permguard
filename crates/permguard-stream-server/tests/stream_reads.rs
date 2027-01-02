// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The reads of a Host's streams on its Operations API: both transports answer the same vectors
//! through one facade, each answer is what `contracts/` states, and nobody reads without a grant.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::sync::Arc;

use permguard_conformance::contracts::stream_v1;
use permguard_conformance::parity::{Outcome, assert_parity, serve};
use permguard_core::identifier::HostId;
use permguard_core::{Disclosure, codes};
use permguard_host::api::streams::StreamReads;
use permguard_host::api::{Answers, HostApi};
use permguard_host::blocking::Store;
use permguard_host_core::operations::streams::{
    AnchorView, ConsumerRun, Frontier, GapEntry, GapView, ProducerRun, RecordPage, RecordView,
    ResourceState, RunAck, RunSigners, SpanView, StreamView, SubscriptionView,
};
use permguard_server::host_api::{self, Served};
use permguard_server::plane::Routes;
use permguard_server::plane::admission::{Stated, admitted};
use permguard_transport::ActorLayer;
use tower::ServiceExt as _;

#[path = "../../permguard-server/tests/support/operations.rs"]
mod support;

use support::{
    ADMIN, Bearers, MINTED, STRANGER, Transport, Walked, grpc_status_as, host_with, reduced_grpc,
    walk,
};

/// What the routes over a Host of its streams alone read.
fn served(tag: &str) -> Served {
    let (api, _) = host_with(tag, |_, _| {
        vec![Answers {
            streams: Some(Arc::new(FixedStreams)),
            ..Answers::default()
        }]
    });

    over(api)
}

fn over(api: Arc<HostApi>) -> Served {
    Served::new(
        api,
        Disclosure::Minimal,
        permguard_host::blocking::for_tests(Store::OperationsApi),
    )
}

/// The stream reads alone, behind the authentication boundary.
fn reads(tag: &str) -> axum::Router {
    permguard_stream_server::routes(&served(tag))
        .into_router()
        .layer(ActorLayer::new(Arc::new(Bearers)))
}

/// A stream engine answering one decision stream on `plane/data/tenant/platform/profile/native/zone/z/ledger/l`, its producer's
/// prefix through 4 deleted (WP-5.7a).
struct FixedStreams;

const RUN: &str = "0123456789abcdef0123456789abcdef";
const PRODUCER: HostId = HostId::from_bytes([
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
]);

fn fixed_anchor() -> AnchorView {
    AnchorView {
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

impl StreamReads for FixedStreams {
    fn list(&self) -> Result<Vec<StreamView>, String> {
        Ok(vec![StreamView {
            plane: "data".to_owned(),
            stream_type: "decisions".to_owned(),
            version: 1,
            role: "producer".to_owned(),
            retention: "evidence".to_owned(),
            ring: "data.attest".to_owned(),
            task: Some("decisions.ship".to_owned()),
            resources: vec![ResourceState {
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
    ) -> Result<Option<Frontier>, String> {
        if (plane, stream_type) != ("data", "decisions") {
            return Ok(None);
        }
        Ok(Some(Frontier {
            resource: resource.to_owned(),
            producer: vec![ProducerRun {
                run: RUN.to_owned(),
                ended: false,
                last_seq: 8,
                sealed: 8,
                acknowledged: Some(6),
                low_watermark: 5,
            }],
            consumer: vec![ConsumerRun {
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
    ) -> Result<Option<RecordPage>, String> {
        if (plane, stream_type) != ("data", "decisions") {
            return Ok(None);
        }
        let first = from.max(5);
        let records: Vec<_> = (first..=8)
            .take(limit)
            .map(|seq| RecordView {
                seq,
                record: "cjE".to_owned(),
                digest: format!("sha256:{}", "b".repeat(64)),
            })
            .collect();
        Ok(Some(RecordPage {
            resource: resource.to_owned(),
            run: RUN.to_owned(),
            next: records
                .last()
                .map(|record| record.seq + 1)
                .filter(|next| *next <= 8),
            records,
            gap: (from < 5).then(|| GapView {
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
    ) -> Result<Option<Vec<RunSigners>>, String> {
        Ok(((plane, stream_type) == ("data", "decisions")).then(|| {
            vec![RunSigners {
                role: "producer".to_owned(),
                producer: PRODUCER,
                run: RUN.to_owned(),
                spans: vec![SpanView {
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
    ) -> Result<Option<Vec<SubscriptionView>>, String> {
        Ok(((plane, stream_type) == ("data", "decisions")).then(|| {
            vec![SubscriptionView {
                membership: "0198f2aa-0000-7000-8000-000000000001".to_owned(),
                task: "decisions".to_owned(),
                required: true,
                state: "active".to_owned(),
                reason: None,
                acked: vec![RunAck {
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
    ) -> Result<Option<Vec<GapEntry>>, String> {
        Ok(((plane, stream_type) == ("data", "decisions")).then(|| {
            vec![GapEntry {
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
    ) -> Result<Option<Vec<AnchorView>>, String> {
        Ok(((plane, stream_type) == ("data", "decisions")).then(|| vec![fixed_anchor()]))
    }
}

impl Transport {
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
}

/// Every read, named, with what this transport answered.
async fn script(transport: &Transport) -> Vec<(&'static str, Outcome)> {
    let admin = Some(ADMIN);
    let mut steps = Vec::new();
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

    steps
}

/// The vectors of the common envelope: the same script, once per transport, every step the same
/// outcome.
#[tokio::test(flavor = "multi_thread")]
async fn both_transports_answer_the_same_reads() {
    let rest = Transport::Rest(reads("streams-rest"));
    let served = serve(
        axum::Router::new(),
        tonic::service::Routes::from(reads("streams-grpc")),
    );
    let grpc = Transport::Grpc(served.grpc);

    let (over_rest, over_grpc) = (script(&rest).await, script(&grpc).await);
    assert_eq!(over_rest.len(), over_grpc.len());
    for ((case, rest), (_, grpc)) in over_rest.into_iter().zip(over_grpc) {
        assert_parity(case, rest.masked(MINTED), grpc.masked(MINTED));
    }
}

/// Each answer is an instance of its schema in `streams.json`, and each refusal names its code
/// there, before parity could pass with two identical mistakes.
#[tokio::test]
async fn every_read_answers_as_its_contract_states() {
    use codes::{common, stream};
    use permguard_conformance::schema::Document;

    let document = Document::load("streams.json");
    for (case, outcome) in script(&Transport::Rest(reads("streams-schemas"))).await {
        let refused = |class: &str, code: &str| Outcome::Refused {
            class: class.to_owned(),
            code: code.to_owned(),
        };
        let schema = match case {
            "list the streams" => "StreamList",
            "read a stream's frontier" => "StreamFrontier",
            "read a stream's records" | "read a stream's records below its low watermark" => {
                "StreamRecordPage"
            }
            "read a stream's signers" => "StreamSignerList",
            "read a stream's subscriptions" => "StreamSubscriptionList",
            "read a stream's gaps" => "StreamGapList",
            "read a stream's anchors" => "StreamAnchorList",
            "read a stream's records with a limit out of range"
            | "read a stream's frontier out of the grammar" => {
                assert_eq!(
                    outcome,
                    refused("validation", common::INVALID_ARGUMENT),
                    "{case}"
                );
                continue;
            }
            "read an unknown stream's frontier" => {
                assert_eq!(
                    outcome,
                    refused("not_found", stream::STREAM_UNKNOWN),
                    "{case}"
                );
                continue;
            }
            // Of a stream it may not read, a stranger is told nothing: not that there is none.
            "read a stream's frontier as a stranger"
            | "read an unknown stream's frontier as a stranger" => {
                assert_eq!(outcome, refused("", common::FORBIDDEN), "{case}");
                continue;
            }
            other => panic!("`{other}` names no schema"),
        };
        let Outcome::Answered(value) = &outcome else {
            panic!("`{case}` was refused: {outcome:?}")
        };
        document.check_json(schema, value);
    }
}

/// G5 (WP-8.1): every route `streams.json` and `stream.proto` state, asked as nobody, as a
/// principal without a grant and as the administrator.
#[tokio::test(flavor = "multi_thread")]
async fn every_read_refuses_nobody_and_strangers_and_admits_the_administrator() {
    let router = reads("streams-walk");
    let (walked, rpcs) = walk(
        &router,
        &router,
        &Walked {
            documents: &["streams.json"],
            protos: &[(
                "permguard.stream.v1",
                "proto/permguard/stream/v1/stream.proto",
            )],
            open: &[],
            outside: &[],
            on_the_peer_api: &[],
        },
    )
    .await;
    assert_eq!((walked, rpcs), (7, 7), "the reads walked");
}

/// BUG-0167: a parameter no read names is `invalid_argument` to a caller holding its grant only.
#[tokio::test]
async fn a_malformed_query_is_invalid_to_the_admitted_and_denied_to_everyone_else() {
    let transport = Transport::Rest(reads("streams-malformed"));
    for (who, class, code) in [
        (Some(ADMIN), "validation", codes::common::INVALID_ARGUMENT),
        (Some(STRANGER), "", codes::common::FORBIDDEN),
        (None, "", codes::common::UNAUTHENTICATED),
    ] {
        let path = "/host/v1/streams/data/decisions/frontier?resource=host&unknown=1";
        let expected = Outcome::Refused {
            class: class.to_owned(),
            code: code.to_owned(),
        };
        assert_eq!(
            transport.rest("GET", path, who, None).await,
            expected,
            "{who:?}"
        );
    }
}

/// D-040: the reads are on the Operations API of a Host a Plane brought them to, each stated by
/// their own contract, and on no other.
#[tokio::test]
async fn the_operations_api_serves_the_reads_with_their_surface_alone() {
    for brought in [false, true] {
        let served = served(&format!("streams-brought-{brought}"));
        let surface = permguard_stream_server::surface();
        let (routes, contracts) = if brought {
            (
                permguard_stream_server::routes(&served),
                surface.contracts(),
            )
        } else {
            (Routes::new(), Vec::new())
        };
        let stated = Stated::of_the_host(contracts).expect("the contracts read");
        let router = admitted(
            host_api::routes(&served, None).beside(routes),
            "Operations API",
            &stated,
            Arc::clone(served.api().authorization()) as _,
        )
        .expect("the contracts state every route")
        .layer(ActorLayer::new(Arc::new(Bearers)));

        let asked = axum::http::Request::builder()
            .uri("/host/v1/streams")
            .header("authorization", format!("Bearer {ADMIN}"))
            .body(axum::body::Body::empty())
            .expect("a request");
        let answered = router.clone().oneshot(asked).await.expect("answered");
        let expected = if brought { 200 } else { 404 };
        assert_eq!(answered.status().as_u16(), expected, "REST, {brought}");

        let path = "/permguard.stream.v1.StreamService/ListStreams";
        let answered = grpc_status_as(router, path, Some(ADMIN)).await;
        let expected = if brought { "0" } else { "12" };
        assert_eq!(answered.as_deref(), Some(expected), "gRPC, {brought}");
    }
}
