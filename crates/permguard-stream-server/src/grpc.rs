// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard.stream.v1.StreamService`, each rpc one call into the facade the REST routes call; bytes
//! the facade answers base64url travel raw. `ShipStreamBatch` is not served: batches travel on the
//! membership's task transport (owner decision of 2026-10-17).

use permguard_contracts::stream::v1;
use permguard_contracts::stream::v1::stream_service_server::{StreamService, StreamServiceServer};
use permguard_host_core::operations::streams::{AnchorView, StreamQuery};
use permguard_server::host_api::Served;
use permguard_server::host_api::grpc::{blank, raw};
use tonic::{Request, Response, Status};

type Answer<T> = Result<Response<T>, Status>;

/// The stream reads over gRPC.
#[derive(Clone)]
pub struct Streams(Served);

/// The service, as `served` is.
pub fn service(served: &Served) -> StreamServiceServer<Streams> {
    StreamServiceServer::new(Streams(served.clone()))
}

#[tonic::async_trait]
impl StreamService for Streams {
    async fn list_streams(
        &self,
        request: Request<v1::ListStreamsRequest>,
    ) -> Answer<v1::ListStreamsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let streams = self
            .0
            .blocking(move |api| api.streams_list(&actor))
            .await?
            .streams;
        Ok(Response::new(v1::ListStreamsResponse {
            streams: streams
                .into_iter()
                .map(|stream| v1::StreamDescriptor {
                    plane: stream.plane,
                    stream_type: stream.stream_type,
                    version: stream.version,
                    role: stream.role,
                    retention: stream.retention,
                    ring: stream.ring,
                    task: stream.task,
                    resources: stream
                        .resources
                        .into_iter()
                        .map(|resource| v1::StreamResource {
                            resource: resource.resource,
                            state: resource.state,
                            collected: resource.collected,
                        })
                        .collect(),
                })
                .collect(),
        }))
    }

    async fn get_stream_frontier(
        &self,
        request: Request<v1::GetStreamFrontierRequest>,
    ) -> Answer<v1::GetStreamFrontierResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let request = request.into_inner();
        let frontier = self
            .0
            .blocking(move |api| {
                api.stream_frontier(
                    &actor,
                    &request.plane,
                    &request.stream_type,
                    &query(request.resource),
                )
            })
            .await?;
        Ok(Response::new(v1::GetStreamFrontierResponse {
            resource: frontier.resource,
            producer: frontier
                .producer
                .into_iter()
                .map(|run| v1::StreamProducerRun {
                    run: run.run,
                    ended: run.ended,
                    last_seq: run.last_seq,
                    sealed: run.sealed,
                    acknowledged: run.acknowledged,
                    low_watermark: run.low_watermark,
                })
                .collect(),
            consumer: frontier
                .consumer
                .into_iter()
                .map(|run| v1::StreamConsumerRun {
                    producer: run.producer.hex(),
                    run: run.run,
                    acked: run.acked,
                    oldest_retained: run.oldest_retained,
                })
                .collect(),
        }))
    }

    async fn list_stream_records(
        &self,
        request: Request<v1::ListStreamRecordsRequest>,
    ) -> Answer<v1::ListStreamRecordsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let request = request.into_inner();
        let page = self
            .0
            .blocking(move |api| {
                api.stream_records(
                    &actor,
                    &request.plane,
                    &request.stream_type,
                    &StreamQuery {
                        resource: request.resource,
                        producer: blank(request.producer),
                        run: blank(request.run),
                        from: request.from,
                        limit: request.limit,
                        malformed: None,
                    },
                )
            })
            .await?;
        Ok(Response::new(v1::ListStreamRecordsResponse {
            resource: page.resource,
            run: page.run,
            records: page
                .records
                .into_iter()
                .map(|record| {
                    Ok(v1::StreamRecord {
                        seq: record.seq,
                        record: raw(&record.record)?,
                        digest: record.digest,
                    })
                })
                .collect::<Result<_, Status>>()?,
            next: page.next,
            gap: page
                .gap
                .map(|gap| {
                    Ok::<_, Status>(v1::StreamGap {
                        low_watermark: gap.low_watermark,
                        anchor: Some(stream_anchor(gap.anchor)?),
                    })
                })
                .transpose()?,
        }))
    }

    async fn list_stream_signers(
        &self,
        request: Request<v1::ListStreamSignersRequest>,
    ) -> Answer<v1::ListStreamSignersResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let request = request.into_inner();
        let runs = self
            .0
            .blocking(move |api| {
                api.stream_signers(
                    &actor,
                    &request.plane,
                    &request.stream_type,
                    &query(request.resource),
                )
            })
            .await?
            .runs;
        Ok(Response::new(v1::ListStreamSignersResponse {
            runs: runs
                .into_iter()
                .map(|run| v1::StreamRunSigners {
                    role: run.role,
                    producer: run.producer.hex(),
                    run: run.run,
                    spans: run
                        .spans
                        .into_iter()
                        .map(|span| v1::StreamSpan {
                            from_seq: span.from_seq,
                            kid: span.kid,
                            jwk: span.jwk,
                        })
                        .collect(),
                })
                .collect(),
        }))
    }

    async fn list_stream_subscriptions(
        &self,
        request: Request<v1::ListStreamSubscriptionsRequest>,
    ) -> Answer<v1::ListStreamSubscriptionsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let request = request.into_inner();
        let subscriptions = self
            .0
            .blocking(move |api| {
                api.stream_subscriptions(
                    &actor,
                    &request.plane,
                    &request.stream_type,
                    &query(request.resource),
                )
            })
            .await?
            .subscriptions;
        Ok(Response::new(v1::ListStreamSubscriptionsResponse {
            subscriptions: subscriptions
                .into_iter()
                .map(|subscription| v1::StreamSubscription {
                    membership: subscription.membership,
                    task: subscription.task,
                    required: subscription.required,
                    state: subscription.state,
                    reason: subscription.reason,
                    acked: subscription
                        .acked
                        .into_iter()
                        .map(|ack| v1::StreamRunAck {
                            run: ack.run,
                            acked: ack.acked,
                        })
                        .collect(),
                })
                .collect(),
        }))
    }

    async fn list_stream_gaps(
        &self,
        request: Request<v1::ListStreamGapsRequest>,
    ) -> Answer<v1::ListStreamGapsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let request = request.into_inner();
        let gaps = self
            .0
            .blocking(move |api| {
                api.stream_gaps(
                    &actor,
                    &request.plane,
                    &request.stream_type,
                    &query(request.resource),
                )
            })
            .await?
            .gaps;
        Ok(Response::new(v1::ListStreamGapsResponse {
            gaps: gaps
                .into_iter()
                .map(|gap| v1::StreamGapEntry {
                    role: gap.role,
                    producer: gap.producer.hex(),
                    run: gap.run,
                    low_watermark: gap.low_watermark,
                })
                .collect(),
        }))
    }

    async fn list_stream_anchors(
        &self,
        request: Request<v1::ListStreamAnchorsRequest>,
    ) -> Answer<v1::ListStreamAnchorsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let request = request.into_inner();
        let anchors = self
            .0
            .blocking(move |api| {
                api.stream_anchors(
                    &actor,
                    &request.plane,
                    &request.stream_type,
                    &query(request.resource),
                )
            })
            .await?
            .anchors;
        Ok(Response::new(v1::ListStreamAnchorsResponse {
            anchors: anchors
                .into_iter()
                .map(stream_anchor)
                .collect::<Result<_, Status>>()?,
        }))
    }
}

/// The query of a stream read naming only its resource.
fn query(resource: String) -> StreamQuery {
    StreamQuery {
        resource,
        ..StreamQuery::default()
    }
}

/// An anchor as gRPC carries it: its CBOR raw.
fn stream_anchor(anchor: AnchorView) -> Result<v1::StreamAnchor, Status> {
    Ok(v1::StreamAnchor {
        role: anchor.role,
        producer: anchor.producer.hex(),
        run: anchor.run,
        through: anchor.through,
        low_watermark: anchor.low_watermark,
        terminal_head: anchor.terminal_head,
        covering: anchor.covering,
        anchor: raw(&anchor.anchor)?,
    })
}
