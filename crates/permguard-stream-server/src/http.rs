// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The REST half: each route one call into the Host's facade, in the store pool of its listener.

use axum::extract::{Path, RawQuery, State};
use axum::response::Response;
use permguard_host_core::operations::streams::StreamQuery;
use permguard_server::host_api::Served;
use permguard_server::host_api::http::{blocking, numbers, read_query};
use permguard_server::plane::Routes;
use permguard_server::plane::routes::get;
use permguard_transport::ActorOf;

/// The REST routes of the stream reads.
pub(crate) fn routes(served: &Served) -> Routes {
    Routes::new()
        .route("/host/v1/streams", get(streams_list))
        .route(
            "/host/v1/streams/{plane}/{stream_type}/frontier",
            get(stream_frontier),
        )
        .route(
            "/host/v1/streams/{plane}/{stream_type}/records",
            get(stream_records),
        )
        .route(
            "/host/v1/streams/{plane}/{stream_type}/signers",
            get(stream_signers),
        )
        .route(
            "/host/v1/streams/{plane}/{stream_type}/subscriptions",
            get(stream_subscriptions),
        )
        .route(
            "/host/v1/streams/{plane}/{stream_type}/gaps",
            get(stream_gaps),
        )
        .route(
            "/host/v1/streams/{plane}/{stream_type}/anchors",
            get(stream_anchors),
        )
        .with_state(served.clone())
}

async fn streams_list(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    blocking(&served, move |api| api.streams_list(&actor)).await
}

/// The query of a stream read: `resource`, and for `records` `producer`, `run`, `from` and
/// `limit`.
fn stream_query(query: Option<&str>) -> StreamQuery {
    let ([resource, producer, run, from, limit], mut malformed) =
        read_query(query, ["resource", "producer", "run", "from", "limit"]);
    let [from, limit] = numbers(["from", "limit"], [from, limit], &mut malformed);
    StreamQuery {
        resource: resource.unwrap_or_default(),
        producer,
        run,
        from,
        // A limit beyond 32 bits is out of range, and refused as one.
        limit: limit.map(|limit| u32::try_from(limit).unwrap_or(0)),
        malformed,
    }
}

async fn stream_frontier(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((plane, stream_type)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = stream_query(query.as_deref());
    blocking(&served, move |api| {
        api.stream_frontier(&actor, &plane, &stream_type, &query)
    })
    .await
}

async fn stream_records(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((plane, stream_type)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = stream_query(query.as_deref());
    blocking(&served, move |api| {
        api.stream_records(&actor, &plane, &stream_type, &query)
    })
    .await
}

async fn stream_signers(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((plane, stream_type)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = stream_query(query.as_deref());
    blocking(&served, move |api| {
        api.stream_signers(&actor, &plane, &stream_type, &query)
    })
    .await
}

async fn stream_subscriptions(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((plane, stream_type)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = stream_query(query.as_deref());
    blocking(&served, move |api| {
        api.stream_subscriptions(&actor, &plane, &stream_type, &query)
    })
    .await
}

async fn stream_gaps(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((plane, stream_type)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = stream_query(query.as_deref());
    blocking(&served, move |api| {
        api.stream_gaps(&actor, &plane, &stream_type, &query)
    })
    .await
}

async fn stream_anchors(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((plane, stream_type)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = stream_query(query.as_deref());
    blocking(&served, move |api| {
        api.stream_anchors(&actor, &plane, &stream_type, &query)
    })
    .await
}
