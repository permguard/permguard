// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The decision endpoint's HTTP shape: routes, headers, status codes.
//!
//! Three lines per handler, because everything that can be wrong lives in
//! [`super::decide`] and everything about *saying* it lives in
//! [`crate::authz::wire`]. What is here is the interface's HTTP binding: `POST`,
//! `application/json`, `X-Request-ID` echoed, and the status codes a PEP
//! switches on.
//!
//! # Status codes
//!
//! | Situation | Answer |
//! | --- | --- |
//! | a decision, permit or deny | `200` with `{"decision": …}` |
//! | the payload is not a request | `400` |
//! | the ledger is not served here | `404` |
//! | the ledger cannot be evaluated (empty, incompatible, damaged) | `503` |
//! | this process failed | `500` |
//!
//! A deny is **never** a 4xx: it is an answer. The statuses are the taxonomy's
//! own, decided once in `permguard-core`; this surface only renders them.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use permguard_core::{ApiError, Disclosure};
use permguard_server::plane::routes::{Routes, get, post};

use super::configuration;
use super::decide::Decider;
use super::wire::{CheckRequest, TraceContext};

/// The correlation header, echoed verbatim when the caller sends it.
const REQUEST_ID: &str = "x-request-id";
/// The W3C Trace Context header, so a decision joins the request that caused it.
const TRACEPARENT: &str = "traceparent";

/// What the handlers share.
#[derive(Clone)]
pub struct Surface {
    pub decider: std::sync::Arc<Decider>,
    pub disclosure: Disclosure,
    /// The base URL this plane is reached at, for the configuration document.
    pub base_url: String,
    /// Who serves the interface, its build and its phase: the discovery document's common header
    /// (WP-7.4a).
    pub describer: permguard_core::stages::Describer,
    /// The Host's authorization: `decision.evaluate` on the exact ledger, before any policy runs.
    pub authorization: std::sync::Arc<permguard_host::composition::Authorization>,
}

/// The routes the decision endpoint answers.
pub fn routes(surface: Surface) -> Routes {
    // Mounted from the interface's own constants, which is also what the configuration document
    // advertises — so the document cannot name a path this plane does not answer.
    Routes::new()
        .route(
            permguard_languages::request::EVALUATION_PATH,
            post(evaluation),
        )
        .route(
            permguard_languages::request::EVALUATIONS_PATH,
            post(evaluations),
        )
        .route(
            permguard_languages::request::CONFIGURATION_PATH,
            get(pdp_configuration),
        )
        .with_state(surface)
}

async fn evaluation(
    State(surface): State<Surface>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    listener: Option<axum::Extension<permguard_core::authz::ListenerAuthenticates>>,
    headers: HeaderMap,
    body: Result<axum::body::Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let listener = listener.map(|axum::Extension(held)| held);
    answer(&surface, &actor, listener, &headers, body).await
}

/// The boxcarred endpoint. The same handler: a request with no `evaluations[]`
/// is a single check.
async fn evaluations(
    State(surface): State<Surface>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    listener: Option<axum::Extension<permguard_core::authz::ListenerAuthenticates>>,
    headers: HeaderMap,
    body: Result<axum::body::Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let listener = listener.map(|axum::Extension(held)| held);
    answer(&surface, &actor, listener, &headers, body).await
}

async fn answer(
    surface: &Surface,
    actor: &permguard_core::authz::Actor,
    listener: Option<permguard_core::authz::ListenerAuthenticates>,
    headers: &HeaderMap,
    body: Result<axum::body::Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    // Bounded by the rule every surface applies: it is echoed and kept in the decision record.
    let request_id = headers
        .get(REQUEST_ID)
        .and_then(|value| value.to_str().ok())
        .and_then(permguard_core::correlation::admitted)
        .map(ToOwned::to_owned);
    // The trace this request belongs to, when the caller propagated one. A
    // header, so it is read here and not in the decision path.
    let trace = headers
        .get(TRACEPARENT)
        .and_then(|value| value.to_str().ok())
        .and_then(TraceContext::parse);

    // A payload that is not JSON never reaches a policy: it is a bad request, and saying which
    // is more useful than a bare 400. Read strictly (WP-7.5b, IFACE-06): no member named twice,
    // and only the numbers both transports carry exactly.
    let request = match read(headers, body) {
        Ok(request) => request,
        Err(failed) => {
            return with_request_id(error(&failed, surface.disclosure), request_id.as_deref());
        }
    };
    // The shared pipeline (WP-7.5d): the actor authorized, then the native handler. The header
    // is the transport's way of naming the request; the body's own id wins.
    let services = crate::evaluation::Services {
        authorization: &surface.authorization,
        decider: &surface.decider,
        submitter: None,
    };
    let asked = crate::evaluation::EvaluationRequest::native(request, request_id.clone(), trace)
        .on_listener(listener);
    let response = match crate::evaluation::evaluate(&services, actor, asked).await {
        Ok(crate::evaluation::Answer::Native(answered)) => {
            (StatusCode::OK, Json(*answered)).into_response()
        }
        Ok(crate::evaluation::Answer::Temporal(_)) => error(
            &crate::evaluation::mismatched("native HTTP"),
            surface.disclosure,
        ),
        Err(crate::evaluation::Refused::Denied(denial)) => crate::WIRE.http_denial(&denial),
        Err(crate::evaluation::Refused::Failed(failed)) => error(&failed, surface.disclosure),
    };

    with_request_id(response, request_id.as_deref())
}

/// The native request in `body`: strict JSON, in the lossless scalar domain, then the contract's
/// closed shape.
fn read(
    headers: &HeaderMap,
    body: Result<axum::body::Bytes, axum::extract::rejection::BytesRejection>,
) -> Result<CheckRequest, ApiError> {
    const WHAT: &str = "the request body is not a valid payload";
    let bytes = body.map_err(|rejection| crate::body::malformed(format!("{WHAT}: {rejection}")))?;
    let value = crate::body::lossless(crate::body::json(headers, &bytes, WHAT)?)?;
    serde_json::from_value(value)
        .map_err(|error| crate::body::malformed(format!("{WHAT}: {error}")))
}

/// The `permguard.api.pdp.native.v1` configuration: what this interface offers here.
///
/// Answered as a value: the response type serializes it, so there is no path where a failure to
/// render becomes a `200` carrying an empty object.
async fn pdp_configuration(
    State(surface): State<Surface>,
    listener: Option<axum::Extension<permguard_core::authz::ListenerAuthenticates>>,
) -> Response {
    // Signing is offered only where a caller can be authenticated to address it to (BUG-0183):
    // on a listener that authenticates nobody, every signed request would be refused `401`.
    let signing = surface
        .decider
        .response_signing()
        .filter(|_| listener.is_none_or(|axum::Extension(held)| held.0));
    match surface
        .describer
        .header(permguard_core::domains::interface::PDP_NATIVE_V1)
    {
        Ok(header) => Json(configuration::configuration(
            &surface.base_url,
            header,
            surface.decider.max_evaluations(),
            signing,
        ))
        .into_response(),
        Err(refused) => error(&refused, surface.disclosure),
    }
}

/// Turns a refusal into the answer the contract names.
fn error(failed: &ApiError, disclosure: Disclosure) -> Response {
    let status =
        StatusCode::from_u16(failed.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

    (status, Json(failed.on_the_wire(disclosure))).into_response()
}

fn with_request_id(mut response: Response, request_id: Option<&str>) -> Response {
    if let Some(request_id) = request_id
        && let Ok(value) = HeaderValue::from_str(request_id)
    {
        response
            .headers_mut()
            .insert(HeaderName::from_static(REQUEST_ID), value);
    }

    response
}
