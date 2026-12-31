// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The temporal interface's HTTP binding: one route, and the status codes a caller switches on.
//!
//! # Status codes
//!
//! | Situation | Answer |
//! | --- | --- |
//! | a decision, permit or deny | `200` with `{"outcome": "decided", "decision": …}` |
//! | a history-only kind, recorded | `200` with `{"outcome": "accepted"}` |
//! | the payload is not a submission, or a schema refuses it | `400` |
//! | the ledger is not served here | `404` |
//! | the event id is already recorded | `409` |
//! | the ledger cannot be served, or its stream cannot accept | `503` |
//! | this process failed | `500` |
//!
//! A deny is `200`: it is an answer. And a `409` is not a failure either — it is this interface
//! telling a caller that its retry was already dealt with, or that an id it reused means something
//! else here.
//!
//! # Why there is no `GET` for records
//!
//! A plane's event stream is a shipping buffer, not an archive: it holds what the loaded policies
//! still read and what the control plane has not yet acknowledged, and nothing more. Reading events
//! is the control plane's surface, where the history is whole. A read here would answer differently
//! depending on which plane it reached. Which key signed which stretch of what this plane shipped
//! is its Host's, `GET /host/v1/streams/{plane}/{stream_type}/signers`.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use permguard_core::{ApiError, Disclosure};
use permguard_languages::temporal::{SUBMISSION_PATH, SubmitRequest};
use permguard_server::plane::routes::{Routes, get, post};

use super::configuration;
use super::submit::Submitter;

/// The correlation header, echoed verbatim when the caller sends it.
const REQUEST_ID: &str = "x-request-id";

/// What the handlers share.
#[derive(Clone)]
pub struct Surface {
    pub submitter: std::sync::Arc<Submitter>,
    pub disclosure: Disclosure,
    /// The base URL this plane is reached at, for the configuration document.
    pub base_url: String,
    /// Who serves the interface, its build and its phase: the discovery document's common header
    /// (WP-7.4a).
    pub describer: permguard_core::stages::Describer,
    /// This PDP's identifier, as the document publishes it.
    pub pdp: String,
    /// The Host's authorization: `event.submit` on the exact ledger, before anything is read or
    /// written (WP-6.2a).
    pub authorization: std::sync::Arc<permguard_host::composition::Authorization>,
}

/// The routes the temporal interface answers.
pub fn routes(surface: Surface) -> Routes {
    // Mounted from the interface's own constants, which is also what the configuration document
    // advertises — so the document cannot name a path this plane does not answer.
    Routes::new()
        .route(SUBMISSION_PATH, post(submit))
        .route(configuration::CONFIGURATION_PATH, get(document))
        .with_state(surface)
}

async fn submit(
    State(surface): State<Surface>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    headers: HeaderMap,
    body: Result<axum::body::Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    // Bounded by the rule every surface applies: it is echoed and kept in the decision record.
    let request_id = headers
        .get(REQUEST_ID)
        .and_then(|value| value.to_str().ok())
        .and_then(permguard_core::correlation::admitted)
        .map(ToOwned::to_owned);

    // Read strictly (WP-7.5b, IFACE-06): one JSON value, no member named twice at any level, and
    // the numbers in the domain the gRPC binding reads — past ±2^53 refused
    // `value_unrepresentable`, a whole number the integer it is. What the runtime cannot
    // represent stays its own contract's (`event_value_unrepresentable`).
    const WHAT: &str = "the request body is not a valid submission";
    let read = body
        .map_err(|rejection| crate::body::malformed(format!("{WHAT}: {rejection}")))
        .and_then(|bytes| crate::body::json(&headers, &bytes, WHAT))
        .and_then(crate::body::lossless)
        .and_then(|value| {
            serde_json::from_value::<SubmitRequest>(value)
                .map_err(|error| crate::body::malformed(format!("{WHAT}: {error}")))
        });
    let request = match read {
        Ok(request) => request,
        Err(failed) => {
            return with_request_id(error(&failed, surface.disclosure), request_id.as_deref());
        }
    };

    // The shared pipeline (WP-7.5d): authorization before anything is read or written, the
    // source the occurrence is recorded under being the principal the gate authorized (WP-6.2a),
    // then the temporal handler.
    let services = crate::evaluation::Services {
        authorization: &surface.authorization,
        decider: surface.submitter.decider(),
        submitter: Some(&surface.submitter),
    };
    let asked = crate::evaluation::EvaluationRequest::temporal(request);
    let response = match crate::evaluation::evaluate(&services, &actor, asked).await {
        Ok(crate::evaluation::Answer::Temporal(answered)) => (
            StatusCode::OK,
            Json(super::submit::disclosed(*answered, surface.disclosure)),
        )
            .into_response(),
        Ok(crate::evaluation::Answer::Native(_)) => error(
            &crate::evaluation::mismatched("temporal HTTP"),
            surface.disclosure,
        ),
        Err(crate::evaluation::Refused::Denied(denial)) => crate::WIRE.http_denial(&denial),
        Err(crate::evaluation::Refused::Failed(failed)) => error(&failed, surface.disclosure),
    };

    with_request_id(response, request_id.as_deref())
}

/// What this interface offers here.
async fn document(State(surface): State<Surface>) -> Response {
    match surface
        .describer
        .header(permguard_core::domains::interface::PDP_TEMPORAL_V1ALPHA1)
    {
        Ok(header) => Json(configuration::document(
            &surface.base_url,
            &surface.pdp,
            header,
        ))
        .into_response(),
        Err(refused) => error(&refused, surface.disclosure),
    }
}

/// Turns a refusal into the answer the contract names.
fn error(failed: &ApiError, disclosure: Disclosure) -> Response {
    // An event the stream can never take is `413` over HTTP, whatever its class: a client tells
    // it from a malformed one and never retries it (BUG-0160). gRPC keeps the class's code.
    let status = if failed.code() == permguard_core::codes::pdp_temporal::EVENT_TOO_LARGE {
        StatusCode::PAYLOAD_TOO_LARGE
    } else {
        StatusCode::from_u16(failed.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    };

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

#[cfg(test)]
mod tests {
    use super::*;
    use permguard_core::ErrorClass;

    /// BUG-0160: an event the stream can never take is `413` over HTTP with the JSON error body,
    /// never the `503` a client retries; another refusal of its class keeps its class's status.
    #[tokio::test]
    async fn test_an_event_too_large_is_413_and_json() {
        let refused = ApiError::new(
            ErrorClass::Validation,
            permguard_core::codes::pdp_temporal::EVENT_TOO_LARGE,
            "this event's record takes 300000 bytes",
        );
        let answer = error(&refused, Disclosure::default());
        assert_eq!(answer.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
            .await
            .expect("the body");
        let wire: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(wire["code"], "event_too_large");
        assert_eq!(wire["class"], "validation");
        let late = ApiError::new(
            ErrorClass::Validation,
            permguard_core::codes::pdp_temporal::EVENT_TOO_LATE,
            "too late",
        );
        assert_eq!(
            error(&late, Disclosure::default()).status(),
            StatusCode::BAD_REQUEST
        );
    }
}
