// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Plane's HTTP routes: its business, and the discovery every Plane answers, which the kit
//! writes.
//!
//! | Route                                 | Answers                                           |
//! | ------------------------------------- | ------------------------------------------------- |
//! | `GET /fixture/v1/ping`                | the configured greeting and the build's version   |
//! | `POST /fixture/v1/receipts`           | a compact JWS under the Plane's ring, audited     |
//! | `GET /fixture/v1/receipts`            | how many receipts the Plane issued, ever          |
//! | `GET /.well-known/server-configuration` | the Plane's own discovery document              |
//! | `GET /fixture-plane/v1/keys`          | the public keys its receipts verify under         |
//!
//! A receipt is handed to a caller holding `fixture.receipt.issue` on `plane/fixture` alone; the
//! last two routes are the kit's, [`plane_discovery_routes`].

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use permguard_core::authz::Resource;
use permguard_core::{PlaneContext, Subject};
use permguard_host::authz::Authorization;
use permguard_host::composition::{AuditHandle, Jws, Registration, Signer, StreamProducer};
use permguard_server::plane::routes::{Routes, get, post};
use permguard_server::plane::{
    ActorOf, PlaneKeys, PlaneName, plane_configuration, plane_discovery_routes,
};

use crate::evidence::{FixtureAudit, RECEIPT_ISSUED, RING, ReceiptV1};
use crate::journal;
use crate::receipts::Receipts;
use crate::settings::FixtureSettings;

/// The Plane as discovery and logs name it.
pub const PLANE_ID: PlaneName = PlaneName::new(crate::PLANE, crate::COMPONENT);

/// What the routes answer from: read once, when the Host composes the Plane.
#[derive(Clone)]
struct Served {
    greeting: String,
    version: String,
    signer: Option<Arc<Signer<ReceiptV1>>>,
    audit: Option<AuditHandle<FixtureAudit>>,
    receipts: Option<Arc<Receipts>>,
    lines: Option<StreamProducer>,
    /// Whether each receipt has a line in the Plane's stream.
    writes_lines: bool,
    authorization: Arc<Authorization>,
}

/// Every route, with the handles the Host answered for the Plane's declaration. A handle the
/// Plane declared is always answered by a Host that registered it; with no Host, the Plane serves
/// its business, signs and records nothing, and authorizes nobody.
pub fn routes(context: &PlaneContext<'_>) -> Routes {
    let config = context.config();
    let settings = config
        .section::<FixtureSettings>()
        .cloned()
        .unwrap_or_default();
    let registration = context.handles::<Registration>();
    let signer = registration
        .as_ref()
        .and_then(|registration| registration.signer::<ReceiptV1>().ok().flatten());
    let keys = registration
        .as_ref()
        .and_then(|registration| registration.public_keys(RING).ok().flatten())
        .map(|keys| Arc::new(keys) as PlaneKeys);
    let audit = registration
        .as_ref()
        .and_then(|registration| registration.audit::<FixtureAudit>().ok().flatten());
    let lines = registration
        .as_ref()
        .and_then(|registration| registration.stream_producer(journal::STREAM).ok().flatten());
    let authorization = registration.as_ref().map_or_else(
        || Arc::new(Authorization::closed()),
        |registration| registration.authorization(),
    );

    let served = Served {
        greeting: settings.greeting,
        version: config.version().to_owned(),
        signer: signer.map(Arc::new),
        audit,
        receipts: context.state::<Receipts>(),
        lines,
        writes_lines: journal::written(config),
        authorization,
    };

    Routes::new()
        .route("/fixture/v1/ping", get(ping))
        .route("/fixture/v1/receipts", post(receipt).get(receipts))
        .with_state(served)
        .merge(plane_discovery_routes(
            PLANE_ID,
            plane_configuration(config, PLANE_ID),
            context.health(),
            keys,
            // The Host composes the ring and holds its public set in memory: no store call.
            None,
        ))
}

async fn ping(State(served): State<Served>) -> String {
    format!("{} {}", served.greeting, served.version)
}

/// How many receipts the Plane issued, ever.
async fn receipts(State(served): State<Served>) -> Response {
    let Some(receipts) = served.receipts else {
        return NOT_COMPOSED.into_response();
    };
    match tokio::task::spawn_blocking(move || receipts.issued()).await {
        Ok(Ok(issued)) => Json(serde_json::json!({ "issued": issued })).into_response(),
        Ok(Err(error)) => {
            tracing::warn!(error = %error, "the count could not be read");
            (StatusCode::SERVICE_UNAVAILABLE, "the count was not read\n").into_response()
        }
        Err(error) => {
            tracing::warn!(error = %error, "the count could not be read");
            (StatusCode::INTERNAL_SERVER_ERROR, "the count failed\n").into_response()
        }
    }
}

/// What a route answers when no Host composed the Plane.
const NOT_COMPOSED: (StatusCode, &str) = (
    StatusCode::SERVICE_UNAVAILABLE,
    "no Host composed the receipt's ring, audit, count and stream\n",
);

/// Signs a receipt for a caller holding [`crate::ISSUE_RECEIPT`] on the Plane, and records who
/// asked. Authorized before anything else runs: a token's scope or a public grant, as the Host
/// decides. A receipt the trail does not hold is not handed back: the audit is written first, then
/// the count and its line in the Plane's stream, and any one refused fails the request.
async fn receipt(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    let principal = match served.authorization.authorize_by(
        &actor,
        crate::ISSUE_RECEIPT.name,
        &Resource::plane(crate::PLANE),
    ) {
        Ok(principal) => principal,
        Err(denial) => {
            let status =
                StatusCode::from_u16(denial.http_status()).unwrap_or(StatusCode::FORBIDDEN);
            return (status, Json(denial.on_the_wire())).into_response();
        }
    };
    let (Some(signer), Some(audit), Some(receipts)) = (
        served.signer.as_ref(),
        served.audit.as_ref(),
        served.receipts.as_ref(),
    ) else {
        return NOT_COMPOSED.into_response();
    };
    let lines = served.lines.clone();
    if served.writes_lines && lines.is_none() {
        return NOT_COMPOSED.into_response();
    }

    let payload = serde_json::json!({
        "greeting": served.greeting,
        "issued_at": signer.signing_time(),
    })
    .to_string();

    // The principal as the trail names it: its typed form written out.
    let named = principal.to_string();
    let subject = if principal.is_anonymous() {
        Subject::Anonymous
    } else {
        Subject::Principal(&named)
    };
    if let Err(error) = audit.record(RECEIPT_ISSUED, subject).await {
        tracing::warn!(error = %error, "the receipt could not be audited");
        return (StatusCode::SERVICE_UNAVAILABLE, "the audit trail refused\n").into_response();
    }

    let counting = Arc::clone(receipts);
    let counted = tokio::task::spawn_blocking(move || {
        let receipt = counting.note().map_err(|error| error.to_string())?;
        lines.map_or(Ok(()), |lines| journal::note(&lines, receipt))
    });
    match counted.await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::warn!(error = %error, "the receipt could not be counted");
            return (StatusCode::SERVICE_UNAVAILABLE, "the count was not kept\n").into_response();
        }
        Err(error) => {
            tracing::warn!(error = %error, "the receipt could not be counted");
            return (StatusCode::INTERNAL_SERVER_ERROR, "the count failed\n").into_response();
        }
    }

    match signer.sign(&Jws::<ReceiptV1>::new(payload.as_bytes())) {
        // The compact serialization: what a verifier holding the Plane's keys checks.
        Ok(signed) => (
            [(header::CONTENT_TYPE, "application/jose")],
            format!(
                "{}.{}.{}",
                signed.protected, signed.payload, signed.signature
            ),
        )
            .into_response(),
        Err(error) => {
            tracing::warn!(error = %error, "the receipt could not be signed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "the receipt could not be signed\n",
            )
                .into_response()
        }
    }
}
