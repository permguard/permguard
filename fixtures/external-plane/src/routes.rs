// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Plane's HTTP routes: its business, and the discovery every Plane answers.
//!
//! | Route                                 | Answers                                           |
//! | ------------------------------------- | ------------------------------------------------- |
//! | `GET /fixture/v1/ping`                | the configured greeting and the build's version   |
//! | `POST /fixture/v1/receipts`           | a compact JWS under the Plane's ring, audited     |
//! | `GET /.well-known/server-configuration` | the Plane's own discovery document              |
//! | `GET /fixture-plane/v1/keys`          | the public keys its receipts verify under         |

use std::sync::Arc;

use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use permguard_core::keys::{JwkSet, KEY_SET_MAX_AGE, PublicSet as _};
use permguard_core::{PlaneContext, PlaneHealth, Subject};
use permguard_host::composition::{AuditHandle, Jws, PublicKeys, Registration, Signer};
use permguard_server::plane::{PlaneConfiguration, PlaneId, plane_configuration};

use crate::evidence::{FixtureAudit, RECEIPT_ISSUED, RING, ReceiptV1};
use crate::settings::FixtureSettings;

/// The Plane as discovery and logs name it.
pub const PLANE_ID: PlaneId = PlaneId::new(crate::PLANE, crate::COMPONENT);

/// What the routes answer from: read once, when the Host composes the Plane.
#[derive(Clone)]
struct Routes {
    greeting: String,
    version: String,
    document: PlaneConfiguration,
    health: PlaneHealth,
    signer: Option<Arc<Signer<ReceiptV1>>>,
    keys: Option<Arc<PublicKeys>>,
    audit: Option<AuditHandle<FixtureAudit>>,
}

/// Every route, with the handles the Host answered for the Plane's declaration. A handle the
/// Plane declared is always answered by a Host that registered it; with no Host, the Plane serves
/// its business and signs and records nothing.
pub fn router(context: &PlaneContext<'_>) -> Router {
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
        .and_then(|registration| registration.public_keys(RING).ok().flatten());
    let audit = registration
        .as_ref()
        .and_then(|registration| registration.audit::<FixtureAudit>().ok().flatten());

    let routes = Routes {
        greeting: settings.greeting,
        version: config.version().to_owned(),
        document: plane_configuration(config, PLANE_ID),
        health: context.health(),
        signer: signer.map(Arc::new),
        keys: keys.map(Arc::new),
        audit,
    };

    Router::new()
        .route("/fixture/v1/ping", get(ping))
        .route("/fixture/v1/receipts", post(receipt))
        .route("/.well-known/server-configuration", get(configuration))
        .route("/fixture-plane/v1/keys", get(keys_route))
        .with_state(routes)
}

async fn ping(State(routes): State<Routes>) -> String {
    format!("{} {}", routes.greeting, routes.version)
}

/// Signs a receipt and records that it did. A receipt the trail does not hold is not handed
/// back: the audit is written first, and a refused one fails the request.
async fn receipt(State(routes): State<Routes>) -> Response {
    let (Some(signer), Some(audit)) = (routes.signer.as_ref(), routes.audit.as_ref()) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "no Host composed the receipt's ring and audit\n",
        )
            .into_response();
    };

    let payload = serde_json::json!({
        "greeting": routes.greeting,
        "issued_at": signer.signing_time(),
    })
    .to_string();

    if let Err(error) = audit
        .record(RECEIPT_ISSUED, Subject::System(crate::COMPONENT))
        .await
    {
        tracing::warn!(error = %error, "the receipt could not be audited");
        return (StatusCode::SERVICE_UNAVAILABLE, "the audit trail refused\n").into_response();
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

/// The Plane's own document, with its lifecycle phase as it is now.
async fn configuration(State(routes): State<Routes>) -> Json<PlaneConfiguration> {
    let mut document = routes.document;
    document.state = routes.health.phase().as_str().to_owned();
    Json(document)
}

/// The keys the receipts verify under; a ring that cannot be read is a `503`, never an empty set.
async fn keys_route(State(routes): State<Routes>) -> Response {
    let Some(keys) = routes.keys.as_ref() else {
        return Json(JwkSet::new(Vec::new())).into_response();
    };
    match keys.public_keys() {
        Ok(published) => (
            [(
                header::CACHE_CONTROL,
                format!("max-age={}", KEY_SET_MAX_AGE.as_secs()),
            )],
            Json(JwkSet::new(published)),
        )
            .into_response(),
        Err(error) => {
            tracing::warn!(error = %error, "the receipt ring could not be read");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "the signing ring could not be read\n",
            )
                .into_response()
        }
    }
}
