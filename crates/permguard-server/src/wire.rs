// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How a refusal reaches either wire, once for every surface of every Plane.
//!
//! A facade answers a [`Refusal`] and never sees a status. What it means on a wire is decided in
//! `permguard-core`: the class and the code decide the HTTP status, the gRPC status and the
//! challenge. This module only renders that decision, so every surface answers the same bytes:
//!
//! | Refusal    | HTTP                                                         | gRPC metadata                |
//! | ---------- | ------------------------------------------------------------ | ---------------------------- |
//! | `Api`      | `{class, code, message}`                                     | the class and the code       |
//! | `Conflict` | the same, with the current `revision` as the last member     | the same, and the revision   |
//! | `Denied`   | `{code, message}`, and the challenge when no caller is known | the code: a denial has no class |
//!
//! The wire says what the deployment's [`Disclosure`] allows. The operator's log says everything.
//!
//! A Plane gives one thing, the name its records carry:
//!
//! ```
//! use permguard_core::{ApiError, Disclosure, ErrorClass, codes};
//! use permguard_server::wire::Wire;
//!
//! const WIRE: Wire = Wire::new("audit-plane");
//!
//! let absent = ApiError::new(ErrorClass::NotFound, codes::common::NOT_FOUND, "no such record");
//! let answer = WIRE.http_refusal(&absent.into(), Disclosure::Minimal);
//! assert_eq!(answer.status(), 404);
//! ```

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use tonic::Status;
use tonic::metadata::MetadataValue;

use permguard_core::{
    AccessDenial, ApiError, Disclosure, ErrorClass, GRPC_ERROR_CLASS, GRPC_ERROR_CODE, Refusal,
    WireError, codes,
};

/// The gRPC metadata key carrying the current revision beside a conflict.
pub const GRPC_REVISION: &str = "permguard-revision";

/// The adapter of one component: the same answers as every other, logged under its name.
#[derive(Debug, Clone, Copy)]
pub struct Wire {
    component: &'static str,
    denied: &'static str,
}

/// A refusal's body: the shared members, then the current revision when it is a conflict's.
#[derive(Serialize)]
struct Body {
    #[serde(flatten)]
    error: WireError,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<u64>,
}

impl Wire {
    /// The adapter whose records name `component`.
    pub const fn new(component: &'static str) -> Self {
        Self {
            component,
            denied: "api.denied",
        }
    }

    /// The same adapter, its denials recorded as `event`: the Data Plane's are `authz.denied`,
    /// since what it denies is an evaluation.
    pub const fn denials_named(self, event: &'static str) -> Self {
        Self {
            denied: event,
            ..self
        }
    }

    /// Any refusal, over HTTP.
    pub fn http_refusal(&self, refusal: &Refusal, disclosure: Disclosure) -> Response {
        match refusal {
            Refusal::Api(error) => self.http_error(error, disclosure),
            Refusal::Conflict { error, revision } => {
                self.http_error_at(error, Some(*revision), disclosure)
            }
            Refusal::Denied(denial) => self.http_denial(denial),
        }
    }

    /// Any refusal, over gRPC.
    pub fn grpc_refusal(&self, refusal: &Refusal, disclosure: Disclosure) -> Status {
        match refusal {
            Refusal::Api(error) => self.grpc_error(error, disclosure),
            Refusal::Conflict { error, revision } => {
                self.grpc_error_at(error, Some(*revision), disclosure)
            }
            Refusal::Denied(denial) => self.grpc_denial(denial),
        }
    }

    /// A domain refusal over HTTP: its class's status and the shared body.
    pub fn http_error(&self, error: &ApiError, disclosure: Disclosure) -> Response {
        self.http_error_at(error, None, disclosure)
    }

    /// A domain refusal over gRPC: its status, the class and the code as metadata.
    pub fn grpc_error(&self, error: &ApiError, disclosure: Disclosure) -> Status {
        self.grpc_error_at(error, None, disclosure)
    }

    /// A denial over HTTP: the closed `{code, message}` body, the same whether what was named
    /// exists or not; `401` carries its challenge.
    pub fn http_denial(&self, denial: &AccessDenial) -> Response {
        self.record_denial(denial);
        let status = StatusCode::from_u16(denial.http_status()).unwrap_or(StatusCode::FORBIDDEN);
        let mut response = (status, Json(denial.on_the_wire())).into_response();
        if let Some(challenge) = denial.challenge() {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(challenge),
            );
        }
        response
    }

    /// A denial over gRPC: its status and the code as metadata; a denial has no class, so none
    /// travels.
    pub fn grpc_denial(&self, denial: &AccessDenial) -> Status {
        self.record_denial(denial);
        let mut status = Status::new(
            tonic::Code::from(denial.grpc_code().number()),
            denial.message().to_owned(),
        );
        state(&mut status, GRPC_ERROR_CODE, denial.code());
        status
    }

    fn http_error_at(
        &self,
        error: &ApiError,
        revision: Option<u64>,
        disclosure: Disclosure,
    ) -> Response {
        self.record(error);
        let status =
            StatusCode::from_u16(error.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = Body {
            error: error.on_the_wire(disclosure),
            revision,
        };
        (status, Json(body)).into_response()
    }

    fn grpc_error_at(
        &self,
        error: &ApiError,
        revision: Option<u64>,
        disclosure: Disclosure,
    ) -> Status {
        self.record(error);
        let mut status = Status::new(
            tonic::Code::from(error.grpc_code().number()),
            error.disclosed_message(disclosure),
        );
        state(&mut status, GRPC_ERROR_CLASS, error.class().as_str());
        state(&mut status, GRPC_ERROR_CODE, error.code());
        if let Some(revision) = revision {
            state(&mut status, GRPC_REVISION, &revision.to_string());
        }
        status
    }

    /// The operator's copy of a refusal, whatever the wire says. `error` for what is this
    /// process's own failure, which should wake somebody; `debug` for what the caller caused.
    ///
    /// What [`routine`] names is `debug` whatever its class.
    fn record(&self, error: &ApiError) {
        match error.class() {
            ErrorClass::Internal | ErrorClass::Unavailable if !routine(error) => tracing::error!(
                event.name = "api.failed",
                component = self.component,
                error.class = error.class().as_str(),
                error.code = error.code(),
                error.message = %error.disclosed_message(Disclosure::Full),
                "an api call failed inside the server"
            ),
            _ => tracing::debug!(
                event.name = "api.refused",
                component = self.component,
                error.class = error.class().as_str(),
                error.code = error.code(),
                error.message = %error.disclosed_message(Disclosure::Full),
                "an api call was refused"
            ),
        }
    }

    fn record_denial(&self, denial: &AccessDenial) {
        tracing::debug!(
            event.name = self.denied,
            component = self.component,
            error.code = denial.code(),
            "an api call was denied"
        );
    }
}

/// Whether the server refuses with `error` on purpose, once for each request, so that a caller that
/// insists would fill the log: a route this build does not serve, a principal over its bound, and
/// a request past what the surface or its store pool takes, which `surface.shed` already says once.
fn routine(error: &ApiError) -> bool {
    matches!(
        error.code(),
        codes::host::NOT_SERVED_YET | codes::host::PRINCIPAL_BOUND_EXCEEDED
    ) || error.message() == permguard_core::limits::OVERLOADED
}

/// Adds one entry to `status`. The names and the values are this product's own, always text
/// metadata can carry.
fn state(status: &mut Status, name: &'static str, value: &str) {
    if let Ok(value) = MetadataValue::try_from(value) {
        status.metadata_mut().insert(name, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_made_on_purpose_is_routine_and_a_failure_is_not() {
        let unavailable =
            |code, message: &str| ApiError::new(ErrorClass::Unavailable, code, message);
        for error in [
            unavailable(codes::host::NOT_SERVED_YET, "later"),
            unavailable(codes::host::PRINCIPAL_BOUND_EXCEEDED, "slow down"),
            unavailable(
                codes::common::UNAVAILABLE,
                permguard_core::limits::OVERLOADED,
            ),
        ] {
            assert!(routine(&error), "{error}");
        }
        assert!(!routine(&unavailable(
            codes::common::UNAVAILABLE,
            "the store does not answer"
        )));
    }
}
