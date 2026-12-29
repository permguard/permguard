// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a refusal is on each wire, byte for byte, and what the operator reads of it.
//!
//! The expected values are literals: each Plane's own adapter answered them before there was one
//! (WP-05), so a client sees no difference.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::response::Response;
use tonic::Status;
use tonic::metadata::KeyAndValueRef;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

use permguard_core::{AccessDenial, ApiError, Disclosure, ErrorClass, Refusal, codes};
use permguard_server::wire::Wire;

const WIRE: Wire = Wire::new("some-plane");

/// The kinds of thing that go wrong, each with its word on the wire, its HTTP status and its gRPC
/// status, in literals: never asked of the mapping under test.
const CLASSES: [(ErrorClass, &str, u16, i32); 5] = [
    (ErrorClass::Validation, "validation", 400, 3),
    (ErrorClass::Conflict, "conflict", 409, 9),
    (ErrorClass::NotFound, "not_found", 404, 5),
    (ErrorClass::Unavailable, "unavailable", 503, 14),
    (ErrorClass::Internal, "internal", 500, 13),
];

/// What the caller is told, and what the operator alone is told under `minimal`. The quotes and
/// the letter outside ASCII are what a body escapes and what it does not.
const MESSAGE: &str = "`acmé` is not \"there\"";
const INTERNAL: &str = "reading /srv/state: permission denied";

/// What HTTP answered, whole: its status, each of its headers and its body.
async fn answered(response: Response) -> (u16, BTreeMap<String, String>, String) {
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            let value = value.to_str().expect("a header is text");
            (name.to_string(), value.to_owned())
        })
        .collect();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the body is read");
    let body = String::from_utf8(body.to_vec()).expect("the body is text");
    (status, headers, body)
}

/// What gRPC answered, whole: its status, its message and each entry of its metadata.
fn stated(status: &Status) -> (i32, String, BTreeMap<String, String>) {
    let metadata = status
        .metadata()
        .iter()
        .map(|entry| match entry {
            KeyAndValueRef::Ascii(name, value) => {
                let value = value.to_str().expect("a value is text");
                (name.to_string(), value.to_owned())
            }
            KeyAndValueRef::Binary(name, _) => panic!("`{name}` is binary"),
        })
        .collect();
    let code = i32::from(status.code());
    (code, status.message().to_owned(), metadata)
}

fn entries(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

/// `text` as JSON writes it.
fn quoted(text: &str) -> String {
    serde_json::to_string(text).expect("text is written")
}

/// Every class with every registered code, with and without the current revision beside it, under
/// both disclosures and over both transports.
#[tokio::test]
async fn every_class_and_code_is_answered_the_same_bytes_on_both_transports() {
    let mut pairs = 0;
    for (_, code) in codes::all() {
        for (class, word, http, grpc) in CLASSES {
            // The one conflict gRPC tells from the others.
            let grpc = if (word, code) == ("conflict", "name_taken") {
                6
            } else {
                grpc
            };
            let error = ApiError::new(class, code, MESSAGE).with_internal(INTERNAL);
            for (disclosure, message) in [
                (Disclosure::Minimal, MESSAGE.to_owned()),
                (Disclosure::Full, format!("{MESSAGE}: {INTERNAL}")),
            ] {
                let members = format!(
                    r#""class":"{word}","code":"{code}","message":{}"#,
                    quoted(&message)
                );
                let json = entries(&[("content-type", "application/json")]);
                let refusal = Refusal::Api(error.clone());
                assert_eq!(
                    answered(WIRE.http_refusal(&refusal, disclosure)).await,
                    (http, json.clone(), format!("{{{members}}}")),
                    "{word}/{code}"
                );
                assert_eq!(
                    stated(&WIRE.grpc_refusal(&refusal, disclosure)),
                    (
                        grpc,
                        message.clone(),
                        entries(&[
                            ("permguard-error-class", word),
                            ("permguard-error-code", code),
                        ])
                    ),
                    "{word}/{code}"
                );
                let conflict = Refusal::Conflict {
                    error: error.clone(),
                    revision: 7,
                };
                assert_eq!(
                    answered(WIRE.http_refusal(&conflict, disclosure)).await,
                    (http, json, format!("{{{members},\"revision\":7}}")),
                    "{word}/{code} at a revision"
                );
                assert_eq!(
                    stated(&WIRE.grpc_refusal(&conflict, disclosure)),
                    (
                        grpc,
                        message,
                        entries(&[
                            ("permguard-error-class", word),
                            ("permguard-error-code", code),
                            ("permguard-revision", "7"),
                        ])
                    ),
                    "{word}/{code} at a revision"
                );
            }
            pairs += 1;
        }
    }
    assert_eq!(pairs, codes::all().len() * CLASSES.len());
}

/// Every denial with every registered code: its closed body, its status, and the challenge of a
/// `401` alone.
#[tokio::test]
async fn every_denial_is_answered_the_same_bytes_on_both_transports() {
    for (_, code) in codes::all() {
        let message = MESSAGE.to_owned();
        let challenge = match code {
            "use_dpop_nonce" => "DPoP error=\"use_dpop_nonce\"",
            "invalid_dpop_proof" | "dpop_proof_replayed" => "DPoP error=\"invalid_dpop_proof\"",
            _ => "Mutual-TLS realm=\"permguard\"",
        };
        let json = ("content-type", "application/json");
        for (denial, http, grpc, headers) in [
            (
                AccessDenial::Unauthenticated {
                    code,
                    message: message.clone(),
                },
                401,
                16,
                entries(&[json, ("www-authenticate", challenge)]),
            ),
            (
                AccessDenial::Forbidden {
                    code,
                    message: message.clone(),
                },
                403,
                7,
                entries(&[json]),
            ),
            (
                AccessDenial::Unavailable { code, message },
                503,
                14,
                entries(&[json]),
            ),
        ] {
            let body = format!(r#"{{"code":"{code}","message":{}}}"#, quoted(MESSAGE));
            let refusal = Refusal::Denied(denial);
            for disclosure in [Disclosure::Minimal, Disclosure::Full] {
                assert_eq!(
                    answered(WIRE.http_refusal(&refusal, disclosure)).await,
                    (http, headers.clone(), body.clone()),
                    "{code}"
                );
                assert_eq!(
                    stated(&WIRE.grpc_refusal(&refusal, disclosure)),
                    (
                        grpc,
                        MESSAGE.to_owned(),
                        entries(&[("permguard-error-code", code)])
                    ),
                    "{code}"
                );
            }
        }
    }
}

/// What one record said: its level and each of its fields.
type Record = (Level, BTreeMap<String, String>);

/// Keeps every record made while it is the subscriber.
#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<Record>>>);

struct Fields<'a>(&'a mut BTreeMap<String, String>);

impl Visit for Fields<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }
}

impl<S: Subscriber> Layer<S> for Kept {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut fields = BTreeMap::new();
        event.record(&mut Fields(&mut fields));
        fields.remove("message");
        let mut kept = self.0.lock().expect("the records are kept");
        kept.push((*event.metadata().level(), fields));
    }
}

/// The one record `answer` makes.
fn recorded(answer: impl Fn()) -> Record {
    let kept = Kept::default();
    let subscriber = tracing_subscriber::registry().with(kept.clone());
    tracing::subscriber::with_default(subscriber, answer);
    let mut records = kept.0.lock().expect("the records are kept");
    assert_eq!(records.len(), 1, "one refusal, one record");
    records.remove(0)
}

/// `error` for this server's own failures, `debug` for the rest and for the two answers it gives
/// on purpose; the detail always whole, whatever the wire said.
#[test]
fn a_refusal_is_recorded_at_the_level_its_cause_deserves() {
    for (class, code, level, event) in [
        (ErrorClass::Internal, "internal", Level::ERROR, "api.failed"),
        (
            ErrorClass::Unavailable,
            "unavailable",
            Level::ERROR,
            "api.failed",
        ),
        (
            ErrorClass::Validation,
            "invalid_argument",
            Level::DEBUG,
            "api.refused",
        ),
        (
            ErrorClass::Conflict,
            "conflict",
            Level::DEBUG,
            "api.refused",
        ),
        (
            ErrorClass::NotFound,
            "not_found",
            Level::DEBUG,
            "api.refused",
        ),
        (
            ErrorClass::Unavailable,
            "not_served_yet",
            Level::DEBUG,
            "api.refused",
        ),
        (
            ErrorClass::Unavailable,
            "principal_bound_exceeded",
            Level::DEBUG,
            "api.refused",
        ),
    ] {
        let refusal = Refusal::Api(ApiError::new(class, code, MESSAGE).with_internal(INTERNAL));
        let expected = (
            level,
            entries(&[
                ("event.name", event),
                ("component", "some-plane"),
                ("error.class", class.as_str()),
                ("error.code", code),
                ("error.message", &format!("{MESSAGE}: {INTERNAL}")),
            ]),
        );
        let http = recorded(|| drop(WIRE.http_refusal(&refusal, Disclosure::Minimal)));
        let grpc = recorded(|| drop(WIRE.grpc_refusal(&refusal, Disclosure::Minimal)));
        assert_eq!(http, expected, "{code} over HTTP");
        assert_eq!(grpc, expected, "{code} over gRPC");
    }
}

/// A denial is `debug`, under the name the Plane gives it.
#[test]
fn a_denial_is_recorded_under_the_name_its_plane_gives_it() {
    let denial = AccessDenial::forbidden("no");
    for (wire, event) in [
        (WIRE, "api.denied"),
        (WIRE.denials_named("authz.denied"), "authz.denied"),
    ] {
        let expected = (
            Level::DEBUG,
            entries(&[
                ("event.name", event),
                ("component", "some-plane"),
                ("error.code", "forbidden"),
            ]),
        );
        assert_eq!(recorded(|| drop(wire.http_denial(&denial))), expected);
        assert_eq!(recorded(|| drop(wire.grpc_denial(&denial))), expected);
    }
}
