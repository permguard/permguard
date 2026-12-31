// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How a refusal decided on the transport is answered, in the caller's own protocol: a denial, a
//! surface that cannot serve, a head or a body past its bound.
//!
//! # What a refusal says
//!
//! Two denials, never interchangeable. A caller that authenticated and lacks standing is told
//! `403` with the `forbidden` body. A request that never authenticated is told `401` with the
//! `unauthenticated` body: there is nobody to name and nothing to grant. Neither answer says
//! anything about what lives behind the surface.

use axum::body::Body;
use http::{Request, Response, StatusCode};

use permguard_core::AccessDenial;

/// `response`, once the request's `body` is read and dropped. A refusal decided before the body
/// is read is the point of every refusal here; answering while the body still sits unread in the
/// socket closes the connection with a reset, and a proxy in front, a port published by Docker
/// or a load balancer, may hand the client that reset in place of the answer. The body was
/// bounded by the surface's limits before it reached any gate, so reading it costs what a
/// served request costs, and a body past the limit ends the read where the limit does.
pub(crate) async fn drained(mut body: Body, response: Response<Body>) -> Response<Body> {
    use http_body_util::BodyExt as _;

    while let Some(frame) = body.frame().await {
        if frame.is_err() {
            break;
        }
    }
    response
}

/// `response` to a refused request: over gRPC at once, over HTTP once `body` is [`drained`]. A
/// gRPC call travels on one HTTP/2 stream, which the answer ends without touching the connection
/// or anything a proxy sees, and a streaming call's body, a membership session's PeerChannel,
/// never ends by itself: reading it first would hold the refusal until the request's deadline.
pub(crate) async fn answered(body: Body, response: Response<Body>, grpc: bool) -> Response<Body> {
    if grpc {
        drop(body);
        return response;
    }
    drained(body, response).await
}

/// The answer a denial renders as, in the caller's own protocol.
///
/// Over HTTP: the denial's status, the closed `{code, message}` body serialised — never spliced —
/// and, on a `401`, the `Mutual-TLS` challenge. Over gRPC: a trailers-only answer with the
/// denial's status and its code in `permguard-error-code`; an access denial has no class, so no
/// `permguard-error-class` is sent.
pub(crate) fn refused(denial: AccessDenial, grpc: bool) -> Response<Body> {
    if grpc {
        return refused_in_grpc(&denial);
    }

    let body = serde_json::to_vec(&denial.on_the_wire()).unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() =
        StatusCode::from_u16(denial.http_status()).unwrap_or(StatusCode::FORBIDDEN);
    let headers = response.headers_mut();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    if let Some(challenge) = denial.challenge() {
        headers.insert(
            http::header::WWW_AUTHENTICATE,
            http::HeaderValue::from_static(challenge),
        );
    }

    response
}

/// A domain refusal of class `unavailable` with the generic code, in the caller's protocol: the
/// shared `{class, code, message}` body with `503` over HTTP, a trailers-only `UNAVAILABLE` with
/// `permguard-error-class` and `permguard-error-code` over gRPC (TS-4: overload is a typed `503`).
pub(crate) fn unavailable(message: &str, grpc: bool) -> Response<Body> {
    let code = permguard_core::codes::common::UNAVAILABLE;
    if grpc {
        let mut response = Response::new(Body::empty());
        let headers = response.headers_mut();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        );
        headers.insert(
            "grpc-status",
            http::HeaderValue::from_str(
                &permguard_core::GrpcCode::Unavailable.number().to_string(),
            )
            .unwrap_or_else(|_| http::HeaderValue::from_static("14")),
        );
        if let Ok(message) = http::HeaderValue::from_str(&grpc_message(message)) {
            headers.insert("grpc-message", message);
        }
        headers.insert(
            permguard_core::GRPC_ERROR_CLASS,
            http::HeaderValue::from_static("unavailable"),
        );
        headers.insert(
            permguard_core::GRPC_ERROR_CODE,
            http::HeaderValue::from_static(code),
        );
        return response;
    }

    let body = serde_json::to_vec(&permguard_core::api::WireError {
        class: permguard_core::ErrorClass::Unavailable,
        code: code.to_owned(),
        message: message.to_owned(),
    })
    .unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );

    response
}

/// What a request head with more fields than `limit` is answered (BUG-0329): `431` with the
/// surface's error body, class `validation` and code `header_fields_exceeded`; over gRPC,
/// `INVALID_ARGUMENT` with the same class and code. HTTP/1.1's parser answers a bare `431` before a
/// request exists; this is the bound for HTTP/2, which carries its head as one header list.
pub(crate) fn header_fields_exceeded(limit: u32, grpc: bool) -> Response<Body> {
    refused_as(
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        permguard_core::GrpcCode::InvalidArgument,
        permguard_core::codes::common::HEADER_FIELDS_EXCEEDED,
        format!("the request head carries more than {limit} fields (`limits.header_fields`)"),
        grpc,
    )
}

/// A request body past `limits.body_bytes` (BUG-0160): answered with the surface's error body,
/// `413` over HTTP and `INVALID_ARGUMENT` over gRPC, where the limit's own answer is bare text.
pub(crate) fn body_too_large(limit: usize, grpc: bool) -> Response<Body> {
    refused_as(
        StatusCode::PAYLOAD_TOO_LARGE,
        permguard_core::GrpcCode::InvalidArgument,
        permguard_core::codes::common::BODY_TOO_LARGE,
        format!("the request body is larger than {limit} bytes (`limits.body_bytes`)"),
        grpc,
    )
}

/// A `validation` refusal the surface answers before any handler: `status` with a `WireError`
/// over HTTP, `grpc_code` with the class and code in the trailers over gRPC.
fn refused_as(
    status: StatusCode,
    grpc_code: permguard_core::GrpcCode,
    code: &'static str,
    message: String,
    grpc: bool,
) -> Response<Body> {
    if grpc {
        let mut response = Response::new(Body::empty());
        let headers = response.headers_mut();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        );
        headers.insert(
            "grpc-status",
            http::HeaderValue::from_str(&grpc_code.number().to_string())
                .unwrap_or_else(|_| http::HeaderValue::from_static("3")),
        );
        if let Ok(message) = http::HeaderValue::from_str(&grpc_message(&message)) {
            headers.insert("grpc-message", message);
        }
        headers.insert(
            permguard_core::GRPC_ERROR_CLASS,
            http::HeaderValue::from_static("validation"),
        );
        headers.insert(
            permguard_core::GRPC_ERROR_CODE,
            http::HeaderValue::from_static(code),
        );
        return response;
    }
    let body = serde_json::to_vec(&permguard_core::api::WireError {
        class: permguard_core::ErrorClass::Validation,
        code: code.to_owned(),
        message,
    })
    .unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

/// The answer for a method the path of a request is not served with: `405`, whose `Allow` the
/// router writes.
pub(crate) fn method_unserved() -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
    response
}

/// The answer for a path that names none of its `custom` methods, `{name}:verb` each, where it has
/// to name one: `400` with the code `invalid_argument`.
pub(crate) fn custom_method_unserved(custom: &[&str], grpc: bool) -> Response<Body> {
    refused_as(
        StatusCode::BAD_REQUEST,
        permguard_core::GrpcCode::InvalidArgument,
        permguard_core::codes::common::INVALID_ARGUMENT,
        format!("the path ends in `{}`", custom.join("` or `")),
        grpc,
    )
}

/// The answer for what a surface does not serve, in the caller's own protocol: `404` with the
/// code `route_unknown` over HTTP; over gRPC what tonic answers for a method it does not serve,
/// its status in a header beside the HTTP `200`, which is how gRPC works.
pub fn unserved(grpc: bool) -> Response<Body> {
    if grpc {
        let mut response = Response::new(Body::empty());
        let headers = response.headers_mut();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        );
        // 12 is UNIMPLEMENTED.
        headers.insert("grpc-status", http::HeaderValue::from_static("12"));
        return response;
    }
    let body = serde_json::to_vec(&permguard_core::api::WireError {
        class: permguard_core::ErrorClass::NotFound,
        code: permguard_core::codes::common::ROUTE_UNKNOWN.to_owned(),
        message: "this plane serves no such path".to_owned(),
    })
    .unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::NOT_FOUND;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

/// Whether a request speaks gRPC, as an extractor of the shed's handler: one look at the content
/// type, where a `HeaderMap` extractor would clone every header of every request the surface
/// serves — the handler's extractors run before the inner service, shed or not.
pub(crate) struct SpeaksGrpc(pub(crate) bool);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for SpeaksGrpc {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("application/grpc")),
        ))
    }
}

/// A gRPC trailers-only answer: HTTP `200`, and the status, message and code as headers.
fn refused_in_grpc(denial: &AccessDenial) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    let headers = response.headers_mut();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/grpc"),
    );
    if let Ok(status) = http::HeaderValue::from_str(&denial.grpc_code().number().to_string()) {
        headers.insert("grpc-status", status);
    }
    if let Ok(message) = http::HeaderValue::from_str(&grpc_message(denial.message())) {
        headers.insert("grpc-message", message);
    }
    headers.insert(
        permguard_core::GRPC_ERROR_CODE,
        http::HeaderValue::from_static(denial.code()),
    );

    response
}

/// Percent-encodes a `grpc-message` as the gRPC wire format requires: every byte outside printable
/// ASCII, and `%` itself.
fn grpc_message(message: &str) -> String {
    use std::fmt::Write as _;

    message.bytes().fold(String::new(), |mut out, byte| {
        if (0x20..=0x7e).contains(&byte) && byte != b'%' {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }

        out
    })
}

/// Whether a request speaks gRPC, by its content type.
pub(crate) fn speaks_grpc<B>(request: &Request<B>) -> bool {
    request
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/grpc"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use http_body_util::BodyExt as _;
    use std::sync::Arc;

    /// A gRPC refusal is answered at once, whatever its body: a streaming call's body never ends
    /// by itself, and the answer ends its stream alone.
    #[tokio::test]
    async fn a_grpc_refusal_is_answered_without_waiting_for_a_body_that_never_ends() {
        /// A request body that never ends, as a streaming call's.
        struct Endless;
        impl http_body::Body for Endless {
            type Data = axum::body::Bytes;
            type Error = std::io::Error;
            fn poll_frame(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>>
            {
                std::task::Poll::Pending
            }
        }
        let endless = Body::new(Endless);
        let answered = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            answered(
                endless,
                refused(AccessDenial::unauthenticated("nobody"), true),
                true,
            ),
        )
        .await
        .expect("answered before the body ends");
        assert_eq!(
            answered
                .headers()
                .get("grpc-status")
                .and_then(|value| value.to_str().ok()),
            Some("16"),
            "unauthenticated"
        );
    }

    /// A refusal is answered once the body is read to its end: nothing is left unread in the
    /// socket to turn the answer into a reset at a proxy.
    #[tokio::test]
    async fn a_refusal_is_answered_after_the_body_is_read() {
        let frames = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&frames);
        let body = Body::new(
            http_body_util::Full::new(axum::body::Bytes::from_static(b"{\"name\":\"x\"}"))
                .map_frame(move |frame| {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    frame
                }),
        );
        let answered = drained(
            body,
            refused(AccessDenial::unauthenticated("nobody"), false),
        )
        .await;
        assert_eq!(
            frames.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the body's frame was read before the answer"
        );
        assert_eq!(answered.status(), StatusCode::UNAUTHORIZED);
        let text = answered
            .into_body()
            .collect()
            .await
            .expect("a body")
            .to_bytes();
        assert!(
            String::from_utf8_lossy(&text).contains("unauthenticated"),
            "the answer is the refusal's"
        );
    }

    fn ask(content_type: &str, denial: AccessDenial) -> Response<Body> {
        let request = Request::builder()
            .header(http::header::CONTENT_TYPE, content_type)
            .body(Body::empty())
            .expect("the request builds");

        refused(denial, speaks_grpc(&request))
    }

    async fn json(response: Response<Body>) -> serde_json::Value {
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("the body reads")
            .to_bytes();

        serde_json::from_slice(&bytes).expect("the body is JSON")
    }

    #[tokio::test]
    async fn test_no_identity_is_401_with_the_mutual_tls_challenge_and_the_closed_body() {
        let answer = ask(
            "application/json",
            AccessDenial::unauthenticated("nobody authenticated"),
        );

        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            answer
                .headers()
                .get(http::header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok()),
            Some("Mutual-TLS realm=\"permguard\""),
            "a 401 names how to authenticate"
        );
        let body = json(answer).await;
        assert_eq!(body["code"], "unauthenticated");
        assert_eq!(
            body.as_object().map(serde_json::Map::len),
            Some(2),
            "the body is closed: {body}"
        );
    }

    #[tokio::test]
    async fn test_a_caller_without_standing_is_403_without_a_challenge() {
        let answer = ask(
            "application/json",
            AccessDenial::forbidden("no standing here"),
        );

        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
        assert!(
            answer
                .headers()
                .get(http::header::WWW_AUTHENTICATE)
                .is_none(),
            "a known peer is not told to authenticate again"
        );
        let body = json(answer).await;
        assert_eq!(body["code"], "forbidden");
        assert!(body.get("class").is_none(), "an access denial has no class");
    }

    #[tokio::test]
    async fn test_a_grpc_caller_is_refused_in_grpc_with_the_same_code() {
        for (denial, status, code) in [
            (
                AccessDenial::unauthenticated("nobody"),
                "16",
                "unauthenticated",
            ),
            (AccessDenial::forbidden("no standing"), "7", "forbidden"),
        ] {
            let answer = ask("application/grpc", denial);
            let header = |name: &str| {
                answer
                    .headers()
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .map(ToOwned::to_owned)
            };

            assert_eq!(
                answer.status(),
                StatusCode::OK,
                "gRPC carries its status itself"
            );
            assert_eq!(header("grpc-status").as_deref(), Some(status));
            assert_eq!(header("permguard-error-code").as_deref(), Some(code));
            assert_eq!(
                header("permguard-error-class"),
                None,
                "an access denial has no class"
            );
            assert!(header("grpc-message").is_some());
        }
    }

    #[test]
    fn test_a_grpc_message_is_percent_encoded() {
        assert_eq!(grpc_message("plain words"), "plain words");
        assert_eq!(grpc_message("100% \n é"), "100%25 %0A %C3%A9");
    }

    #[tokio::test]
    async fn test_a_message_holding_json_syntax_cannot_break_the_body() {
        let hostile = "a \"quoted\" word,\n a \\ and a } that closes nothing";
        let body = json(refused(AccessDenial::forbidden(hostile), false)).await;

        assert_eq!(body["message"], hostile);
        assert_eq!(body["code"], "forbidden");
    }
}
