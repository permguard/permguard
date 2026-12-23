// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The idempotency key of a REST request (`req1-iam-community.md` Management APIs, Retry): the
//! `Idempotency-Key` header, the request's method, path and query and the caller the boundary
//! decided, read once by every state-changing route.

use permguard_core::idempotency::{HEADER, Idempotency};

/// The axum extractor of a request's [`Idempotency`]: never fails, a key given twice or not as
/// text being refused by the change it names, before anything is applied.
#[derive(Debug, Clone)]
pub struct Idempotent(pub Idempotency);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Idempotent {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(idempotency_of(parts)))
    }
}

/// The method, path and query a request was called with, attached by the authentication boundary
/// to every request it passes: what a gRPC call's key is bound to, its handler seeing no URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Called {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: String,
}

impl Called {
    pub(crate) fn of<B>(request: &http::Request<B>) -> Self {
        Self {
            method: request.method().as_str().to_owned(),
            path: request.uri().path().to_owned(),
            query: request.uri().query().unwrap_or_default().to_owned(),
        }
    }
}

/// The idempotency of a gRPC call whose message names `key`, its `idempotency_key`: bound to
/// `POST`, the call's path `/<service>/<method>` and no query, kept under the caller the boundary
/// decided; read from the call's `extensions`.
pub fn idempotency_in(extensions: &http::Extensions, key: &str) -> Idempotency {
    let actor = crate::actor_of(extensions);
    let called = extensions.get::<Called>();
    Idempotency::new(
        Some(key),
        called.map_or("", |called| called.method.as_str()),
        called.map_or("", |called| called.path.as_str()),
        called.map_or("", |called| called.query.as_str()),
        &actor,
    )
}

/// What `parts` give of the request's idempotency: its key, once, the method, path and query it is
/// bound to, and its caller's issuer and audience.
pub fn idempotency_of(parts: &http::request::Parts) -> Idempotency {
    let actor = crate::actor_of(&parts.extensions);
    let mut keys = parts.headers.get_all(HEADER).iter();
    let (first, second) = (keys.next(), keys.next());
    let key = first.map(http::HeaderValue::to_str);
    let idempotency = Idempotency::new(
        key.as_ref().and_then(|key| key.as_ref().ok().copied()),
        parts.method.as_str(),
        parts.uri.path(),
        parts.uri.query().unwrap_or_default(),
        &actor,
    );
    if second.is_some() || key.is_some_and(|key| key.is_err()) {
        idempotency.malformed()
    } else {
        idempotency
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn parts(keys: &[&str]) -> http::request::Parts {
        let mut request =
            http::Request::post("/authority/v1/tenants/administration/identities?dry=1");
        for key in keys {
            request = request.header("Idempotency-Key", *key);
        }
        request.body(()).expect("a request").into_parts().0
    }

    /// The header once is the key, bound to the method, path and query; twice is refused.
    #[test]
    fn the_key_is_the_one_idempotency_key_header() {
        let one = idempotency_of(&parts(&["k-1"]));
        assert_eq!(one.key().expect("valid"), Some("k-1"));
        assert_eq!(
            one.request_line(),
            "POST\n/authority/v1/tenants/administration/identities\ndry=1"
        );
        assert_eq!(idempotency_of(&parts(&[])).key().expect("valid"), None);
        assert!(idempotency_of(&parts(&["a", "b"])).key().is_err());
    }
}
