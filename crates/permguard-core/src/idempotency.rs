// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The idempotency key of a state-changing request (`req1-iam-community.md` Management APIs,
//! Retry; What a Plane checks): `Idempotency-Key` over REST, `idempotency_key` over gRPC, optional.
//!
//! A key is kept under its caller, (`iss`, `sub`, `aud`, operation, key), with the SHA-256 of the
//! request's method, path, query and canonical body, in the commit of the change itself: the same
//! key with the same request gets the first answer for [`WINDOW`], authorized again first, and
//! with another request `idempotency_conflict`; past the window the key is forgotten. DPoP signs
//! the method and the URL, never the body: the key stops duplicates, it does not sign the payload.
//!
//! The transport reads what it can see of a request, the key, its method, path and query, and the
//! caller's issuer and audience, into an [`Idempotency`]; the domain adds the operation and its
//! canonical body, and the mutation engine keeps them.

use std::time::Duration;

use crate::api::{ApiError, ErrorClass};
use crate::authz::Actor;
use crate::codes;

/// The request header that carries the key (`Idempotency-Key`).
pub const HEADER: &str = "idempotency-key";
/// The longest key, in bytes.
pub const MAX_KEY_BYTES: usize = 128;
/// How long a key and the answer it gives are kept.
pub const WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// What a state-changing request names to be applied once: its key, when it gives one, the
/// request it is bound to and the caller it is kept under.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Idempotency {
    key: Key,
    method: String,
    path: String,
    query: String,
    issuer: String,
    audience: String,
}

/// The key a request gives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Key {
    #[default]
    None,
    One(String),
    /// More than one, or one that is not text: refused before anything is applied.
    Malformed,
}

impl Idempotency {
    /// A change that names no key: applied whenever it is asked.
    pub fn none() -> Self {
        Self::default()
    }

    /// `key`, an empty one being none, for the request `method` `path`?`query` of `actor`:
    /// on gRPC `POST`, `/<service>/<method>` and no query.
    pub fn new(key: Option<&str>, method: &str, path: &str, query: &str, actor: &Actor) -> Self {
        let token = match actor {
            Actor::Authenticated(context) => Some(context),
            _ => None,
        };
        Self {
            key: key
                .filter(|key| !key.is_empty())
                .map_or(Key::None, |key| Key::One(key.to_owned())),
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            issuer: token
                .and_then(|context| context.issuer())
                .unwrap_or_default()
                .to_owned(),
            audience: token
                .and_then(|context| context.audience())
                .unwrap_or_default()
                .to_owned(),
        }
    }

    /// What a client sends as its key: `key`, bound to nothing yet, which the Plane binds to the
    /// request it receives.
    pub fn keyed(key: impl Into<String>) -> Self {
        let key = key.into();
        Self {
            key: if key.is_empty() {
                Key::None
            } else {
                Key::One(key)
            },
            ..Self::default()
        }
    }

    /// The key as a client sends it, empty for none: its `Idempotency-Key` header or its message's
    /// `idempotency_key`.
    pub fn given(&self) -> &str {
        match &self.key {
            Key::One(key) => key,
            Key::None | Key::Malformed => "",
        }
    }

    /// The key of one step of a request that makes several changes, `derive` of its key, bound to
    /// the same request and caller; none, or refused, as this one is.
    #[must_use]
    pub fn derived(&self, derive: impl FnOnce(&str) -> String) -> Self {
        Self {
            key: match &self.key {
                Key::One(key) => Key::One(derive(key)),
                other => other.clone(),
            },
            ..self.clone()
        }
    }

    /// The same, for a request whose key was given more than once, or not as text.
    #[must_use]
    pub fn malformed(self) -> Self {
        Self {
            key: Key::Malformed,
            ..self
        }
    }

    /// The key, when the request gives one: one printable text of 1 to [`MAX_KEY_BYTES`] bytes,
    /// else refused `invalid_argument` before anything is applied.
    pub fn key(&self) -> Result<Option<&str>, ApiError> {
        let key = match &self.key {
            Key::None => return Ok(None),
            Key::One(key) => key,
            Key::Malformed => "\n",
        };
        if key.len() > MAX_KEY_BYTES || key.chars().any(char::is_control) {
            return Err(ApiError::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                format!("an idempotency key is printable text of 1 to {MAX_KEY_BYTES} bytes"),
            ));
        }
        Ok(Some(key))
    }

    /// Where the key of `operation` is kept beside its caller's `sub`: the caller's issuer and
    /// audience, the operation and the key, one value; none without a key.
    pub fn scope(&self, operation: &str) -> Result<Option<String>, ApiError> {
        Ok(self
            .key()?
            .map(|key| format!("{} {} {operation} {key}", self.issuer, self.audience)))
    }

    /// What the request's digest is taken over beside its canonical body: its method, path and
    /// query, one per line.
    pub fn request_line(&self) -> String {
        format!("{}\n{}\n{}", self.method, self.path, self.query)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::authz::{ActorContext, Confirmation, Principal, TokenGrant};

    fn actor(issuer: &str, audience: &str) -> Actor {
        Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(
                issuer,
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario",
            )
            .expect("a principal"),
            TokenGrant {
                tenant: None,
                expires_at: u64::MAX,
                degraded: false,
                audience: audience.to_owned(),
                confirmation: Confirmation::Key("jkt".to_owned()),
                details: Vec::new(),
                jti: "j".to_owned(),
                list_uri: "u".to_owned(),
                list_iat: 1,
                list_digest: [0; 32],
                list_index: 0,
            },
        ))
    }

    /// A key is kept under its caller's issuer and audience and its operation, so it never
    /// crosses callers, destinations or operations; no key, no scope; a key out of bounds is
    /// refused.
    #[test]
    fn a_key_is_scoped_by_its_caller_and_operation() {
        let at = |key: Option<&str>, issuer: &str, audience: &str| {
            Idempotency::new(
                key,
                "POST",
                "/authority/v1/tenants/administration/identities/lucia/permissions",
                "",
                &actor(issuer, audience),
            )
        };
        let one = at(
            Some("k"),
            "https://ap",
            "permguard://acme.com/global/eu-west-1/platform/authority-plane",
        );
        let scope = one
            .scope("identities.write")
            .expect("valid")
            .expect("a scope");
        assert_eq!(
            scope,
            "https://ap permguard://acme.com/global/eu-west-1/platform/authority-plane identities.write k"
        );
        assert_ne!(
            Some(scope.clone()),
            one.scope("identity-sources.write").expect("valid")
        );
        assert_ne!(
            Some(scope.clone()),
            at(
                Some("k"),
                "https://other",
                "permguard://acme.com/global/eu-west-1/platform/authority-plane"
            )
            .scope("identities.write")
            .expect("valid")
        );
        assert_ne!(
            Some(scope),
            at(
                Some("k"),
                "https://ap",
                "permguard://acme.com/global/eu-west-1/platform/control-plane/billing"
            )
            .scope("identities.write")
            .expect("valid")
        );
        assert_eq!(at(None, "a", "b").scope("x").expect("valid"), None);
        assert_eq!(at(Some(""), "a", "b").scope("x").expect("valid"), None);
        assert_eq!(Idempotency::none().scope("x").expect("valid"), None);
        assert!(at(Some("k"), "a", "b").malformed().key().is_err());
        for refused in ["k".repeat(MAX_KEY_BYTES + 1), "a\nb".to_owned()] {
            let error = at(Some(&refused), "a", "b")
                .key()
                .expect_err("out of bounds");
            assert_eq!(error.code(), codes::common::INVALID_ARGUMENT);
        }
        assert_eq!(
            one.request_line(),
            "POST\n/authority/v1/tenants/administration/identities/lucia/permissions\n"
        );
    }
}
