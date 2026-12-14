// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A test Authority Plane: one Ed25519 key and one status list, the trust a Host verifies with
//! built from them, and access tokens minted for any subject and scopes. For the tests of every
//! crate that authorizes a token, behind the `test-support` feature; never in a release build.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_objects::status_list::{ENTRIES, StatusList};
use ring::signature::{Ed25519KeyPair, KeyPair as _};

use super::access_tokens::{TokenAuthenticator, Trust};
use super::authority::{AuthorityTrust, DEFAULT_AUDIENCE};

/// The destination the test tokens are for: one identifier, as the Authority Plane writes `aud`.
pub const AUDIENCE: &str = "permguard://acme.com/global/eu-west-1/data-plane/test";

/// [`AUDIENCE`], as a listener that admits the test tokens answers as.
pub fn audience() -> permguard_core::identifier::Identifier {
    permguard_core::identifier::Identifier::parse(AUDIENCE).expect("the test audience")
}

/// The subject of the test tokens of `account`: a service account of the tenant `administration`.
pub fn subject(account: &str) -> String {
    format!(
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/service-account/{account}"
    )
}

/// The issuer every test token names.
pub const ISSUER: &str = "https://authority.test:8443";
/// The one status list's id, as the index names it.
pub const LIST_ID: &str = "0198f2aa-0000-7000-8000-000000000001";
const KID: &str = "authority.tokens:test";

/// A test Authority Plane.
pub struct TestAuthority {
    /// The key it signs with, and its `kid`.
    key: std::sync::Mutex<(String, Ed25519KeyPair)>,
    trust: Arc<AuthorityTrust>,
    list: std::sync::Mutex<StatusList>,
    /// The list token last published, as the Authority Plane serves it.
    published: std::sync::Mutex<String>,
    next: AtomicU64,
    iat: AtomicU64,
    /// How many times the key was rotated.
    rotations: AtomicU64,
}

impl Default for TestAuthority {
    fn default() -> Self {
        Self::new()
    }
}

impl TestAuthority {
    /// A fresh authority whose key set and empty list a trust already holds.
    pub fn new() -> Self {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).expect("a key");
        let trust = Arc::new(AuthorityTrust::in_memory(Some(ISSUER), DEFAULT_AUDIENCE));
        let authority = Self {
            key: std::sync::Mutex::new((KID.to_owned(), pair)),
            trust,
            list: std::sync::Mutex::new(StatusList::new(2, ENTRIES).expect("a list")),
            published: std::sync::Mutex::new(String::new()),
            next: AtomicU64::new(0),
            iat: AtomicU64::new(permguard_core::time::unix_now().saturating_sub(10)),
            rotations: AtomicU64::new(0),
        };
        authority
            .trust
            .accept_keys(&authority.key_set())
            .expect("the key set is held");
        authority.publish();
        authority
    }

    /// Signs under the key in force, its `kid` and `typ` in the header.
    fn sign(&self, typ: &str, claims: &serde_json::Value) -> String {
        let key = self
            .key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let header = serde_json::json!({"alg": "EdDSA", "kid": key.0, "typ": typ});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = URL_SAFE_NO_PAD.encode(key.1.sign(input.as_bytes()));
        format!("{input}.{signature}")
    }

    fn uri() -> String {
        format!("{ISSUER}/authority/v1/status-lists/{LIST_ID}")
    }

    /// The key set, as `GET /authority/v1/keys` answers it.
    pub fn key_set(&self) -> serde_json::Value {
        let key = self
            .key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        serde_json::json!({"keys": [{
            "kid": key.0, "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(key.1.public_key().as_ref()),
        }]})
    }

    /// Rotates to a new key and revokes the old one, as after a compromise: the key set holds the
    /// new key alone, and everything is signed with it from now on. Its own trust takes the new
    /// set; a remote Host's holds the old one until it fetches again.
    pub fn rotate(&self) {
        {
            let mut key = self
                .key
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rotation = self.rotations.fetch_add(1, Ordering::SeqCst) + 1;
            let seed = 7u8.wrapping_add(u8::try_from(rotation % 200).expect("under 200"));
            *key = (
                format!("{KID}-{rotation}"),
                Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("a key"),
            );
        }
        self.trust
            .accept_keys(&self.key_set())
            .expect("the key set is held");
        self.publish();
    }

    /// The list token last published, as `GET /authority/v1/status-lists/{id}` answers it.
    pub fn list_token(&self) -> String {
        self.published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Signs the list as it stands and hands it to the trust.
    fn publish(&self) {
        let lst = self
            .list
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .encode()
            .expect("encoded");
        let iat = self.iat.fetch_add(1, Ordering::SeqCst) + 1;
        let token = self.sign(
            permguard_core::domains::jwt::STATUS_LIST_TOKEN,
            &serde_json::json!({
                "iss": ISSUER, "sub": Self::uri(), "iat": iat, "exp": iat + 24 * 3_600,
                "ttl": 30, "status_list": {"bits": 2, "lst": lst},
            }),
        );
        self.trust
            .accept_list(&token, permguard_core::time::unix_now())
            .expect("the list is held");
        *self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = token;
    }

    /// The trust a Host verifies this authority's tokens with.
    pub fn trust(&self) -> Arc<AuthorityTrust> {
        Arc::clone(&self.trust)
    }

    /// An authenticator verifying this authority's tokens in front of `inner`.
    pub fn authenticator(
        &self,
        inner: Arc<dyn permguard_core::authz::Authenticator>,
    ) -> TokenAuthenticator {
        TokenAuthenticator {
            dpop: std::sync::Arc::new(crate::authz::dpop::Replica::new(
                Default::default(),
                permguard_core::Metrics::none(),
                0,
            )),
            trust: Arc::clone(&self.trust) as Arc<dyn Trust>,
            inner,
            time: Arc::new(crate::time::TimeGuard::system(
                permguard_core::config::DEFAULT_TIME_MAX_CLOCK_SKEW,
            )),
        }
    }

    /// A token for the service account `account` of the tenant `administration` ([`subject`]),
    /// for [`AUDIENCE`], a bearer, holding `scopes`, each operations on a selector, as one element
    /// each; its list index beside it, for [`Self::revoke`].
    pub fn token_with_index(&self, account: &str, scopes: &[(&[&str], &str)]) -> (String, u64) {
        let index = self.next.fetch_add(1, Ordering::SeqCst);
        let issued = permguard_core::time::unix_now();
        let details: Vec<serde_json::Value> = scopes
            .iter()
            .map(|(operations, selector)| {
                serde_json::json!({
                    "type": permguard_core::authz::SCOPE_TYPE,
                    "selector": selector,
                    "actions": operations,
                })
            })
            .collect();
        let token = self.sign(
            permguard_core::domains::jwt::ACCESS_TOKEN,
            &serde_json::json!({
                "iss": ISSUER, "sub": subject(account), "client_id": "pgak_TESTTESTTESTTESTTEST",
                "aud": AUDIENCE, "scope": "", "authorization_details": details,
                "permguard_tenant": {"id": "administration", "type": "administration"},
                "iat": issued, "nbf": issued, "exp": issued + 3_600,
                "jti": format!("test-{index}"),
                "status": {"status_list": {"idx": index, "uri": Self::uri()}},
            }),
        );
        (token, index)
    }

    /// A token for the service account `account` holding `scopes`.
    pub fn token(&self, account: &str, scopes: &[(&[&str], &str)]) -> String {
        self.token_with_index(account, scopes).0
    }

    /// Revokes the token of `index`: `INVALID` in the list, the trust holding the new list.
    pub fn revoke(&self, index: u64) {
        self.list
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set(usize::try_from(index).expect("an index"), 1)
            .expect("in range");
        self.publish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use permguard_core::authz::{Actor, Authenticator as _, ListenerProfile, Presented, Resource};

    #[test]
    fn a_minted_token_verifies_until_it_is_revoked() {
        let authority = TestAuthority::new();
        let authenticator =
            authority.authenticator(Arc::new(super::super::PrincipalMapper::empty()));
        let (token, index) =
            authority.token_with_index("billing", &[(&["decision.evaluate"], "plane/data/*")]);
        let audiences = [audience()];
        let presented = Presented::new(None, Some(&token)).on(ListenerProfile::Tls, &audiences);
        let Actor::Authenticated(context) =
            authenticator.authenticate(&presented).expect("verified")
        else {
            panic!("authenticated");
        };
        assert!(context.token().expect("a token").permits(
            "decision.evaluate",
            &Resource::ledger(
                "data",
                permguard_core::identifier::Tenant::Application,
                "z",
                "l"
            )
        ));
        authority.revoke(index);
        assert!(authenticator.authenticate(&presented).is_err());
    }
}
