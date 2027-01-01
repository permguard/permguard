// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A test Authority Plane: a Host identity, its `tokens` and `trust` key sets bound to it, one
//! status list, the trust a Host verifies with built from them, and access tokens minted for any
//! subject and scopes. For the tests of every crate that authorizes a token, behind the
//! `test-support` feature; never in a release build.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_authority_contract::published::{
    IdentityState, PublishedIdentity, PublishedIdentitySource, SourceKind, SourceState,
};
use permguard_core::identifier::HostId;
use permguard_objects::status_list::{ENTRIES, StatusList};
use ring::signature::{Ed25519KeyPair, KeyPair as _};

use super::access_tokens::{TokenAuthenticator, Trust};
use super::authority::AuthorityTrust;
use super::published;
use permguard_host_core::rings::{AUTHORITY_TOKENS, AUTHORITY_TRUST};
use permguard_objects::cose::Sign1;
use permguard_objects::crypto::suite::Suite;
use permguard_objects::crypto::thumbprint::{self, KeySet};

/// The destination the test tokens are for: one identifier, as the Authority Plane writes `aud`.
pub const AUDIENCE: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/test";

/// [`AUDIENCE`], as a listener that admits the test tokens answers as.
pub fn audience() -> permguard_core::identifier::PermguardId {
    permguard_core::identifier::PermguardId::parse(AUDIENCE).expect("the test audience")
}

/// The certificate the test tokens of [`TestAuthority::token`] are bound to (`cnf.x5t#S256`), as
/// the acceptor of an mTLS connection attaches it: a caller presents it on a listener that proves
/// keys by certificate, since no token is issued without `cnf`.
pub fn certificate() -> permguard_core::PeerIdentity {
    permguard_core::PeerIdentity::new("CN=test", Some("test".to_owned()), "ab".repeat(32), "01")
}

/// The `x5t#S256` of [`certificate`].
pub fn certificate_thumbprint() -> String {
    URL_SAFE_NO_PAD.encode([0xab_u8; 32])
}

/// The subject of the test tokens of `workload`, of `platform`'s identity pool `default`.
pub fn subject(workload: &str) -> String {
    format!(
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/{workload}"
    )
}

/// The issuer every test token names.
pub const ISSUER: &str = "https://authority.test:8443";
/// The one status list's id, as the index names it.
pub const LIST_ID: &str = "0198f2aa-0000-7000-8000-000000000001";
/// The Authority Plane every test document names.
pub const AUTHORITY_PLANE: &str = "permguard://acme.com/global/eu-west-1/platform/authority-plane";

/// [`AUTHORITY_PLANE`], as a trust that expects it names it.
pub fn authority_plane() -> permguard_core::identifier::PermguardId {
    permguard_core::identifier::PermguardId::parse(AUTHORITY_PLANE)
        .expect("the test Authority Plane")
}

/// A Host identity of one epoch, its key derived from a seed, and what it signs: its
/// presentation and the binding of a key set, as an Authority Plane's Host presents them.
pub struct TestIdentity {
    pair: Ed25519KeyPair,
    host_id: HostId,
}

impl TestIdentity {
    /// The identity whose key `seed` derives.
    pub fn new(seed: u8) -> Self {
        let mut host_id = [seed; 16];
        // A UUIDv7, as every Host's id is.
        host_id[6] = (host_id[6] & 0x0f) | 0x70;
        host_id[8] = (host_id[8] & 0x3f) | 0x80;
        Self {
            pair: Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("a key"),
            host_id: HostId::from_bytes(host_id),
        }
    }

    fn sign(&self, content_type: &str, payload: Vec<u8>) -> Vec<u8> {
        Sign1::sign_with(
            Suite::Ed25519Sha256V1,
            content_type,
            b"1",
            payload,
            |bytes| Ok(self.pair.sign(bytes).as_ref().to_vec()),
        )
        .and_then(|envelope| envelope.encode())
        .expect("signed")
    }

    /// The Host's presentation: its document at epoch 1, no succession.
    pub fn presentation(&self) -> Vec<u8> {
        let public = permguard_host_core::keys::PublicKey {
            suite: Suite::Ed25519Sha256V1,
            bytes: self.pair.public_key().as_ref().to_vec(),
        };
        let document = permguard_host_core::records::Document {
            host_id: self.host_id,
            subject: permguard_host_core::records::subject(&self.host_id),
            epoch: 1,
            suite: Suite::Ed25519Sha256V1,
            public_key: public.bytes.clone(),
            fingerprint: public.fingerprint(),
            last_succession: None,
            protocols: Vec::new(),
            revision: 1,
            issued_at: permguard_core::time::unix_now(),
        };
        permguard_host_core::published::Presentation {
            document: self.sign(
                permguard_core::domains::protected::HOST_IDENTITY,
                document.encode().expect("encoded"),
            ),
            successions: Vec::new(),
            first_public_key: public.bytes,
        }
        .encode()
        .expect("encoded")
    }

    /// The statement of `ring` at `epoch` publishing `keys`, its binding signed by this identity.
    pub fn statement(&self, ring: &str, epoch: u64, keys: &[&Ed25519KeyPair]) -> Vec<u8> {
        let thumbprints: Vec<String> = keys.iter().map(|pair| thumbprint_of(pair)).collect();
        let refs: Vec<&str> = thumbprints.iter().map(String::as_str).collect();
        let now = permguard_core::time::unix_now();
        let binding = permguard_host_core::statement::Binding {
            host_id: self.host_id,
            ring: ring.to_owned(),
            epoch,
            key_set_digest: KeySet::new(ring, epoch, Suite::Ed25519Sha256V1, &refs)
                .and_then(|set| set.digest())
                .expect("a set"),
            suite: Suite::Ed25519Sha256V1,
            not_before: now.saturating_sub(60),
            not_after: now + 30 * 86_400,
        };
        permguard_host_core::statement::RingStatement {
            ring: ring.to_owned(),
            epoch,
            suite: Suite::Ed25519Sha256V1,
            keys: keys
                .iter()
                .map(|pair| jwk_of(ring, pair).to_string())
                .collect(),
            binding: self.sign(
                permguard_core::domains::protected::HOST_RING_BINDING,
                binding.encode().expect("encoded"),
            ),
        }
        .encode()
        .expect("encoded")
    }

    /// The key sets' document of `tokens` and `trust`, each an epoch and its keys, as
    /// `GET /authority/v1/keys` answers it.
    pub fn key_sets(
        &self,
        tokens: (u64, &[&Ed25519KeyPair]),
        trust: (u64, &[&Ed25519KeyPair]),
    ) -> serde_json::Value {
        published::keys_document(
            &self.presentation(),
            &self.statement(tokens_ring(), tokens.0, tokens.1),
            &self.statement(trust_ring(), trust.0, trust.1),
        )
        .expect("the key sets")
    }
}

fn thumbprint_of(pair: &Ed25519KeyPair) -> String {
    thumbprint::jwk_thumbprint(Suite::Ed25519Sha256V1, pair.public_key().as_ref())
        .expect("a thumbprint")
}

/// The `kid` of `pair` in `ring`: `<ring>:<thumbprint>`.
pub fn kid_of(ring: &str, pair: &Ed25519KeyPair) -> String {
    thumbprint::kid(ring, &thumbprint_of(pair))
}

/// The JWK of `pair`, published in `ring`.
pub fn jwk_of(ring: &str, pair: &Ed25519KeyPair) -> serde_json::Value {
    serde_json::json!({
        "kid": kid_of(ring, pair), "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
        "x": URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
    })
}

/// The Identity Sources' document of `identity_sources` at `revision`, issued at `issued_at`,
/// signed with `pair` as a key of `ring`: `authority.trust`, or another to see it refused.
pub fn signed_identity_sources(
    pair: &Ed25519KeyPair,
    ring: &str,
    revision: u64,
    issued_at: u64,
    identity_sources: Vec<PublishedIdentitySource>,
) -> String {
    let document = published::document(
        &permguard_core::identifier::PermguardId::parse(AUTHORITY_PLANE).expect("an identifier"),
        revision,
        issued_at,
        identity_sources,
    )
    .expect("a document");
    let header = URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "alg": "EdDSA", "kid": kid_of(ring, pair),
            "typ": permguard_core::domains::jwt::IDENTITY_SOURCES,
        })
        .to_string(),
    );
    let input = format!(
        "{header}.{}",
        URL_SAFE_NO_PAD.encode(published::payload(&document).expect("a payload"))
    );
    let signature = URL_SAFE_NO_PAD.encode(pair.sign(input.as_bytes()));
    format!("{input}.{signature}")
}

/// One `x509` source of `platform`, of type `administration`, `id`, admitted by the identity `prefix`.
pub fn identity_source(id: &str, prefix: &str) -> PublishedIdentitySource {
    PublishedIdentitySource {
        r#type: permguard_authority_contract::published::SourceType::Administration,
        tenant: "platform".to_owned(),
        name: id.to_owned(),
        kind: SourceKind::X509,
        state: SourceState::Active,
        anchors: vec!["-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_owned()],
        crls: Vec::new(),
        trust_domain: None,
        bundle: None,
        map: Vec::new(),
        identities: vec![PublishedIdentity {
            identifier: prefix.to_owned(),
            subject: None,
            state: IdentityState::Active,
        }],
    }
}

/// The space a test's Authority Plane runs in: its key sets are named under it.
pub const AUTHORITY_SPACE: permguard_host_core::ids::PlaneId =
    permguard_host_core::ids::PlaneId::from_bytes([
        0x01, 0x98, 0xf2, 0xaa, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x04,
    ]);

/// The name of the test Authority Plane's `tokens` set, in [`AUTHORITY_SPACE`].
pub fn tokens_ring() -> &'static str {
    permguard_host_core::rings::in_space(AUTHORITY_SPACE, AUTHORITY_TOKENS)
}

/// The name of the test Authority Plane's `trust` set, in [`AUTHORITY_SPACE`].
pub fn trust_ring() -> &'static str {
    permguard_host_core::rings::in_space(AUTHORITY_SPACE, AUTHORITY_TRUST)
}

/// The Authority Plane's two key sets, `tokens` and `trust` of its space [`AUTHORITY_SPACE`],
/// opened on a volume of their own and bound to a Host identity provisioned there, as a Host running the
/// Authority Plane composes them; the key registry presents both.
pub struct AuthorityRings {
    pub tokens: Arc<crate::keys::ring::Ring>,
    pub trust: Arc<crate::keys::ring::Ring>,
    /// The Host's presentation and each ring's statement.
    pub presenter: Arc<crate::keys::registry::Registry>,
    volume: permguard_host_core::storage::volume::Volume,
    root: std::path::PathBuf,
}

impl AuthorityRings {
    /// The rings at `root`, made empty first.
    pub fn new(root: &std::path::Path) -> Self {
        use crate::keys::ring::{Policy, Ring};

        let _ = std::fs::remove_dir_all(root);
        let volume = permguard_host_core::storage::volume::Volume::claim(
            root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("the volume is claimed");
        let provider: Arc<dyn permguard_host_core::keys::KeyProvider> =
            Arc::new(crate::keys::FileKeyProvider::new(
                crate::identity::directories(&volume)
                    .expect("the identity's directories")
                    .1,
            ));
        let now = permguard_core::time::unix_now();
        let identity = Arc::new(
            crate::identity::Identity::provision(
                &volume,
                provider,
                Suite::Ed25519Sha256V1,
                now,
                now * 1000,
            )
            .expect("provisioned"),
        );
        let time = Arc::new(crate::time::TimeGuard::system(
            permguard_core::config::DEFAULT_TIME_MAX_CLOCK_SKEW,
        ));
        let ring = |id: &'static str| {
            let ring = Arc::new(
                Ring::open(
                    &volume,
                    id,
                    Suite::Ed25519Sha256V1,
                    Policy {
                        publish_ahead: std::time::Duration::from_secs(600),
                        rotate_every: std::time::Duration::from_secs(3600),
                        retain: std::time::Duration::from_secs(7200),
                    },
                    Arc::clone(&time),
                )
                .expect("the ring opens")
                .with_binder(Arc::clone(&identity) as Arc<dyn crate::keys::ring::Binder>),
            );
            ring.maintain_now().expect("the first key");
            ring
        };
        let (tokens, trust) = (ring(tokens_ring()), ring(trust_ring()));
        let presenter = Arc::new(crate::keys::registry::Registry::new(
            Some(identity),
            vec![Arc::clone(&tokens), Arc::clone(&trust)],
        ));
        Self {
            tokens,
            trust,
            presenter,
            volume,
            root: root.to_path_buf(),
        }
    }

    /// The key sets' document, as `GET /authority/v1/keys` answers it from these rings now.
    pub fn key_sets(&self) -> serde_json::Value {
        use crate::composition::Presenter as _;
        let tokens = self
            .presenter
            .ring_statement(self.tokens.id())
            .expect("the tokens statement");
        let trust = self
            .presenter
            .ring_statement(self.trust.id())
            .expect("the trust statement");
        let presentation = self.presenter.presentation().expect("the presentation");
        published::keys_document(&presentation, &tokens, &trust).expect("the key sets")
    }

    /// Rotates the Host identity to its next epoch, a succession it signs, as `host identity
    /// rotate` does.
    pub fn rotate_identity(&self) {
        let identity = self.presenter.identity().expect("an identity");
        let mutations = crate::operations::mutation::Mutations::open_offline(
            &self.volume,
            crate::audit::REGISTRY,
            "test",
        )
        .expect("the journal opens");
        crate::identity::rotate(
            &mutations,
            identity,
            crate::operations::journal::Initiator::System("test".to_owned()),
            identity.epoch(),
            permguard_core::time::unix_now(),
        )
        .expect("rotated");
    }
}

impl Drop for AuthorityRings {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A test Authority Plane.
pub struct TestAuthority {
    /// Its Host identity.
    identity: TestIdentity,
    /// The `tokens` key it signs with, and the epoch of its set.
    key: std::sync::Mutex<(u64, Ed25519KeyPair)>,
    /// The `trust` key.
    trust_key: Ed25519KeyPair,
    trust: Arc<AuthorityTrust>,
    list: std::sync::Mutex<StatusList>,
    /// The list token last published, as the Authority Plane serves it.
    published: std::sync::Mutex<String>,
    /// The Identity Sources' document last published.
    identity_sources_published: std::sync::Mutex<String>,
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
        let trust = Arc::new(AuthorityTrust::in_memory(Some(ISSUER)));
        let authority = Self {
            identity: TestIdentity::new(5),
            key: std::sync::Mutex::new((1, pair)),
            trust_key: Ed25519KeyPair::from_seed_unchecked(&[6; 32]).expect("a key"),
            trust,
            list: std::sync::Mutex::new(StatusList::new(2, ENTRIES).expect("a list")),
            published: std::sync::Mutex::new(String::new()),
            identity_sources_published: std::sync::Mutex::new(String::new()),
            next: AtomicU64::new(0),
            iat: AtomicU64::new(permguard_core::time::unix_now().saturating_sub(10)),
            rotations: AtomicU64::new(0),
        };
        authority
            .trust
            .accept_keys(
                &authority.key_set(),
                permguard_core::time::unix_now(),
                super::authority::Contact::InProcess,
            )
            .expect("the key set is held");
        authority.publish();
        authority.publish_identity_sources(1, permguard_core::time::unix_now(), Vec::new());
        authority
    }

    /// Signs under the key in force, its `kid` and `typ` in the header.
    fn sign(&self, typ: &str, claims: &serde_json::Value) -> String {
        let key = self
            .key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let header = serde_json::json!({
            "alg": "EdDSA", "kid": kid_of(tokens_ring(), &key.1), "typ": typ,
        });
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

    /// The key sets, as `GET /authority/v1/keys` answers it: the `tokens` key in force and the
    /// `trust` key, each set bound to the Host identity.
    pub fn key_set(&self) -> serde_json::Value {
        let key = self
            .key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.identity
            .key_sets((key.0, &[&key.1]), (1, &[&self.trust_key]))
    }

    /// The Identity Sources' document of `identity_sources` at `revision`, issued at
    /// `issued_at`, signed with the `trust` key, as `GET /authority/v1/identity-sources` answers it.
    pub fn identity_sources(
        &self,
        revision: u64,
        issued_at: u64,
        identity_sources: Vec<PublishedIdentitySource>,
    ) -> String {
        signed_identity_sources(
            &self.trust_key,
            trust_ring(),
            revision,
            issued_at,
            identity_sources,
        )
    }

    /// Publishes `identity_sources` at `revision`, issued at `issued_at`: what
    /// [`Self::published_identity_sources`] answers from now on, handed to its own trust with
    /// the platform record a Host would hold beside it: every source of `administration`'s
    /// among the infrastructure's.
    pub fn publish_identity_sources(
        &self,
        revision: u64,
        issued_at: u64,
        identity_sources: Vec<PublishedIdentitySource>,
    ) {
        let infrastructure: Vec<permguard_core::platform::InfrastructureSource> = identity_sources
            .iter()
            .filter(|source| source.tenant == "platform")
            .map(|source| permguard_core::platform::InfrastructureSource {
                name: source.name.clone(),
                kind: source.kind,
            })
            .collect();
        self.trust.hold_infrastructure(&infrastructure);
        let document = self.identity_sources(revision, issued_at, identity_sources);
        let _ = self
            .trust
            .accept_identity_sources(&document, permguard_core::time::unix_now());
        *self
            .identity_sources_published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = document;
    }

    /// The Identity Sources' document last published, as `GET /authority/v1/identity-sources`
    /// answers it.
    pub fn published_identity_sources(&self) -> String {
        self.identity_sources_published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Rotates to a new key and revokes the old one, as after a compromise: the `tokens` set, at
    /// the next epoch, holds the new key alone, and everything is signed with it from now on. Its
    /// own trust takes the new set; a remote Host's holds the old one until it fetches again.
    pub fn rotate(&self) {
        {
            let mut key = self
                .key
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rotation = self.rotations.fetch_add(1, Ordering::SeqCst) + 1;
            let seed = 7u8.wrapping_add(u8::try_from(rotation % 200).expect("under 200"));
            *key = (
                key.0 + 1,
                Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("a key"),
            );
        }
        self.trust
            .accept_keys(
                &self.key_set(),
                permguard_core::time::unix_now(),
                super::authority::Contact::InProcess,
            )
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

    /// A token for `workload` of `platform`'s pool ([`subject`]), for
    /// [`AUDIENCE`], bound to [`certificate`] (`cnf.x5t#S256`), holding `scopes`, each operations
    /// on a selector, as one element each; its list index beside it, for [`Self::revoke`].
    pub fn token_with_index(&self, workload: &str, scopes: &[(&[&str], &str)]) -> (String, u64) {
        self.minted(
            workload,
            scopes,
            serde_json::json!({ "x5t#S256": certificate_thumbprint() }),
        )
    }

    /// A token for `workload` holding `scopes`, bound to the key whose RFC 7638
    /// thumbprint is `jkt` (`cnf.jkt`): accepted only with a DPoP proof that key signed, on a TLS
    /// listener.
    pub fn bound_token(&self, workload: &str, jkt: &str, scopes: &[(&[&str], &str)]) -> String {
        self.minted(workload, scopes, serde_json::json!({ "jkt": jkt }))
            .0
    }

    fn minted(
        &self,
        workload: &str,
        scopes: &[(&[&str], &str)],
        cnf: serde_json::Value,
    ) -> (String, u64) {
        let index = self.next.fetch_add(1, Ordering::SeqCst);
        let issued = permguard_core::time::unix_now();
        let details: Vec<serde_json::Value> = scopes
            .iter()
            .map(|(operations, selector)| {
                serde_json::json!({
                    "type": permguard_authority_contract::claims::SCOPE_TYPE,
                    "selector": selector,
                    "actions": operations,
                })
            })
            .collect();
        let claims = serde_json::json!({
            "iss": ISSUER, "sub": subject(workload), "client_id": subject(workload),
            "aud": AUDIENCE, "scope": "", "authorization_details": details,
            "permguard_tenant": {"id": "platform", "type": "administration"},
            "iat": issued, "nbf": issued, "exp": issued + 3_600,
            "jti": format!("test-{index}"),
            "status": {"status_list": {"idx": index, "uri": Self::uri()}},
            "cnf": cnf,
        });
        (
            self.sign(permguard_core::domains::jwt::ACCESS_TOKEN, &claims),
            index,
        )
    }

    /// A token for `workload` holding `scopes`, bound to [`certificate`].
    pub fn token(&self, workload: &str, scopes: &[(&[&str], &str)]) -> String {
        self.token_with_index(workload, scopes).0
    }

    /// A workload's token, as the Authority Plane issues a Host or a Plane: for `subject` toward
    /// `audience`, bound by `cnf` (`{"jkt": …}` or `{"x5t#S256": …}`), with no tenant, holding
    /// `scopes`, each operations on a selector, and living `lifetime` seconds.
    pub fn workload_token(
        &self,
        subject: &str,
        audience: &str,
        cnf: serde_json::Value,
        scopes: &[(&[&str], &str)],
        lifetime: u64,
    ) -> String {
        self.access_token(subject, audience, cnf, None, scopes, lifetime)
    }

    /// The token of an identity, a workload or an application of an identity pool, as
    /// [`TestAuthority::workload_token`] issues a Host's, carrying the `permguard_tenant` step 7
    /// requires of it: the tenant of `subject` and `type`, its identity record's.
    pub fn pool_token(
        &self,
        subject: &str,
        r#type: permguard_core::identifier::TenantType,
        audience: &str,
        cnf: serde_json::Value,
        scopes: &[(&[&str], &str)],
        lifetime: u64,
    ) -> String {
        let identifier =
            permguard_core::identifier::PermguardId::parse(subject).expect("an identifier");
        let tenant = permguard_core::authz::TenantClaim::required_for(&identifier)
            .expect("a caller")
            .expect("an object of an identity pool");
        let claim = serde_json::to_value(permguard_core::authz::TenantClaim { id: tenant, r#type })
            .expect("a claim");
        self.access_token(subject, audience, cnf, Some(claim), scopes, lifetime)
    }

    fn access_token(
        &self,
        subject: &str,
        audience: &str,
        cnf: serde_json::Value,
        tenant: Option<serde_json::Value>,
        scopes: &[(&[&str], &str)],
        lifetime: u64,
    ) -> String {
        let index = self.next.fetch_add(1, Ordering::SeqCst);
        let issued = permguard_core::time::unix_now();
        let details: Vec<serde_json::Value> = scopes
            .iter()
            .map(|(operations, selector)| {
                serde_json::json!({
                    "type": permguard_authority_contract::claims::SCOPE_TYPE,
                    "selector": selector,
                    "actions": operations,
                })
            })
            .collect();
        let mut claims = serde_json::json!({
            "iss": ISSUER, "sub": subject, "client_id": subject,
            "aud": audience, "scope": "", "authorization_details": details,
            "iat": issued, "nbf": issued, "exp": issued + lifetime,
            "jti": format!("test-{index}"),
            "status": {"status_list": {"idx": index, "uri": Self::uri()}},
            "cnf": cnf,
        });
        if let (Some(tenant), Some(claims)) = (tenant, claims.as_object_mut()) {
            claims.insert("permguard_tenant".to_owned(), tenant);
        }
        self.sign(permguard_core::domains::jwt::ACCESS_TOKEN, &claims)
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

    /// Signs the list as it stands again, issued now: what an Authority Plane serves to a Plane
    /// that reads its lists again after it went without them.
    pub fn publish_now(&self) {
        self.iat.store(
            permguard_core::time::unix_now().saturating_sub(1),
            Ordering::SeqCst,
        );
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
        let shown = certificate();
        let presented =
            Presented::new(Some(&shown), Some(&token)).on(ListenerProfile::Credential, &audiences);
        let Actor::Authenticated(context) =
            authenticator.authenticate(&presented).expect("verified")
        else {
            panic!("authenticated");
        };
        assert!(context.token().expect("a token").permits(
            "decision.evaluate",
            &Resource::ledger(
                "data",
                permguard_core::identifier::Tenant::Platform,
                permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
                permguard_core::identifier::LedgerId::from_bytes([0x0b; 16])
            )
        ));
        authority.revoke(index);
        assert!(authenticator.authenticate(&presented).is_err());
    }

    /// The unknown-key throttle (BUG-0451; D-1150 context): a token naming a `kid` the Host's key
    /// set lacks asks for the set at most once a minute for that `kid`, and still no token the
    /// Authority Plane signs is refused by it. A key is published before it signs, so a Host that
    /// fetched the set since holds it before its first token; a Host that has not, even after a
    /// rotation that published nothing ahead, asks once: the token is pending, never `401`, and the
    /// fetch it asked for is made at once, whatever other `kid` was asked for before, and holds the
    /// key. A forged `kid`, answered missing, stays refused for the minute with no fetch.
    #[test]
    fn no_token_the_authority_plane_signs_is_refused_by_the_unknown_key_throttle() {
        let now = permguard_core::time::unix_now;
        let authority = TestAuthority::new();
        // A Host elsewhere: it holds what the Authority Plane published when it last fetched.
        let remote = Arc::new(AuthorityTrust::in_memory(Some(ISSUER)));
        remote
            .accept_keys(
                &authority.key_set(),
                now(),
                super::super::authority::Contact::InProcess,
            )
            .expect("the key set is held");
        remote
            .accept_identity_sources(&authority.published_identity_sources(), now())
            .expect("the Identity Sources, naming the Authority Plane, are held");
        remote
            .accept_list(&authority.list_token(), now())
            .expect("the list is held");
        let authenticator = TokenAuthenticator {
            dpop: Arc::new(crate::authz::dpop::Replica::new(
                Default::default(),
                permguard_core::Metrics::none(),
                0,
            )),
            trust: Arc::clone(&remote) as Arc<dyn Trust>,
            inner: Arc::new(super::super::PrincipalMapper::empty()),
            time: Arc::new(crate::time::TimeGuard::system(
                permguard_core::config::DEFAULT_TIME_MAX_CLOCK_SKEW,
            )),
        };
        let audiences = [audience()];
        let shown = certificate();
        let scopes: &[(&[&str], &str)] = &[(&["decision.evaluate"], "plane/data/*")];
        let judged = |token: &str| {
            authenticator.authenticate(
                &Presented::new(Some(&shown), Some(token))
                    .on(ListenerProfile::Credential, &audiences),
            )
        };
        // A token signed with `key` in place of the Authority Plane's.
        let signed_with = |key: Ed25519KeyPair| {
            let mut held = authority.key.lock().expect("the key");
            let kept = std::mem::replace(&mut held.1, key);
            drop(held);
            let token = authority.token("billing", scopes);
            authority.key.lock().expect("the key").1 = kept;
            token
        };
        judged(&authority.token("billing", scopes)).expect("the key held verifies");

        // A forged `kid`: asked once, then refused for the minute with no fetch.
        let forged = signed_with(Ed25519KeyPair::from_seed_unchecked(&[0xf0; 32]).expect("a key"));
        let pending = judged(&forged).expect_err("not judged before the fetch it asked for");
        assert!(pending.is_pending(), "{pending}");
        assert!(remote.take_keys_wanted(), "the key set is asked for");
        remote
            .accept_keys(
                &authority.key_set(),
                now(),
                super::super::authority::Contact::InProcess,
            )
            .expect("fetched");
        for _ in 0..3 {
            let refused = judged(&forged).expect_err("missing from the set fetched since");
            assert_eq!(refused.http_status(), 401, "{refused}");
        }
        assert!(
            !remote.take_keys_wanted(),
            "no fetch for it within the minute"
        );

        // A rotation as the ring makes it: the successor published ahead, in the set the Host
        // fetches at its next refresh, before it signs anything.
        let previous = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).expect("the key in force");
        let successor = Ed25519KeyPair::from_seed_unchecked(&[0x51; 32]).expect("a key");
        remote
            .accept_keys(
                &authority
                    .identity
                    .key_sets((2, &[&previous, &successor]), (1, &[&authority.trust_key])),
                now(),
                super::super::authority::Contact::InProcess,
            )
            .expect("the set with the successor published ahead");
        *authority.key.lock().expect("the key") = (2, successor);
        judged(&authority.token("billing", scopes))
            .expect("the successor's first token verifies, the key held before it signed");
        assert!(!remote.take_keys_wanted(), "nothing asked");

        // A rotation that published nothing ahead, as after a compromise: the Host has not fetched
        // since, and the forged `kid` still waits out its minute. The new key's first token is
        // pending, its fetch made at once, and then it verifies.
        authority.rotate();
        let token = authority.token("billing", scopes);
        let pending = judged(&token).expect_err("the new key is not held yet");
        assert!(pending.is_pending(), "pending, never 401: {pending}");
        assert!(
            remote.take_keys_wanted(),
            "fetched at once, whatever key was asked for before"
        );
        remote
            .accept_keys(
                &authority.key_set(),
                now(),
                super::super::authority::Contact::InProcess,
            )
            .expect("fetched");
        judged(&token).expect("the new key's token verifies");
        let refused = judged(&forged).expect_err("still missing");
        assert_eq!(refused.http_status(), 401, "{refused}");
        assert!(!remote.take_keys_wanted());
    }
}
