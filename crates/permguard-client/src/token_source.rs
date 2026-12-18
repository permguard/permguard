// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Access tokens for a client (`req1-iam-community.md` SDKs, Token profiles, After the token):
//! obtained at the Authority Plane's token endpoint with the client's credential, for the one
//! destination the caller names, held while they serve and obtained again ahead of their end,
//! always by presenting the credential again, never by sending a token anywhere.
//!
//! | Credential   | Listener | Token                                            | Sent as                          |
//! | ------------ | -------- | ------------------------------------------------ | -------------------------------- |
//! | Access key   | TLS      | A bearer, no `cnf`                               | `Authorization: Bearer`          |
//! | Access key, a key bound | TLS | `token_type` `DPoP`, `cnf.jkt` of the source's own key, a proof at `/token` | `Authorization: DPoP` and `DPoP` |
//! | Access key   | mTLS     | None: its holder has no certificate to show       | Refused                          |
//! | Attestation  | TLS      | `token_type` `DPoP`, `cnf.jkt`, a proof at `/token` | `Authorization: DPoP` and `DPoP` |
//! | Attestation  | mTLS     | `cnf.x5t#S256`, the certificate at `/token`       | `Authorization: Bearer`, the same certificate |
//!
//! Tokens are held by issuer, subject, `resource`, scope, profile and confirmation, the
//! certificate's or the key's thumbprint: a token is never sent toward another destination, on a
//! listener of another profile, or beside a certificate it does not name. A workload's token is
//! obtained again when a third of its lifetime is left, the CLI's a minute before it expires, and
//! none outlives its attestation's `notAfter`: once the certificate has expired no new token is
//! asked, and the tokens held serve until they end. Nothing here prints, traces or logs a token or
//! a secret: `Debug` of every type that holds one masks it.
//!
//! An access key's token is a bearer unless its client binds a key (Who can use mTLS): a source
//! asked to ([`TokenSource::binding_access_key`]), or one whose Authority Plane requires it, as
//! under `regulated`, where a bearer ask is refused `invalid_dpop_proof`, generates an EC P-256 key
//! of its own, kept in memory for the source's life, and from then on sends a proof by it to
//! `/token` and with every request toward a TLS listener.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use permguard_core::platform::PlatformRecord;
use zeroize::Zeroizing;

use crate::authority::TokenAsk;
use crate::credentials::{AttestationFiles, Attested, Authorizer, Listener};
use crate::dpop::ProofKey;
use crate::endpoint::Endpoint;
use crate::failure::Failure;
use crate::tls::{Credential, TlsOptions};

/// Why an access key reaches no listener that asks for a client certificate, after the address
/// the transport names (`req1-iam-community.md` Example 4).
pub const CERTIFICATE_ASKED: &str = "asks for a client certificate, and this client signs in \
     with an access key. Use a certificate (tls.cert_file, tls.key_file) or a listener without \
     mutual TLS.";

/// How long before its `exp` the CLI obtains a token again.
pub const REFRESH_AHEAD: Duration = Duration::from_secs(60);

/// When a held token is obtained again (`req1-iam-community.md` Configuration, Token renewal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renewal {
    /// Workloads and SDKs: when a third of its lifetime is left.
    Workload,
    /// The CLI: a minute before it expires, or at half a lifetime shorter than two minutes, so a
    /// short-lived token is still held between commands.
    Cli,
}

impl Renewal {
    /// How long before its end a token of `lifetime` seconds is obtained again.
    pub fn ahead(self, lifetime: u64) -> u64 {
        match self {
            Self::Workload => lifetime / 3,
            Self::Cli => REFRESH_AHEAD.as_secs().min(lifetime / 2),
        }
    }
}

/// A token's profile (`req1-iam-community.md` Token profiles): exactly one, never combined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Profile {
    /// An access key's token, without `cnf`, on TLS.
    Bearer,
    /// Bound to the key by `cnf.jkt`, sent with a DPoP proof, on TLS.
    Dpop,
    /// Bound to the certificate by `cnf.x5t#S256`, sent beside it, on mTLS.
    Certificate,
}

/// The Authority Plane tokens are asked of: where it answers, and the `iss` its tokens carry when
/// known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityPlane {
    pub url: String,
    pub issuer: Option<String>,
}

impl AuthorityPlane {
    /// The Authority Plane at `url`, whose issuer is whatever it answers.
    pub fn at(url: &str) -> Self {
        Self {
            url: url.to_owned(),
            issuer: None,
        }
    }

    /// The Authority Plane the platform record names: its address and the issuer it publishes,
    /// the only one a token is accepted from.
    pub fn of_record(record: &PlatformRecord) -> Self {
        Self {
            url: record.authority().url.clone(),
            issuer: Some(record.authority().issuer.clone()),
        }
    }
}

/// What a client proves who it is with at the token endpoint: one, never two.
pub enum Credentials {
    /// A service account's access key and its secret key: bearer tokens, TLS listeners only.
    AccessKey {
        access_key: String,
        secret_key: Zeroizing<String>,
    },
    /// A certificate and its key, attesting the client's identifier, read again on change.
    Attestation(AttestationFiles),
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessKey { access_key, .. } => f
                .debug_struct("AccessKey")
                .field("access_key", access_key)
                .finish_non_exhaustive(),
            Self::Attestation(files) => f.debug_tuple("Attestation").field(files).finish(),
        }
    }
}

/// A token, its profile, and when it stops serving (seconds since the epoch).
#[derive(Clone)]
pub struct Issued {
    pub token: Credential,
    pub profile: Profile,
    pub expires_at: u64,
    /// How long before `expires_at` it is obtained again.
    pub ahead: u64,
}

impl Issued {
    /// Whether it still serves at `now`, ahead of its end.
    pub fn serves(&self, now: u64) -> bool {
        self.expires_at > now.saturating_add(self.ahead)
    }

    /// Whether it has not expired at `now`.
    pub fn valid(&self, now: u64) -> bool {
        self.expires_at > now
    }
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("token", &Credential::MASK)
            .field("profile", &self.profile)
            .field("expires_at", &self.expires_at)
            .field("ahead", &self.ahead)
            .finish()
    }
}

/// What a held token is kept under: the issuer, the subject, the destination, the scope, the
/// profile and the confirmation, the certificate's or the key's thumbprint.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Held {
    issuer: String,
    subject: String,
    resource: String,
    scope: String,
    profile: Profile,
    confirmation: String,
}

/// A client's tokens from one Authority Plane.
pub struct TokenSource {
    authority: AuthorityPlane,
    credentials: Credentials,
    scope: Option<String>,
    renewal: Renewal,
    /// How the Authority Plane's own certificate is checked; never a client identity or a token
    /// of its own: the credential is what the source presents.
    tls: TlsOptions,
    held: Mutex<HashMap<Held, Issued>>,
    /// The key an access key's tokens are bound to once the client binds one: generated for this
    /// source, never written anywhere, kept for its life.
    bound: OnceLock<Arc<ProofKey>>,
    metrics: permguard_core::Metrics,
}

/// The tokens a source asked the Authority Plane for, its first and every renewal, by outcome:
/// `accepted`, or `failed` while the token held, if any, serves until it ends.
pub const RENEWALS: permguard_core::Metric = permguard_core::Metric::counter(
    "permguard_token_renewals_total",
    "Tokens asked at the Authority Plane by a workload of this process, the first and every \
     renewal, by outcome: accepted, or failed while the token held serves until it ends.",
);

impl std::fmt::Debug for TokenSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSource")
            .field("authority", &self.authority)
            .field("credentials", &self.credentials)
            .field("scope", &self.scope)
            .field("renewal", &self.renewal)
            .finish_non_exhaustive()
    }
}

fn usage(detail: impl Into<String>) -> Failure {
    Failure {
        class: "validation".to_owned(),
        reason: permguard_core::codes::client::USAGE.to_owned(),
        detail: detail.into(),
        usage: true,
    }
}

fn refused(detail: impl Into<String>) -> Failure {
    Failure {
        class: "unauthenticated".to_owned(),
        reason: permguard_core::codes::common::UNAUTHENTICATED.to_owned(),
        detail: detail.into(),
        usage: false,
    }
}

impl TokenSource {
    /// A source of `credentials`' tokens at `authority` (`https://` or `grpcs://`), asking
    /// `scope`, the rights' whole when `None`, renewed as `renewal` says. The TLS options name
    /// the authority the Authority Plane's certificate is checked against; their client identity
    /// and bearer are never used there: the credential is.
    pub fn new(
        authority: AuthorityPlane,
        credentials: Credentials,
        scope: Option<String>,
        renewal: Renewal,
        mut tls: TlsOptions,
    ) -> Result<Self, Failure> {
        let endpoint = Endpoint::parse(&authority.url).map_err(|error| usage(error.to_string()))?;
        if !endpoint.is_tls() {
            return Err(usage(
                "a credential is presented only over TLS: the Authority Plane's endpoint is \
                 https:// or grpcs://",
            ));
        }
        if tls.skip_verify {
            return Err(usage(
                "a credential is presented only over verified TLS: --tls-skip-verify would hand \
                 it to whoever answered; trust the Authority Plane's authority instead",
            ));
        }
        if let Credentials::AccessKey {
            access_key,
            secret_key,
        } = &credentials
            && (access_key.trim().is_empty() || secret_key.trim().is_empty())
        {
            return Err(usage("a client names its access key and its secret key"));
        }
        tls.token = None;
        tls.authorizer = None;
        tls.cert_file = None;
        tls.key_file = None;
        tls.key_pem = None;
        Ok(Self {
            authority,
            credentials,
            scope: scope.filter(|scope| !scope.trim().is_empty()),
            renewal,
            tls,
            held: Mutex::new(HashMap::new()),
            bound: OnceLock::new(),
            metrics: permguard_core::Metrics::none(),
        })
    }

    /// The same source, counting each token it asks in `metrics` ([`RENEWALS`]).
    #[must_use]
    pub fn metered(mut self, metrics: permguard_core::Metrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// The same source, binding its access key's tokens to a key of its own from the first one
    /// (Token profiles, DPoP: "an access key whose client bound a key"): every token toward a TLS
    /// listener a `DPoP` one. A certificate's tokens are bound to its own key already.
    pub fn binding_access_key(self) -> Result<Self, Failure> {
        if matches!(self.credentials, Credentials::Attestation(_)) {
            return Err(usage(
                "an attestation's tokens are bound to its certificate's key: only an access key \
                 binds a key of its own",
            ));
        }
        self.bind()?;
        Ok(self)
    }

    /// The key the access key's tokens are bound to, generated the first time.
    fn bind(&self) -> Result<Arc<ProofKey>, Failure> {
        if let Some(key) = self.bound.get() {
            return Ok(Arc::clone(key));
        }
        let generated = Arc::new(ProofKey::generate().map_err(usage)?);
        // Two threads may generate at once: the first kept is the source's one key.
        let _ = self.bound.set(generated);
        Ok(Arc::clone(
            self.bound
                .get()
                .unwrap_or_else(|| unreachable!("set just now")),
        ))
    }

    /// The key a `DPoP` token of this source is proved with: the attestation's, or the one the
    /// access key bound.
    fn proof_key<'a>(&'a self, attested: Option<&'a Arc<Attested>>) -> Option<&'a ProofKey> {
        match attested {
            Some(attested) => Some(&attested.proof_key),
            None => self.bound.get().map(|key| &**key),
        }
    }

    /// The access key the source obtains tokens with, when it is one.
    pub fn access_key(&self) -> Option<&str> {
        match &self.credentials {
            Credentials::AccessKey { access_key, .. } => Some(access_key.trim()),
            Credentials::Attestation(_) => None,
        }
    }

    /// The attestation as its files hold it now, re-read: the one a connection shows and a token
    /// is bound to. `None` for an access key.
    pub fn attested(&self) -> Result<Option<Arc<Attested>>, Failure> {
        match &self.credentials {
            Credentials::AccessKey { .. } => Ok(None),
            Credentials::Attestation(files) => files.current().map(Some).map_err(usage),
        }
    }

    /// The profile a token toward `listener` takes with this source's credential.
    pub fn profile(&self, listener: Listener) -> Result<Profile, Failure> {
        match (&self.credentials, listener) {
            (Credentials::AccessKey { .. }, Listener::Tls) if self.bound.get().is_some() => {
                Ok(Profile::Dpop)
            }
            (Credentials::AccessKey { .. }, Listener::Tls) => Ok(Profile::Bearer),
            // `req1-iam-community.md` Example 4: an access key never reaches an mTLS listener.
            (Credentials::AccessKey { .. }, Listener::Mtls) => Err(Failure {
                reason: permguard_core::codes::client::TLS_CLIENT_CERTIFICATE_REQUIRED.to_owned(),
                ..usage(CERTIFICATE_ASKED)
            }),
            (Credentials::Attestation(_), Listener::Tls) => Ok(Profile::Dpop),
            (Credentials::Attestation(_), Listener::Mtls) => Ok(Profile::Certificate),
        }
    }

    /// The token toward `resource`, the Authority Plane itself when `None`, for a connection to
    /// `listener` showing `attested`: the one held while it serves, otherwise a new one. Once the
    /// attestation has expired no new token is asked, and the one held serves until it ends; so
    /// does it while the Authority Plane cannot give another.
    pub fn token(
        &self,
        resource: Option<&str>,
        listener: Listener,
        attested: Option<&Arc<Attested>>,
    ) -> Result<Issued, Failure> {
        let profile = self.profile(listener)?;
        let current;
        let attested = match (&self.credentials, attested) {
            (Credentials::AccessKey { .. }, _) => None,
            (Credentials::Attestation(_), Some(attested)) => Some(attested),
            (Credentials::Attestation(_), None) => {
                current = self.attested()?;
                current.as_ref()
            }
        };
        let mut key = self.key(resource, profile, attested);
        let now = permguard_core::time::unix_now();
        let held = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned();
        if let Some(issued) = &held
            && issued.serves(now)
        {
            return Ok(issued.clone());
        }
        let obtained = match attested {
            Some(attested) if attested.not_after <= now => {
                Err(crate::credentials::expired(attested))
            }
            _ => self.obtain(resource, profile, attested, now, None),
        };
        // The Authority Plane binds every token, as under `regulated`: a bearer ask is refused for
        // the proof it lacked, and the access key binds a key of its own and asks once more.
        let obtained = match obtained {
            Err(failure)
                if profile == Profile::Bearer
                    && failure.reason == permguard_core::codes::iam::INVALID_DPOP_PROOF =>
            {
                self.bind()?;
                key = self.key(resource, Profile::Dpop, attested);
                self.obtain(resource, Profile::Dpop, attested, now, None)
            }
            obtained => obtained,
        };
        self.metrics.count(
            &RENEWALS,
            &[(
                permguard_core::metrics::labels::OUTCOME,
                if obtained.is_ok() {
                    "accepted"
                } else {
                    "failed"
                },
            )],
        );
        match obtained {
            Ok(issued) => {
                self.held
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(key, issued.clone());
                Ok(issued)
            }
            // Renewed ahead: until it ends, the token held still serves.
            Err(_) if held.as_ref().is_some_and(|issued| issued.valid(now)) => {
                Ok(held.unwrap_or_else(|| unreachable!("checked above")))
            }
            Err(failure) => Err(failure),
        }
    }

    /// A new token toward `resource` for `listener`, valid at most `lifetime` seconds when one is
    /// asked, never held: what a caller writes out for another holder of the same credential
    /// (`permguard authority token`). An access key's is a bearer, never bound to a key the
    /// source keeps in memory.
    pub fn issue(
        &self,
        resource: Option<&str>,
        listener: Listener,
        lifetime: Option<u64>,
    ) -> Result<Issued, Failure> {
        let profile = self.profile(listener)?;
        if profile == Profile::Dpop && self.access_key().is_some() {
            return Err(usage(
                "an access key's token is written out as a bearer only: its bound key lives in \
                 this process alone",
            ));
        }
        let attested = self.attested()?;
        let now = permguard_core::time::unix_now();
        if let Some(attested) = &attested
            && attested.not_after <= now
        {
            return Err(crate::credentials::expired(attested));
        }
        self.obtain(resource, profile, attested.as_ref(), now, lifetime)
    }

    /// Holds `issued`, a token toward `resource` obtained before and kept by the caller, when it
    /// still serves.
    pub fn hold(&self, resource: Option<&str>, issued: Issued) -> Result<(), Failure> {
        let attested = self.attested()?;
        let key = self.key(resource, issued.profile, attested.as_ref());
        if issued.serves(permguard_core::time::unix_now()) {
            self.held
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key, issued);
        }
        Ok(())
    }

    /// Drops every token held: a listener refused one, and the next request obtains another.
    pub fn forget(&self) {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// The source's requests toward `resource`, the Authority Plane itself when `None`: what a
    /// transport sends on each connection and each request.
    pub fn toward(self: &Arc<Self>, resource: Option<&str>) -> Arc<dyn Authorizer> {
        Arc::new(Toward {
            source: Arc::clone(self),
            resource: resource.map(str::to_owned),
        })
    }

    fn key(
        &self,
        resource: Option<&str>,
        profile: Profile,
        attested: Option<&Arc<Attested>>,
    ) -> Held {
        let (subject, confirmation) = match (&self.credentials, attested, profile) {
            (Credentials::AccessKey { access_key, .. }, _, Profile::Dpop) => (
                access_key.trim().to_owned(),
                self.bound
                    .get()
                    .map(|key| key.jkt().to_owned())
                    .unwrap_or_default(),
            ),
            (Credentials::AccessKey { access_key, .. }, _, _) => {
                (access_key.trim().to_owned(), String::new())
            }
            (Credentials::Attestation(_), Some(attested), Profile::Dpop) => (
                attested.identifier.clone(),
                attested.proof_key.jkt().to_owned(),
            ),
            (Credentials::Attestation(_), Some(attested), _) => {
                (attested.identifier.clone(), attested.x5t.clone())
            }
            (Credentials::Attestation(_), None, _) => (String::new(), String::new()),
        };
        Held {
            issuer: self
                .authority
                .issuer
                .clone()
                .unwrap_or_else(|| self.authority.url.clone()),
            subject,
            resource: resource.unwrap_or_default().to_owned(),
            scope: self.scope.clone().unwrap_or_default(),
            profile,
            confirmation,
        }
    }

    /// A new token, checked to be what was asked: an access token of the profile asked, bound as
    /// asked, toward the destination asked, from the issuer expected.
    fn obtain(
        &self,
        resource: Option<&str>,
        profile: Profile,
        attested: Option<&Arc<Attested>>,
        now: u64,
        lifetime: Option<u64>,
    ) -> Result<Issued, Failure> {
        let mut tls = self.tls.clone();
        let (client_id, secret_key) = match (&self.credentials, attested) {
            (
                Credentials::AccessKey {
                    access_key,
                    secret_key,
                },
                _,
            ) => {
                if profile == Profile::Dpop {
                    let key = self
                        .bound
                        .get()
                        .ok_or_else(|| usage("no key is bound: nothing to prove at /token"))?;
                    tls.authorizer = Some(Arc::new(AtTokenEndpoint {
                        attested: None,
                        proof: Some(Proving::Bound(Arc::clone(key))),
                    }));
                }
                (access_key.trim().to_owned(), secret_key.clone())
            }
            (Credentials::Attestation(_), Some(attested)) => {
                tls.authorizer = Some(Arc::new(AtTokenEndpoint {
                    attested: Some(Arc::clone(attested)),
                    proof: (profile == Profile::Dpop).then_some(Proving::Attestation),
                }));
                (attested.identifier.clone(), Zeroizing::new(String::new()))
            }
            (Credentials::Attestation(_), None) => {
                return Err(usage("no attestation is read: nothing to ask a token with"));
            }
        };
        let authority =
            crate::authority::client(&self.authority.url, &tls, Box::new(crate::narrate::Silent))
                .map_err(usage)?;
        let answer = authority.issue_token(&TokenAsk {
            client_id,
            secret_key,
            scope: self.scope.clone(),
            lifetime,
            resource: resource.map(str::to_owned),
            authorization_details: None,
        })?;
        let expected_type = if profile == Profile::Dpop {
            "dpop"
        } else {
            "bearer"
        };
        let claims = permguard_host::authz::access_tokens::is_access_token(&answer.access_token)
            .then(|| permguard_host::authz::access_tokens::claims_of(&answer.access_token))
            .flatten()
            .ok_or_else(|| {
                refused("the token endpoint issued something other than an access token")
            })?;
        if !answer.token_type.eq_ignore_ascii_case(expected_type) {
            return Err(refused(format!(
                "the token endpoint issued a {} token where a {expected_type} one was asked",
                answer.token_type
            )));
        }
        let bound = match (profile, attested, self.proof_key(attested)) {
            (Profile::Dpop, _, Some(key)) => {
                claims["cnf"] == serde_json::json!({ "jkt": key.jkt() })
            }
            (Profile::Certificate, Some(attested), _) => {
                claims["cnf"] == serde_json::json!({ "x5t#S256": attested.x5t })
            }
            (Profile::Bearer, _, _) => claims.get("cnf").is_none(),
            _ => false,
        };
        if !bound {
            return Err(refused(
                "the token endpoint bound the token to another confirmation than the one asked",
            ));
        }
        if let Some(issuer) = &self.authority.issuer
            && claims["iss"].as_str() != Some(issuer)
        {
            return Err(refused(format!(
                "the token was issued by another issuer than {issuer}"
            )));
        }
        if let Some(resource) = resource
            && claims["aud"].as_str() != Some(resource)
        {
            return Err(refused(format!("the token is not for {resource}")));
        }
        let ends = attested.map_or(u64::MAX, |attested| attested.not_after);
        Ok(Issued {
            token: Credential::new(answer.access_token.into_bytes()),
            profile,
            expires_at: now.saturating_add(answer.expires_in).min(ends),
            ahead: self.renewal.ahead(answer.expires_in),
        })
    }
}

/// A source's requests toward one destination.
#[derive(Debug)]
struct Toward {
    source: Arc<TokenSource>,
    resource: Option<String>,
}

impl Authorizer for Toward {
    fn attested(&self) -> Result<Option<Arc<Attested>>, Failure> {
        self.source.attested()
    }

    fn prepare(&self, listener: Listener, attested: Option<&Arc<Attested>>) -> Result<(), Failure> {
        self.source
            .token(self.resource.as_deref(), listener, attested)
            .map(drop)
    }

    fn headers(
        &self,
        listener: Listener,
        attested: Option<&Arc<Attested>>,
        method: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<Vec<(&'static str, String)>, Failure> {
        let issued = self
            .source
            .token(self.resource.as_deref(), listener, attested)?;
        let token = std::str::from_utf8(issued.token.expose())
            .ok()
            .filter(|token| token.bytes().all(|byte| (0x21..0x7f).contains(&byte)))
            .ok_or_else(|| refused("the token is not one printable word"))?;
        match (issued.profile, self.source.proof_key(attested)) {
            (Profile::Dpop, Some(key)) => {
                let proof = key
                    .proof(
                        method,
                        url,
                        Some(token),
                        nonce,
                        permguard_core::time::unix_now(),
                    )
                    .map_err(usage)?;
                Ok(vec![
                    ("Authorization", format!("DPoP {token}")),
                    ("DPoP", proof),
                ])
            }
            (Profile::Dpop, None) => Err(usage("a DPoP token is sent only with its key's proof")),
            (Profile::Bearer | Profile::Certificate, _) => {
                Ok(vec![("Authorization", format!("Bearer {token}"))])
            }
        }
    }

    fn refused(&self) {
        self.source.forget();
    }
}

/// What a request to the token endpoint shows: an attestation's certificate, on its connection,
/// and, when a token bound to a key is asked, a proof by that key, the attestation's or the one an
/// access key bound.
#[derive(Debug)]
struct AtTokenEndpoint {
    attested: Option<Arc<Attested>>,
    proof: Option<Proving>,
}

/// The key a proof at the token endpoint is signed with.
#[derive(Debug)]
enum Proving {
    /// The attestation's own key.
    Attestation,
    /// The key an access key bound.
    Bound(Arc<ProofKey>),
}

impl Authorizer for AtTokenEndpoint {
    fn attested(&self) -> Result<Option<Arc<Attested>>, Failure> {
        Ok(self.attested.clone())
    }

    fn prepare(&self, _: Listener, _: Option<&Arc<Attested>>) -> Result<(), Failure> {
        Ok(())
    }

    fn headers(
        &self,
        _: Listener,
        _: Option<&Arc<Attested>>,
        method: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<Vec<(&'static str, String)>, Failure> {
        let key = match (&self.proof, &self.attested) {
            (None, _) => return Ok(Vec::new()),
            (Some(Proving::Bound(key)), _) => &**key,
            (Some(Proving::Attestation), Some(attested)) => &attested.proof_key,
            (Some(Proving::Attestation), None) => {
                return Err(usage("no attestation is read: nothing to prove with"));
            }
        };
        let proof = key
            .proof(method, url, None, nonce, permguard_core::time::unix_now())
            .map_err(usage)?;
        Ok(vec![("DPoP", proof)])
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// `req1-iam-community.md` Configuration, Token renewal: a workload's token is obtained again
    /// when a third of its lifetime is left, the CLI's a minute before it expires, or at half a
    /// lifetime shorter than two minutes.
    #[test]
    fn a_token_is_renewed_ahead_as_its_holder_is() {
        assert_eq!(Renewal::Workload.ahead(600), 200);
        assert_eq!(Renewal::Workload.ahead(3_600), 1_200);
        assert_eq!(Renewal::Cli.ahead(3_600), 60);
        assert_eq!(Renewal::Cli.ahead(60), 30);
        assert_eq!(Renewal::Cli.ahead(1), 0);
        let issued = Issued {
            token: Credential::new(b"t".to_vec()),
            profile: Profile::Dpop,
            expires_at: 1_600,
            ahead: Renewal::Workload.ahead(600),
        };
        assert!(issued.serves(1_399));
        assert!(!issued.serves(1_400));
        assert!(issued.valid(1_599));
        assert!(format!("{issued:?}").contains(Credential::MASK));
    }

    fn secret() -> Zeroizing<String> {
        Zeroizing::new("pgsk_x".to_owned())
    }

    fn key() -> Credentials {
        Credentials::AccessKey {
            access_key: "pgak_A".to_owned(),
            secret_key: secret(),
        }
    }

    #[test]
    fn a_source_refuses_the_clear_and_an_unverified_authority() {
        let source = |url: &str, credentials, tls| {
            TokenSource::new(
                AuthorityPlane::at(url),
                credentials,
                None,
                Renewal::Cli,
                tls,
            )
        };
        assert!(source("http://127.0.0.1:8443", key(), TlsOptions::default()).is_err());
        let skip = TlsOptions {
            skip_verify: true,
            ..TlsOptions::default()
        };
        assert!(source("https://authority:8443", key(), skip).is_err());
        let empty = Credentials::AccessKey {
            access_key: String::new(),
            secret_key: secret(),
        };
        assert!(source("https://authority:8443", empty, TlsOptions::default()).is_err());
        let held = source("grpcs://authority:8443", key(), TlsOptions::default())
            .unwrap_or_else(|_| unreachable!("a source"));
        assert_eq!(held.access_key(), Some("pgak_A"));
        assert!(!format!("{held:?}").contains("pgsk_"));
        // An access key reaches TLS listeners only, as a bearer.
        assert_eq!(held.profile(Listener::Tls).expect("TLS"), Profile::Bearer);
        assert!(held.profile(Listener::Mtls).is_err());
    }

    /// Who can use mTLS: an access key's token is a bearer unless its client binds a key, which
    /// it generates and keeps for the source's life; a certificate binds its own key already.
    #[test]
    fn an_access_key_binds_a_key_of_its_own_only_when_asked() {
        let source = |credentials| {
            TokenSource::new(
                AuthorityPlane::at("https://authority:8443"),
                credentials,
                None,
                Renewal::Workload,
                TlsOptions::default(),
            )
            .unwrap_or_else(|_| unreachable!("a source"))
        };
        let bearer = source(key());
        assert_eq!(bearer.profile(Listener::Tls).expect("TLS"), Profile::Bearer);
        let bound = source(key()).binding_access_key().expect("bound");
        assert_eq!(bound.profile(Listener::Tls).expect("TLS"), Profile::Dpop);
        let first = bound.bind().expect("the key").jkt().to_owned();
        assert_eq!(bound.bind().expect("the same key").jkt(), first, "one key");
        assert!(
            bound.profile(Listener::Mtls).is_err(),
            "still no certificate"
        );
        let attested = source(Credentials::Attestation(AttestationFiles::new(
            "cert.pem".into(),
            "key.pem".into(),
        )));
        assert!(attested.binding_access_key().is_err());
    }

    /// The platform record names the Authority Plane a source asks: its address, and the issuer a
    /// token must carry.
    #[test]
    fn the_authority_plane_is_the_one_the_platform_record_names() {
        use permguard_core::identifier::Identifier;
        use permguard_core::platform::{AuthorityPlane as Named, Predecessor, SharedPlane};
        let id = |text: &str| Identifier::parse(text).expect("an identifier");
        let shared = |kind: &str| SharedPlane {
            identifier: id(&format!("permguard://acme.com/global/eu-west-1/{kind}")),
            peer: format!("https://{kind}.acme.internal:5445"),
            url: format!("https://{kind}.acme.com"),
            history: Vec::<Predecessor>::new(),
        };
        let record = PlatformRecord::new(
            PlatformRecord::VERSION,
            id("permguard://acme.com/global/eu-west-1/platform-plane"),
            Named {
                identifier: id("permguard://acme.com/global/eu-west-1/authority-plane"),
                url: "https://ap.acme.com:8443".to_owned(),
                issuer: "https://issuer.acme.com".to_owned(),
            },
            shared("audit-plane"),
            shared("inventory-plane"),
            format!("sha256:{}", "0".repeat(64)),
        )
        .expect("a record");
        assert_eq!(
            AuthorityPlane::of_record(&record),
            AuthorityPlane {
                url: "https://ap.acme.com:8443".to_owned(),
                issuer: Some("https://issuer.acme.com".to_owned()),
            }
        );
    }
}
