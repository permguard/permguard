// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Access tokens for a client (`req1-iam-community.md` SDKs, Token profiles, After the token):
//! obtained at the Authority Plane's token endpoint with the client's credential, for the one
//! destination the caller names, held while they serve and obtained again ahead of their end,
//! always by presenting the credential again, never by sending a token anywhere.
//!
//! | Credential  | Listener | Token                                            | Sent as                          |
//! | ----------- | -------- | ------------------------------------------------ | -------------------------------- |
//! | Credential  | TLS      | `token_type` `DPoP`, `cnf.jkt`, a proof at `/token` | `Authorization: DPoP` and `DPoP` |
//! | Credential  | mTLS     | `cnf.x5t#S256`, the certificate at `/token`       | `Authorization: Bearer`, the same certificate |
//! | JWT          | TLS      | `token_type` `DPoP`, `cnf.jkt` of the source's own key, the JWT a client assertion with a proof at `/token` | `Authorization: DPoP` and `DPoP` |
//! | JWT          | mTLS     | None: its holder has no certificate to show       | Refused                          |
//!
//! Tokens are held by issuer, subject, `resource`, scope, profile and confirmation, the
//! certificate's or the key's thumbprint: a token is never sent toward another destination, on a
//! listener of another profile, or beside a certificate it does not name. A workload's token is
//! obtained again when a third of its lifetime is left, the CLI's a minute before it expires, and
//! none outlives its credential's `notAfter`: once the certificate has expired no new token is
//! asked, and the tokens held serve until they end. Every token is bound to the credential's key;
//! none is issued without `cnf`. A JWT of an `oidc` source binds its tokens to the key the source
//! is given ([`TokenSource::bound_to`]) or generates, kept in memory for the source's life; its JWT
//! is asked of its provider at each token, a JWT being spent at `/token`. Nothing here prints,
//! traces or logs a token or a JWT: `Debug` of every type that holds one masks it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use permguard_core::platform::PlatformRecord;

use crate::authority::TokenAsk;
use crate::credentials::{Authorizer, Certificate, CertificateCredential, Listener};
use crate::dpop::ProofKey;
use crate::endpoint::Endpoint;
use crate::failure::Failure;
use crate::tls::{self, TlsOptions};
use zeroize::Zeroizing;

/// Why a JWT reaches no listener that asks for a client certificate, after the address the
/// transport names (`req1-iam-community.md` Example 4: the CLI with a JWT of an issuer).
pub const JWT_CERTIFICATE_ASKED: &str = "asks for a client certificate, and this client proves \
     itself with a JWT of an issuer. Use a certificate (credential.cert, credential.key) or an SVID \
     (credential.spiffe.socket), or a listener without mutual TLS.";

/// Why a `DPoP` token given reaches no listener that asks for a client certificate, after the
/// address the transport names.
pub const GIVEN_CERTIFICATE_ASKED: &str = "asks for a client certificate, and this client sends a \
     token bound to a key, which reaches listeners without mutual TLS only. Give a token bound to a \
     certificate with that certificate (credential.cert, credential.key), or use a listener without \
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

/// What a client proves who it is with at the token endpoint: one, never two. Permguard keeps no
/// secret of any identity, so a credential is never one.
#[derive(Debug)]
pub enum Credential {
    /// A certificate and its key, or an X.509-SVID, proving the client's identifier, read again
    /// on change.
    Certificate(CertificateCredential),
    /// A JWT of an `oidc` source, asked of its provider at each token: TLS listeners only.
    Jwt(Jwt),
}

/// Where a JWT of an `oidc` source comes from: a function the client asks at each token, such as
/// one that reads again the file the issuer's agent keeps fresh, since a JWT is spent at `/token`.
#[derive(Clone)]
pub struct Jwt(Arc<dyn Fn() -> Result<Zeroizing<String>, String> + Send + Sync>);

impl Jwt {
    /// The JWTs `provider` gives, one each time it is asked.
    pub fn provider(
        provider: impl Fn() -> Result<Zeroizing<String>, String> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(provider))
    }

    /// The JWT to present now.
    fn current(&self) -> Result<Zeroizing<String>, String> {
        (self.0)()
    }
}

impl std::fmt::Debug for Jwt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Jwt").finish_non_exhaustive()
    }
}

/// A token, its profile, and when it stops serving (seconds since the epoch).
#[derive(Clone)]
pub struct Issued {
    pub token: tls::Secret,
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
            .field("token", &tls::Secret::MASK)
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
    credential: Credential,
    scope: Option<String>,
    renewal: Renewal,
    /// How the Authority Plane's own certificate is checked; never a client identity or a token
    /// of its own: the credential is what the source presents.
    tls: TlsOptions,
    held: Mutex<HashMap<Held, Issued>>,
    /// The key a JWT's tokens are bound to: generated for this source, never written anywhere,
    /// kept for its life, or the one it is given.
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
            .field("credential", &self.credential)
            .field("scope", &self.scope)
            .field("renewal", &self.renewal)
            .finish_non_exhaustive()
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
    /// A source of `credential`'s tokens at `authority` (`https://` or `grpcs://`), asking
    /// `scope`, everything the identity's permissions give when `None`, renewed as `renewal` says. The TLS options name
    /// the authority the Authority Plane's certificate is checked against; their client identity
    /// and bearer are never used there: the credential is.
    pub fn new(
        authority: AuthorityPlane,
        credential: Credential,
        scope: Option<String>,
        renewal: Renewal,
        mut tls: TlsOptions,
    ) -> Result<Self, Failure> {
        let endpoint =
            Endpoint::parse(&authority.url).map_err(|error| Failure::usage(error.to_string()))?;
        if !endpoint.is_tls() {
            return Err(Failure::usage(
                "a credential is presented only over TLS: the Authority Plane's endpoint is \
                 https:// or grpcs://",
            ));
        }
        if tls.skip_verify {
            return Err(Failure::usage(
                "a credential is presented only over verified TLS: --tls-skip-verify would hand \
                 it to whoever answered; trust the Authority Plane's authority instead",
            ));
        }
        tls.token = None;
        tls.authorizer = None;
        tls.cert_file = None;
        tls.key_file = None;
        tls.key_pem = None;
        Ok(Self {
            authority,
            credential,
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

    /// The same source of a JWT, binding its tokens to `key`, one its holder keeps between runs
    /// rather than one generated for this source's life alone.
    pub fn bound_to(self, key: ProofKey) -> Result<Self, Failure> {
        if !matches!(self.credential, Credential::Jwt(_)) {
            return Err(Failure::usage(
                "a key kept between runs binds the tokens of a JWT; a certificate's are bound to \
                 its own key",
            ));
        }
        let _ = self.bound.set(Arc::new(key));
        Ok(self)
    }

    /// The key the JWT's tokens are bound to: the one the source was given, else generated the
    /// first time.
    fn bind(&self) -> Result<Arc<ProofKey>, Failure> {
        if let Some(key) = self.bound.get() {
            return Ok(Arc::clone(key));
        }
        let generated = Arc::new(ProofKey::generate().map_err(Failure::usage)?);
        // Two threads may generate at once: the first kept is the source's one key.
        let _ = self.bound.set(generated);
        Ok(Arc::clone(
            self.bound
                .get()
                .unwrap_or_else(|| unreachable!("set just now")),
        ))
    }

    /// The key a `DPoP` token of this source is proved with: the credential's, or the one the
    /// JWT's tokens are bound to.
    fn proof_key<'a>(&'a self, certificate: Option<&'a Arc<Certificate>>) -> Option<&'a ProofKey> {
        match certificate {
            Some(certificate) => Some(&certificate.proof_key),
            None => self.bound.get().map(|key| &**key),
        }
    }

    /// The thumbprint of the key the source binds its tokens to, once it binds one: what a JWT's
    /// tokens are kept under beside the JWT's holder.
    pub fn bound_jkt(&self) -> Option<&str> {
        self.bound.get().map(|key| key.jkt())
    }

    /// The credential as its files hold it now, re-read: the one a connection shows and a token
    /// is bound to.
    pub fn certificate(&self) -> Result<Option<Arc<Certificate>>, Failure> {
        match &self.credential {
            Credential::Jwt(_) => Ok(None),
            Credential::Certificate(files) => files.current().map(Some).map_err(Failure::usage),
        }
    }

    /// The profile a token toward `listener` takes with this source's credential.
    pub fn profile(&self, listener: Listener) -> Result<Profile, Failure> {
        match (&self.credential, listener) {
            (Credential::Certificate(_), Listener::Tls) => Ok(Profile::Dpop),
            (Credential::Certificate(_), Listener::Mtls) => Ok(Profile::Certificate),
            (Credential::Jwt(_), Listener::Tls) => Ok(Profile::Dpop),
            // `req1-iam-community.md` CLI: with a JWT it reaches TLS listeners only.
            (Credential::Jwt(_), Listener::Mtls) => Err(Failure {
                reason: permguard_core::codes::client::TLS_CLIENT_CERTIFICATE_REQUIRED.to_owned(),
                ..Failure::usage(JWT_CERTIFICATE_ASKED)
            }),
        }
    }

    /// The token toward `resource`, the Authority Plane itself when `None`, for a connection to
    /// `listener` showing `certificate`: the one held while it serves, otherwise a new one. Once the
    /// credential has expired no new token is asked, and the one held serves until it ends; so
    /// does it while the Authority Plane cannot give another.
    pub fn token(
        &self,
        resource: Option<&str>,
        listener: Listener,
        certificate: Option<&Arc<Certificate>>,
    ) -> Result<Issued, Failure> {
        let profile = self.profile(listener)?;
        let current;
        let certificate = match (&self.credential, certificate) {
            // A JWT's tokens are held under the key they are bound to, bound before the first.
            (Credential::Jwt(_), _) => {
                self.bind()?;
                None
            }
            (Credential::Certificate(_), Some(certificate)) => Some(certificate),
            (Credential::Certificate(_), None) => {
                current = self.certificate()?;
                current.as_ref()
            }
        };
        let key = self.key(resource, profile, certificate);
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
        let obtained = match certificate {
            Some(certificate) if certificate.not_after <= now => {
                Err(crate::credentials::expired(certificate))
            }
            _ => self.obtain(resource, profile, certificate, now, None),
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
    /// (`permguard authority token`).
    pub fn issue(
        &self,
        resource: Option<&str>,
        listener: Listener,
        lifetime: Option<u64>,
    ) -> Result<Issued, Failure> {
        let profile = self.profile(listener)?;
        let certificate = self.certificate()?;
        let now = permguard_core::time::unix_now();
        if let Some(certificate) = &certificate
            && certificate.not_after <= now
        {
            return Err(crate::credentials::expired(certificate));
        }
        self.obtain(resource, profile, certificate.as_ref(), now, lifetime)
    }

    /// Holds `issued`, a token toward `resource` obtained before and kept by the caller, when it
    /// still serves.
    pub fn hold(&self, resource: Option<&str>, issued: Issued) -> Result<(), Failure> {
        let certificate = self.certificate()?;
        let key = self.key(resource, issued.profile, certificate.as_ref());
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
        certificate: Option<&Arc<Certificate>>,
    ) -> Held {
        let (subject, confirmation) = match (&self.credential, certificate, profile) {
            // Its subject is what the JWT the provider gives maps to, unknown before a token: the
            // key it is bound to names it.
            (Credential::Jwt(_), _, _) => (
                String::new(),
                self.bound
                    .get()
                    .map(|key| key.jkt().to_owned())
                    .unwrap_or_default(),
            ),
            // A certificate that names no `client_id` is mapped by its source's rules, unknown
            // before a token: its thumbprint names it.
            (Credential::Certificate(_), Some(certificate), Profile::Dpop) => (
                certificate.client_id.clone().unwrap_or_default(),
                certificate.proof_key.jkt().to_owned(),
            ),
            (Credential::Certificate(_), Some(certificate), _) => (
                certificate.client_id.clone().unwrap_or_default(),
                certificate.x5t.clone(),
            ),
            (Credential::Certificate(_), None, _) => (String::new(), String::new()),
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
        certificate: Option<&Arc<Certificate>>,
        now: u64,
        lifetime: Option<u64>,
    ) -> Result<Issued, Failure> {
        let mut tls = self.tls.clone();
        let mut client_assertion = Zeroizing::new(String::new());
        let client_id = match (&self.credential, certificate) {
            (Credential::Jwt(jwt), _) => {
                let key = self.bind()?;
                tls.authorizer = Some(Arc::new(AtTokenEndpoint {
                    certificate: None,
                    proof: Some(Proving::Bound(key)),
                }));
                client_assertion = jwt.current().map_err(Failure::usage)?;
                String::new()
            }
            (Credential::Certificate(_), Some(certificate)) => {
                tls.authorizer = Some(Arc::new(AtTokenEndpoint {
                    certificate: Some(Arc::clone(certificate)),
                    proof: (profile == Profile::Dpop).then_some(Proving::Credential),
                }));
                certificate.client_id.clone().unwrap_or_default()
            }
            (Credential::Certificate(_), None) => {
                return Err(Failure::usage(
                    "no credential is read: nothing to ask a token with",
                ));
            }
        };
        let authority =
            crate::authority::client(&self.authority.url, &tls, Box::new(crate::narrate::Silent))
                .map_err(Failure::usage)?;
        let answer = authority.issue_token(&TokenAsk {
            client_id,
            scope: self.scope.clone(),
            lifetime,
            resource: resource.map(str::to_owned),
            authorization_details: None,
            client_assertion,
        })?;
        let expected_type = if profile == Profile::Dpop {
            "dpop"
        } else {
            "bearer"
        };
        let claims = permguard_host_core::token::is_access_token(&answer.access_token)
            .then(|| permguard_host_core::token::claims_of(&answer.access_token))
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
        let bound = match (profile, certificate, self.proof_key(certificate)) {
            (Profile::Dpop, _, Some(key)) => {
                claims["cnf"] == serde_json::json!({ "jkt": key.jkt() })
            }
            (Profile::Certificate, Some(certificate), _) => {
                claims["cnf"] == serde_json::json!({ "x5t#S256": certificate.x5t })
            }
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
        let ends = certificate.map_or(u64::MAX, |certificate| certificate.not_after);
        Ok(Issued {
            token: tls::Secret::new(answer.access_token.into_bytes()),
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
    fn certificate(&self) -> Result<Option<Arc<Certificate>>, Failure> {
        self.source.certificate()
    }

    fn prepare(
        &self,
        listener: Listener,
        certificate: Option<&Arc<Certificate>>,
    ) -> Result<(), Failure> {
        self.source
            .token(self.resource.as_deref(), listener, certificate)
            .map(drop)
    }

    fn headers(
        &self,
        listener: Listener,
        certificate: Option<&Arc<Certificate>>,
        method: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<Vec<(&'static str, String)>, Failure> {
        let issued = self
            .source
            .token(self.resource.as_deref(), listener, certificate)?;
        let token = std::str::from_utf8(issued.token.expose())
            .ok()
            .filter(|token| token.bytes().all(|byte| (0x21..0x7f).contains(&byte)))
            .ok_or_else(|| refused("the token is not one printable word"))?;
        match (issued.profile, self.source.proof_key(certificate)) {
            (Profile::Dpop, Some(key)) => {
                let proof = key
                    .proof(
                        method,
                        url,
                        Some(token),
                        nonce,
                        permguard_core::time::unix_now(),
                    )
                    .map_err(Failure::usage)?;
                Ok(vec![
                    ("Authorization", format!("DPoP {token}")),
                    ("DPoP", proof),
                ])
            }
            (Profile::Dpop, None) => Err(Failure::usage(
                "a DPoP token is sent only with its key's proof",
            )),
            (Profile::Certificate, _) => Ok(vec![("Authorization", format!("Bearer {token}"))]),
        }
    }

    fn refused(&self) {
        self.source.forget();
    }
}

/// A `DPoP` token given by its holder with the private key of its `cnf.jkt`, never renewed
/// (`req1-iam-community.md` CLI: `--token-file` with `--token-key-file`; SDKs: a token given):
/// every request toward a TLS listener carries it under the `DPoP` scheme with a proof of that
/// key. A token bound to a certificate is given with that certificate instead, shown on mTLS
/// beside [`TlsOptions::token`].
pub struct Given {
    token: tls::Secret,
    key: ProofKey,
}

impl Given {
    /// `token`, bound to `key`.
    pub fn new(token: tls::Secret, key: ProofKey) -> Self {
        Self { token, key }
    }
}

impl std::fmt::Debug for Given {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Given")
            .field("token", &tls::Secret::MASK)
            .field("key", &self.key)
            .finish()
    }
}

impl Authorizer for Given {
    fn certificate(&self) -> Result<Option<Arc<Certificate>>, Failure> {
        Ok(None)
    }

    fn prepare(&self, listener: Listener, _: Option<&Arc<Certificate>>) -> Result<(), Failure> {
        match listener {
            Listener::Tls => Ok(()),
            Listener::Mtls => Err(Failure {
                reason: permguard_core::codes::client::TLS_CLIENT_CERTIFICATE_REQUIRED.to_owned(),
                ..Failure::usage(GIVEN_CERTIFICATE_ASKED)
            }),
        }
    }

    fn headers(
        &self,
        listener: Listener,
        certificate: Option<&Arc<Certificate>>,
        method: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<Vec<(&'static str, String)>, Failure> {
        self.prepare(listener, certificate)?;
        let token = std::str::from_utf8(self.token.expose())
            .ok()
            .filter(|token| {
                !token.is_empty() && token.bytes().all(|byte| (0x21..0x7f).contains(&byte))
            })
            .ok_or_else(|| Failure::usage("the token is not one printable word"))?;
        let proof = self
            .key
            .proof(
                method,
                url,
                Some(token),
                nonce,
                permguard_core::time::unix_now(),
            )
            .map_err(Failure::usage)?;
        Ok(vec![
            ("Authorization", format!("DPoP {token}")),
            ("DPoP", proof),
        ])
    }
}

/// What a request to the token endpoint shows: a credential's certificate, on its connection,
/// and, when a token bound to a key is asked, a proof by the credential's own key.
#[derive(Debug)]
struct AtTokenEndpoint {
    certificate: Option<Arc<Certificate>>,
    proof: Option<Proving>,
}

/// The key a proof at `/token` is signed with.
#[derive(Debug)]
enum Proving {
    /// The credential's own key.
    Credential,
    /// The key a JWT's tokens are bound to.
    Bound(Arc<ProofKey>),
}

impl Authorizer for AtTokenEndpoint {
    fn certificate(&self) -> Result<Option<Arc<Certificate>>, Failure> {
        Ok(self.certificate.clone())
    }

    fn prepare(&self, _: Listener, _: Option<&Arc<Certificate>>) -> Result<(), Failure> {
        Ok(())
    }

    fn headers(
        &self,
        _: Listener,
        _: Option<&Arc<Certificate>>,
        method: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<Vec<(&'static str, String)>, Failure> {
        let key = match (&self.proof, &self.certificate) {
            (None, _) => return Ok(Vec::new()),
            (Some(Proving::Bound(key)), _) => &**key,
            (Some(Proving::Credential), Some(certificate)) => &certificate.proof_key,
            (Some(Proving::Credential), None) => {
                return Err(Failure::usage(
                    "no credential is read: nothing to prove with",
                ));
            }
        };
        let proof = key
            .proof(method, url, None, nonce, permguard_core::time::unix_now())
            .map_err(Failure::usage)?;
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
            token: tls::Secret::new(b"t".to_vec()),
            profile: Profile::Dpop,
            expires_at: 1_600,
            ahead: Renewal::Workload.ahead(600),
        };
        assert!(issued.serves(1_399));
        assert!(!issued.serves(1_400));
        assert!(issued.valid(1_599));
        assert!(format!("{issued:?}").contains(tls::Secret::MASK));
    }

    fn certificate() -> Credential {
        Credential::Certificate(CertificateCredential::new(
            "cert.pem".into(),
            "key.pem".into(),
        ))
    }

    /// A credential is presented over verified TLS only; its token is bound to its key, by DPoP
    /// on a TLS listener and by its certificate on mTLS.
    #[test]
    fn a_source_refuses_the_clear_and_an_unverified_authority() {
        let source = |url: &str, tls| {
            TokenSource::new(
                AuthorityPlane::at(url),
                certificate(),
                None,
                Renewal::Cli,
                tls,
            )
        };
        assert!(source("http://127.0.0.1:8443", TlsOptions::default()).is_err());
        let skip = TlsOptions {
            skip_verify: true,
            ..TlsOptions::default()
        };
        assert!(source("https://authority:8443", skip).is_err());
        let held = source("grpcs://authority:8443", TlsOptions::default())
            .unwrap_or_else(|_| unreachable!("a source"));
        assert_eq!(held.profile(Listener::Tls).expect("TLS"), Profile::Dpop);
        assert_eq!(
            held.profile(Listener::Mtls).expect("mTLS"),
            Profile::Certificate
        );
    }

    /// The platform record names the Authority Plane a source asks: its address, and the issuer a
    /// token must carry.
    #[test]
    fn the_authority_plane_is_the_one_the_platform_record_names() {
        use permguard_core::identifier::PermguardId;
        use permguard_core::platform::{AuthorityPlane as Named, Predecessor, SharedPlane};
        let id = |text: &str| PermguardId::parse(text).expect("an identifier");
        let shared = |kind: &str| SharedPlane {
            identifier: id(&format!(
                "permguard://acme.com/global/eu-west-1/platform/{kind}"
            )),
            peer: format!("https://{kind}.acme.internal:5445"),
            url: format!("https://{kind}.acme.com"),
            history: Vec::<Predecessor>::new(),
        };
        let record = PlatformRecord::new(
            PlatformRecord::VERSION,
            id("permguard://acme.com/global/eu-west-1/platform/platform-plane"),
            permguard_core::platform::development_infrastructure(),
            Named {
                identifier: id("permguard://acme.com/global/eu-west-1/platform/authority-plane"),
                url: "https://ap.acme.com:8443".to_owned(),
                issuer: "https://issuer.acme.com".to_owned(),
            },
            shared("audit-plane/default"),
            shared("inventory-plane/default"),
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
