// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a coordinating Plane in the Host's own process authenticates the Host and its spaces with
//! (`req1-iam-community.md` Key registration, Run a Plane with its attestation, Token profiles).
//!
//! ```text
//! registrant ── its attestation ──▶ /token of the Authority Plane the platform record names
//!            ◀── a token, aud the coordinator, bound to the certificate (cnf.x5t#S256)
//! token + certificate ──▶ the process's authenticator, on the attestation profile ──▶ Actor
//! Actor + the certificate's key ──▶ the coordinator's facade, as its routes call it
//! ```
//!
//! | Rule                       | Here                                                           |
//! | -------------------------- | -------------------------------------------------------------- |
//! | nothing minted             | every token comes from `/token`, asked with the registrant's own attestation |
//! | the Authority Plane proved | under `platform.anchor`, as the identifier the platform record names |
//! | nothing bypassed           | the token is verified by the authenticator every listener uses, its `aud` the coordinator, its `cnf.x5t#S256` the certificate presented |
//! | the key the call proves    | the key of that certificate, what a registration's `attestation` names |
//!
//! The same shapes as a call on the Peer API of a coordinator elsewhere (WP-26): only the
//! transport is left out.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_client::Endpoint;
use permguard_client::credentials::{AttestationFiles, Listener};
use permguard_client::tls::{ServerTrusted, TlsOptions};
use permguard_client::token_source::{AuthorityPlane, Credentials, Renewal, TokenSource};
use permguard_core::PlaneContext;
use permguard_core::authz::{Actor, Authenticator, ListenerProfile, Presented};
use permguard_core::codes;
use permguard_core::identifier::Identifier;
use permguard_host::attestation::{KeyAt, Source, SpaceAttestation, SpaceAttestations};
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};
use permguard_host::membership::registration::host::{InProcess, Registrant};
use permguard_host::membership::registration::keys::AttestationKey;
use permguard_host::platform::HeldPlatform;
use permguard_host::session::Refusal;
use permguard_host::spaces::PlaneId;

/// What a registrant's call carries once its token is verified: who it acts as, and the
/// attestation key it proved.
pub struct Called {
    pub actor: Actor,
    pub attestation: AttestationKey,
}

/// How long one exchange with the Authority Plane may take.
const AUTHORITY_TIMEOUT: Duration = Duration::from_secs(10);

/// The Authority Plane as a coordinating Plane reaches it: its client, and where it answers.
pub struct Authority {
    /// Its identifier, as the platform record names it.
    pub identifier: Identifier,
    pub client: permguard_client::http::Client,
    pub endpoint: Endpoint,
}

/// Every Host the Authority Plane revoked, each page of its revocations read under the coordinating
/// Plane's own token (`GET /authority/v1/revocations`, readable under `keys.report` for the Hosts
/// revoked: D-578).
pub fn revoked_hosts(authority: &Authority) -> Result<Vec<Identifier>, String> {
    const REVOCATIONS: &str = "/authority/v1/revocations";
    const PAGE: usize = 1000;
    let mut hosts = Vec::new();
    let mut page_token = String::new();
    loop {
        let path = if page_token.is_empty() {
            format!("{REVOCATIONS}?page_size={PAGE}")
        } else {
            format!("{REVOCATIONS}?page_size={PAGE}&page_token={page_token}")
        };
        let answer = authority
            .client
            .get(&authority.endpoint, &path)
            .map_err(|error| error.to_string())?;
        if answer.status != 200 {
            return Err(format!(
                "the Authority Plane answered {}: {}",
                answer.status, answer.body
            ));
        }
        let page: serde_json::Value = serde_json::from_str(&answer.body)
            .map_err(|error| format!("the revocations do not read: {error}"))?;
        for revocation in page["revocations"].as_array().into_iter().flatten() {
            if revocation["revoked"] == "host"
                && let Some(identifier) = revocation["identifier"].as_str()
                && let Ok(identifier) = Identifier::parse(identifier)
            {
                hosts.push(identifier);
            }
        }
        match page["next_page_token"].as_str() {
            Some(next) if !next.is_empty() && next != page_token => page_token = next.to_owned(),
            _ => return Ok(hosts),
        }
    }
}

/// The Host's and its spaces' calls toward a coordinator of this process.
pub struct Registrants {
    authenticator: Arc<dyn Authenticator>,
    platform: Arc<HeldPlatform>,
    anchor: Arc<PlatformAnchor>,
    attestations: Arc<SpaceAttestations>,
    sources: Mutex<HashMap<Option<PlaneId>, Made>>,
}

/// One registrant's source, the Host's own under `None`, with the Authority Plane's address it was
/// made for: a new address the record publishes makes a new one.
type Made = (String, Arc<TokenSource>);

impl std::fmt::Debug for Registrants {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registrants").finish_non_exhaustive()
    }
}

fn unavailable(reason: impl Into<String>) -> Refusal {
    Refusal {
        code: codes::common::UNAVAILABLE,
        reason: reason.into(),
    }
}

/// What a [`Registrants`] is made of, taken from the composition and owned: a pass that could not
/// make one at start makes it again at its next tick.
#[derive(Clone)]
pub struct Parts {
    config: permguard_core::Config,
    in_process: Option<Arc<InProcess>>,
    platform: Option<Arc<HeldPlatform>>,
    attestations: Option<Arc<SpaceAttestations>>,
}

impl Parts {
    /// The parts the Host composed under `context`.
    pub fn of(context: &PlaneContext<'_>) -> Self {
        Self {
            config: context.config().clone(),
            in_process: context.extension::<InProcess>(),
            platform: context.extension::<HeldPlatform>(),
            attestations: context.extension::<SpaceAttestations>(),
        }
    }
}

impl Registrants {
    /// The calls of the Host composed under `context`: its authenticator, its platform record,
    /// `platform.anchor` and every space's attestation.
    pub fn of(context: &PlaneContext<'_>) -> Result<Self, String> {
        Self::made(&Parts::of(context))
    }

    /// The calls `parts` make: `platform.anchor` read now.
    pub fn made(parts: &Parts) -> Result<Self, String> {
        let authenticator = Arc::clone(
            parts
                .in_process
                .as_ref()
                .ok_or("the Host publishes no coordinator of this process")?
                .authenticator(),
        );
        let platform = parts
            .platform
            .clone()
            .ok_or("the Host holds no platform record")?;
        let named = parts
            .config
            .platform()
            .ok_or("`platform` names no Platform Plane")?;
        let anchor = Arc::new(PlatformAnchor::read(&parts.config.resolve(named.anchor()))?);
        let attestations = parts
            .attestations
            .clone()
            .ok_or("the Host read no attestation")?;
        Ok(Self {
            authenticator,
            platform,
            anchor,
            attestations,
            sources: Mutex::new(HashMap::new()),
        })
    }

    /// The attestation of `registrant`: the Host's own, or the space's of that plane id.
    fn attestation(&self, registrant: Registrant) -> Option<&SpaceAttestation> {
        let space = match registrant {
            Registrant::Host => None,
            Registrant::Space(plane_id) => Some(plane_id),
        };
        self.attestations
            .0
            .iter()
            .find(|attestation| attestation.space == space)
    }

    /// The tokens of the attestation of the space `space`, the Host's own under `None`, at the
    /// Authority Plane the platform record names now, proved under `platform.anchor` (D-236).
    pub fn source(&self, space: Option<PlaneId>) -> Result<Arc<TokenSource>, String> {
        let record = self
            .platform
            .current()
            .ok_or("the Host holds no platform record yet")?;
        let url = record.authority().url.clone();
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((made_for, source)) = sources.get(&space)
            && *made_for == url
        {
            return Ok(Arc::clone(source));
        }
        let attestation = self
            .attestations
            .0
            .iter()
            .find(|attestation| attestation.space == space)
            .ok_or("the space has no attestation")?;
        let files = match &attestation.source {
            Source::Files {
                certificate,
                key: KeyAt::File(key),
            } => AttestationFiles::new(certificate.clone(), key.clone()),
            Source::Files {
                certificate,
                key: KeyAt::Held(key),
            } => AttestationFiles::held(certificate.clone(), Arc::clone(key)),
            Source::Svid { socket, id } => AttestationFiles::svid(socket, Some(id))?,
        };
        let tls = TlsOptions {
            server_trust: Some(ServerTrusted(Arc::new(UnderAnchor::new(
                Arc::clone(&self.anchor),
                record.authority().identifier.clone(),
            )))),
            ..TlsOptions::default()
        };
        let source = Arc::new(
            TokenSource::new(
                AuthorityPlane::of_record(&record),
                Credentials::Attestation(files),
                None,
                Renewal::Workload,
                tls,
            )
            .map_err(|failure| failure.detail)?,
        );
        sources.insert(space, (url, Arc::clone(&source)));
        Ok(source)
    }

    /// A client of the Authority Plane the platform record names, proved under `platform.anchor`,
    /// every request carrying a token of the space attested as `identifier` toward it: what a
    /// coordinating Plane asks the Authority Plane with, its own token (`key-reporter`).
    pub fn authority(&self, identifier: &Identifier) -> Result<Authority, String> {
        let space = self
            .attestations
            .of(identifier)
            .ok_or_else(|| format!("{identifier} has no attestation in this process"))?
            .space;
        let source = self.source(space)?;
        let record = self
            .platform
            .current()
            .ok_or("the Host holds no platform record yet")?;
        let authority = &record.authority().identifier;
        let tls = TlsOptions {
            authorizer: Some(source.toward(Some(&authority.to_string()))),
            server_trust: Some(ServerTrusted(Arc::new(UnderAnchor::new(
                Arc::clone(&self.anchor),
                authority.clone(),
            )))),
            ..TlsOptions::default()
        };
        let endpoint =
            Endpoint::parse(&record.authority().url).map_err(|error| error.to_string())?;
        let client = permguard_client::http::Client::new(AUTHORITY_TIMEOUT, tls, true)
            .map_err(|error| error.to_string())?;
        Ok(Authority {
            identifier: authority.clone(),
            client,
            endpoint,
        })
    }

    /// `registrant`'s call toward `coordinator`: a token the Authority Plane issued it toward the
    /// coordinator, bound to its certificate, verified by the process's authenticator with that
    /// certificate on the attestation profile, as an `attestation` listener verifies it.
    pub fn call(
        &self,
        registrant: Registrant,
        coordinator: &Identifier,
    ) -> Result<Called, Refusal> {
        let attestation = self
            .attestation(registrant)
            .ok_or_else(|| unavailable("the registrant has no attestation in this process"))?;
        let source = self
            .source(attestation.space)
            .map_err(|why| unavailable(format!("{}: {why}", attestation.identifier)))?;
        let attested = source
            .attested()
            .map_err(|failure| unavailable(failure.detail))?
            .ok_or_else(|| unavailable("the attestation does not read"))?;
        let issued = source
            .token(
                Some(&coordinator.to_string()),
                Listener::Mtls,
                Some(&attested),
            )
            .map_err(|failure| {
                unavailable(format!(
                    "no token toward {coordinator} for {}: {} ({})",
                    attestation.identifier, failure.detail, failure.reason
                ))
            })?;
        let chain = attested.chain();
        let leaf = chain
            .first()
            .ok_or_else(|| unavailable("the attestation holds no certificate"))?;
        let peer = permguard_transport::identity_of(leaf)
            .ok_or_else(|| unavailable("the attestation's certificate does not read"))?
            .with_chain(chain.iter().map(|der| der.as_ref().to_vec()).collect());
        let bearer = std::str::from_utf8(issued.token.expose())
            .map_err(|_| unavailable("the token is not text"))?;
        let audiences = [coordinator.clone()];
        let presented =
            Presented::new(Some(&peer), Some(bearer)).on(ListenerProfile::Attestation, &audiences);
        let actor = self
            .authenticator
            .authenticate(&presented)
            .map_err(|denial| {
                if denial.is_pending() {
                    unavailable(denial.message().to_owned())
                } else {
                    // Refused as a listener refuses it, revoked by a change of the rights among
                    // others: the next call asks a new one, never this one again.
                    source.forget();
                    Refusal {
                        code: codes::common::UNAUTHENTICATED,
                        reason: denial.message().to_owned(),
                    }
                }
            })?;
        let attestation = AttestationKey::of_certificate(leaf.as_ref()).map_err(unavailable)?;
        Ok(Called { actor, attestation })
    }
}
