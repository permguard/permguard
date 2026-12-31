// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a coordinating Plane in the Host's own process authenticates the Host and its spaces with
//! (`req1-iam-community.md` Key registration, Run a Plane with its credential, Token profiles).
//!
//! ```text
//! registrant ── its credential ──▶ /token of the Authority Plane the platform record names
//!            ◀── a token, aud the coordinator, bound to the certificate (cnf.x5t#S256)
//! token + certificate ──▶ the process's authenticator, on the credential profile ──▶ Actor
//! Actor + the certificate's key ──▶ the coordinator's facade, as its routes call it
//! ```
//!
//! | Rule                       | Here                                                           |
//! | -------------------------- | -------------------------------------------------------------- |
//! | nothing minted             | every token comes from `/token`, asked with the registrant's own credential |
//! | the Authority Plane proved | under `platform.anchor`, as the identifier the platform record names |
//! | nothing bypassed           | the token is verified by the authenticator every listener uses, its `aud` the coordinator, its `cnf.x5t#S256` the certificate presented |
//! | the key the call proves    | the key of that certificate, what a registration's `credential` names |
//!
//! The same shapes as a call on the Peer API of a coordinator elsewhere (WP-26): only the
//! transport is left out.

use std::sync::Arc;
use std::time::Duration;

use permguard_core::PlaneContext;
use permguard_core::authz::{Actor, Authenticator, ListenerProfile, Presented};
use permguard_core::codes;
use permguard_core::identifier::PermguardId;
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};
use permguard_host::credential::{SpaceCredential, SpaceCredentials};
use permguard_host::membership::registration::host::{InProcess, Registrant};
use permguard_host::membership::registration::keys::CredentialKey;
use permguard_host::platform::HeldPlatform;
use permguard_host::session::Refusal;
use permguard_host_core::ids::PlaneId;
use permguard_outbound::registration::SpaceSources;
use permguard_peer_client::Endpoint;
use permguard_peer_client::credentials::Listener;
use permguard_peer_client::tls::{ServerTrusted, TlsOptions};
use permguard_peer_client::token_source::TokenSource;

/// What a registrant's call carries once its token is verified: who it acts as, and the
/// credential key it proved.
pub struct Called {
    pub actor: Actor,
    pub credential: CredentialKey,
}

/// How long one exchange with the Authority Plane may take.
const AUTHORITY_TIMEOUT: Duration = Duration::from_secs(10);

/// The Authority Plane as a coordinating Plane reaches it: its client, and where it answers.
pub struct Authority {
    /// Its identifier, as the platform record names it.
    pub identifier: PermguardId,
    pub client: permguard_peer_client::http::Client,
    pub endpoint: Endpoint,
}

/// The Host's and its spaces' calls toward a coordinator of this process.
pub struct Registrants {
    authenticator: Arc<dyn Authenticator>,
    platform: Arc<HeldPlatform>,
    anchor: Arc<PlatformAnchor>,
    credentials: Arc<SpaceCredentials>,
    sources: SpaceSources,
}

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
    credentials: Option<Arc<SpaceCredentials>>,
    metrics: permguard_core::Metrics,
}

impl Parts {
    /// The parts the Host composed under `context`.
    pub fn of(context: &PlaneContext<'_>) -> Self {
        Self {
            config: context.config().clone(),
            in_process: context.extension::<InProcess>(),
            platform: context.extension::<HeldPlatform>(),
            credentials: context.extension::<SpaceCredentials>(),
            metrics: context.metrics().clone(),
        }
    }
}

impl Registrants {
    /// The calls of the Host composed under `context`: its authenticator, its platform record,
    /// `platform.anchor` and every space's credential.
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
        let credentials = parts
            .credentials
            .clone()
            .ok_or("the Host read no credential")?;
        Ok(Self {
            authenticator,
            sources: SpaceSources::new(
                Arc::clone(&platform),
                Arc::clone(&anchor),
                Arc::clone(&credentials),
            )
            .metered(parts.metrics.clone()),
            platform,
            anchor,
            credentials,
        })
    }

    /// The credential of `registrant`: the Host's own, or the space's of that plane id.
    fn credential(&self, registrant: Registrant) -> Option<&SpaceCredential> {
        let space = match registrant {
            Registrant::Host => None,
            Registrant::Space(plane_id) => Some(plane_id),
        };
        self.credentials
            .0
            .iter()
            .find(|credential| credential.space == space)
    }

    /// The tokens of the credential of the space `space`, the Host's own under `None`, at the
    /// Authority Plane the platform record names now, proved under `platform.anchor` (D-236).
    pub fn source(&self, space: Option<PlaneId>) -> Result<Arc<TokenSource>, String> {
        self.sources.source(space)
    }

    /// A client of the Authority Plane the platform record names, proved under `platform.anchor`,
    /// every request carrying a token of the space attested as `identifier` toward it: what a
    /// coordinating Plane asks the Authority Plane with, its own token (`key-reporter`).
    pub fn authority(&self, identifier: &PermguardId) -> Result<Authority, String> {
        let space = self
            .credentials
            .of(identifier)
            .ok_or_else(|| format!("{identifier} has no credential in this process"))?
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
        let client = permguard_peer_client::http::Client::background(AUTHORITY_TIMEOUT, tls, true)
            .map_err(|error| error.to_string())?;
        Ok(Authority {
            identifier: authority.clone(),
            client,
            endpoint,
        })
    }

    /// What `act` answers for `registrant`'s call toward `coordinator`, made once more with a new
    /// token when the token is refused (`unauthenticated`), by this process's authenticator or by
    /// the coordinator: a change of permissions revokes the tokens of every identifier whose
    /// permissions it changes, and a call refused at authentication applied nothing
    /// (`req1-iam-community.md` Revocation; D-WP41-3).
    pub fn acting<T>(
        &self,
        registrant: Registrant,
        coordinator: &PermguardId,
        act: impl Fn(&Called) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let attempt = || {
            self.call(registrant, coordinator)
                .and_then(|called| act(&called))
        };
        match attempt() {
            Err(refusal) if refusal.code == codes::common::UNAUTHENTICATED => {
                if let Some(credential) = self.credential(registrant)
                    && let Ok(source) = self.source(credential.space)
                {
                    source.forget();
                }
                attempt()
            }
            answered => answered,
        }
    }

    /// `registrant`'s call toward `coordinator`: a token the Authority Plane issued it toward the
    /// coordinator, bound to its certificate, verified by the process's authenticator with that
    /// certificate on the credential profile, as a `credential` listener verifies it.
    pub fn call(
        &self,
        registrant: Registrant,
        coordinator: &PermguardId,
    ) -> Result<Called, Refusal> {
        let credential = self
            .credential(registrant)
            .ok_or_else(|| unavailable("the registrant has no credential in this process"))?;
        let source = self
            .source(credential.space)
            .map_err(|why| unavailable(format!("{}: {why}", credential.identifier)))?;
        let certificate = source
            .certificate()
            .map_err(|failure| unavailable(failure.detail))?
            .ok_or_else(|| unavailable("the credential does not read"))?;
        let issued = source
            .token(
                Some(&coordinator.to_string()),
                Listener::Mtls,
                Some(&certificate),
            )
            .map_err(|failure| {
                unavailable(format!(
                    "no token toward {coordinator} for {}: {} ({})",
                    credential.identifier, failure.detail, failure.reason
                ))
            })?;
        let chain = certificate.chain();
        let leaf = chain
            .first()
            .ok_or_else(|| unavailable("the credential holds no certificate"))?;
        let peer = permguard_transport::identity_of(leaf)
            .ok_or_else(|| unavailable("the credential's certificate does not read"))?
            .with_chain(chain.iter().map(|der| der.as_ref().to_vec()).collect());
        let bearer = std::str::from_utf8(issued.token.expose())
            .map_err(|_| unavailable("the token is not text"))?;
        let audiences = [coordinator.clone()];
        let presented =
            Presented::new(Some(&peer), Some(bearer)).on(ListenerProfile::Credential, &audiences);
        let actor = self
            .authenticator
            .authenticate(&presented)
            .map_err(|denial| {
                if denial.is_pending() {
                    unavailable(denial.message().to_owned())
                } else {
                    // Refused as a listener refuses it, revoked by a change of permissions among
                    // others: the next call asks a new one, never this one again.
                    source.forget();
                    Refusal {
                        code: codes::common::UNAUTHENTICATED,
                        reason: denial.message().to_owned(),
                    }
                }
            })?;
        let credential = CredentialKey::of_certificate(leaf.as_ref()).map_err(unavailable)?;
        Ok(Called { actor, credential })
    }
}
