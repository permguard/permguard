// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's calls of Key registration at the Control Plane a space follows, on that Control
//! Plane's Peer API (`req1-iam-community.md` Memberships, step 3; Key registration; Who the server
//! is): [`PeerCoordinator`], the Host's [`Coordinator`] there.
//!
//! ```text
//! Host  ── TLS 1.3, its credential shown ── the server proved `control.identifier`
//!          under the published Identity Sources, before any byte is sent
//!       ── POST /host/v1/registrations/challenge, enroll ── the Host's own token
//! space ── POST /host/v1/registrations/challenge, register ── the space's own token
//! ```
//!
//! | Rule              | Here                                                                   |
//! | ----------------- | ---------------------------------------------------------------------- |
//! | who answers       | the server's credential proves the identifier the space's configuration names, never the name it was dialled by |
//! | one token a call  | the registrant's own, from its credential, its `aud` the Control Plane, bound to the certificate the connection shows |
//! | a refusal         | answered with its code, so the Host tells one to send again from one for good |
//!
//! [`SpaceSources`] are the tokens of the Host's own credential and of each space's, what these
//! calls and the member's membership sessions (`crate::peer`) carry.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::BoxFuture;
use permguard_core::codes;
use permguard_core::identifier::PermguardId;
use permguard_core::tls::ServerTrust;
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};
use permguard_host::credential::{KeyAt, Source, SpaceCredentials};
use permguard_host::membership::registration::host::{Coordinator, Registrant};
use permguard_host::platform::HeldPlatform;
use permguard_host::session::Refusal;
use permguard_host_core::ids::PlaneId;
use serde::Deserialize;

use permguard_peer_client::credentials::CertificateCredential;
use permguard_peer_client::endpoint::Endpoint;
use permguard_peer_client::failure::Failure;
use permguard_peer_client::http::Client;
use permguard_peer_client::tls::{ServerTrusted, TlsOptions};
use permguard_peer_client::token_source::{AuthorityPlane, Credential, Renewal, TokenSource};

/// How long one call may take.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);

/// The token source of a registrant's credential, the Host's own under `None`: made when first
/// asked, at the Authority Plane its platform record names then.
pub type Sources = Arc<dyn Fn(Option<PlaneId>) -> Result<Arc<TokenSource>, String> + Send + Sync>;

/// The token sources of the Host's credentials, its own and each space's, each made when first
/// asked at the Authority Plane its platform record names then, proved under `platform.anchor`
/// (D-236), and made again once the record names another address.
pub struct SpaceSources {
    platform: Arc<HeldPlatform>,
    anchor: Arc<PlatformAnchor>,
    credentials: Arc<SpaceCredentials>,
    made: Mutex<HashMap<Option<PlaneId>, Made>>,
    metrics: permguard_core::Metrics,
}

/// One registrant's source, with the Authority Plane's address it was made for.
type Made = (String, Arc<TokenSource>);

impl std::fmt::Debug for SpaceSources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceSources").finish_non_exhaustive()
    }
}

impl SpaceSources {
    /// The sources of `credentials`, at the Authority Plane `platform` names, its credential
    /// proved under `anchor`.
    pub fn new(
        platform: Arc<HeldPlatform>,
        anchor: Arc<PlatformAnchor>,
        credentials: Arc<SpaceCredentials>,
    ) -> Self {
        Self {
            platform,
            anchor,
            credentials,
            made: Mutex::new(HashMap::new()),
            metrics: permguard_core::Metrics::none(),
        }
    }

    /// The same sources, each counting the tokens it asks in `metrics`.
    #[must_use]
    pub fn metered(mut self, metrics: permguard_core::Metrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// The sources of the Host composed under `context` with `config`: its platform record,
    /// `platform.anchor` read now, and every space's credential.
    pub fn of(
        config: &permguard_core::Config,
        context: &permguard_core::ServerContext<'_>,
    ) -> Result<Self, String> {
        let platform = context
            .extension::<HeldPlatform>()
            .ok_or("the Host holds no platform record")?;
        let named = config
            .platform()
            .ok_or("`platform` names no Platform Plane")?;
        let anchor = Arc::new(PlatformAnchor::read(&config.resolve(named.anchor()))?);
        let credentials = context
            .extension::<SpaceCredentials>()
            .ok_or("the Host read no credential")?;
        Ok(Self::new(platform, anchor, credentials).metered(context.metrics().clone()))
    }

    /// The tokens of the credential of the space `space`, the Host's own under `None`.
    pub fn source(&self, space: Option<PlaneId>) -> Result<Arc<TokenSource>, String> {
        let record = self
            .platform
            .current()
            .ok_or("the Host holds no platform record yet")?;
        let url = record.authority().url.clone();
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((made_for, source)) = made.get(&space)
            && *made_for == url
        {
            return Ok(Arc::clone(source));
        }
        let credential = self
            .credentials
            .0
            .iter()
            .find(|credential| credential.space == space)
            .ok_or("the space has no credential")?;
        let files = match &credential.source {
            Source::Files {
                certificate,
                chain,
                key,
            } => {
                let files = match key {
                    KeyAt::File(key) => {
                        CertificateCredential::new(certificate.clone(), key.clone())
                    }
                    KeyAt::Held(key) => {
                        CertificateCredential::held(certificate.clone(), Arc::clone(key))
                    }
                };
                // The intermediates up to the source's CA, sent after the certificate on every
                // handshake and at `/token` (`req1-iam-community.md` An external PKI, The chain).
                let files = match chain {
                    Some(chain) => files.with_chain(chain.clone())?,
                    None => files,
                };
                // Asked as the space's identifier, fixed at start, which its certificate's names
                // map to when an external PKI issued it (An external PKI).
                files.naming(credential.identifier.to_string())
            }
            #[cfg(feature = "svid")]
            Source::Svid { socket, id } => CertificateCredential::svid(socket, Some(id))?,
            // The Workload API answers over gRPC: a build without that transport refuses the
            // source by name rather than show no credential.
            #[cfg(not(feature = "svid"))]
            Source::Svid { .. } => {
                return Err(
                    "the space's credential is an X.509-SVID of the Workload API, which needs permguard-outbound's `svid` feature"
                        .to_owned(),
                );
            }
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
                Credential::Certificate(files),
                None,
                Renewal::Workload,
                tls,
            )
            .map_err(|failure| failure.detail)?
            .metered(self.metrics.clone()),
        );
        made.insert(space, (url, Arc::clone(&source)));
        Ok(source)
    }
}

/// A Control Plane elsewhere, as the Host enrolls and registers its spaces' keys there.
pub struct PeerCoordinator {
    identifier: PermguardId,
    endpoint: Endpoint,
    sources: Sources,
    trust: ServerTrusted,
}

impl std::fmt::Debug for PeerCoordinator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerCoordinator")
            .field("identifier", &self.identifier.to_string())
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Challenged {
    challenge: String,
}

#[derive(Deserialize)]
struct Registered {
    digest: String,
}

/// A refusal of the Control Plane, or of the call before it reached it, as the Host's registering
/// reads it: the server's code when it is one, `unavailable` otherwise, sent again.
pub(crate) fn refused(failure: Failure) -> Refusal {
    let code = codes::all()
        .into_iter()
        .map(|(_, code)| code)
        .find(|code| *code == failure.reason)
        .unwrap_or(codes::common::UNAVAILABLE);
    Refusal {
        code,
        reason: failure.detail,
    }
}

pub(crate) fn unavailable(reason: impl Into<String>) -> Refusal {
    Refusal {
        code: codes::common::UNAVAILABLE,
        reason: reason.into(),
    }
}

impl PeerCoordinator {
    /// The Control Plane `identifier`, its Peer API at `url`, each call made with the token of the
    /// registrant's credential from `sources`, on a connection whose server `trust` proves to be
    /// `identifier`.
    pub fn new(
        identifier: PermguardId,
        url: &str,
        sources: Sources,
        trust: Arc<dyn ServerTrust>,
    ) -> Result<Self, String> {
        let endpoint = Endpoint::parse(url).map_err(|error| error.to_string())?;
        if !endpoint.is_tls() || endpoint.is_grpc() {
            return Err(format!(
                "{url}: a Control Plane's Peer API is reached over `https`"
            ));
        }
        Ok(Self {
            identifier,
            endpoint,
            sources,
            trust: ServerTrusted(trust),
        })
    }

    /// One call as `registrant`, its own token toward this Control Plane.
    fn call<T: for<'de> Deserialize<'de>>(
        &self,
        registrant: Registrant,
        path: &str,
        body: Option<&str>,
    ) -> Result<T, Refusal> {
        let space = match registrant {
            Registrant::Host => None,
            Registrant::Space(plane_id) => Some(plane_id),
        };
        let source = (self.sources)(space).map_err(unavailable)?;
        let tls = TlsOptions {
            authorizer: Some(source.toward(Some(&self.identifier.to_string()))),
            server_trust: Some(self.trust.clone()),
            ..TlsOptions::default()
        };
        let client = Client::background(TIMEOUT, tls, true)
            .map_err(|error| unavailable(error.to_string()))?;
        permguard_peer_client::rest::call(&client, &self.endpoint, "POST", path, body)
            .map_err(refused)
    }
}

impl Coordinator for PeerCoordinator {
    fn identifier(&self) -> &PermguardId {
        &self.identifier
    }

    fn challenge(&self, registrant: Registrant) -> BoxFuture<'_, Result<String, Refusal>> {
        Box::pin(async move {
            self.call::<Challenged>(registrant, "/host/v1/registrations/challenge", None)
                .map(|challenged| challenged.challenge)
        })
    }

    fn enroll<'a>(&'a self, enrollment: &'a [u8]) -> BoxFuture<'a, Result<(), Refusal>> {
        Box::pin(async move {
            let body = serde_json::json!({ "enrollment": URL_SAFE_NO_PAD.encode(enrollment) });
            self.call::<serde_json::Value>(
                Registrant::Host,
                "/host/v1/registrations/enroll",
                Some(&body.to_string()),
            )
            .map(|_| ())
        })
    }

    fn register<'a>(
        &'a self,
        registrant: Registrant,
        registration: &'a [u8],
    ) -> BoxFuture<'a, Result<String, Refusal>> {
        Box::pin(async move {
            let body = serde_json::json!({ "registration": URL_SAFE_NO_PAD.encode(registration) });
            self.call::<Registered>(
                registrant,
                "/host/v1/registrations/register",
                Some(&body.to_string()),
            )
            .map(|registered| registered.digest)
        })
    }
}
