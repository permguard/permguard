// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's calls of Key registration at the Control Plane a space follows, on that Control
//! Plane's Peer API (`req1-iam-community.md` Memberships, step 3; Key registration; Who the server
//! is): [`PeerCoordinator`], the Host's [`Coordinator`] there.
//!
//! ```text
//! Host  ── TLS 1.3, its attestation shown ── the server proved `control.identifier`
//!          under the authorities the Authority Plane publishes, before any byte is sent
//!       ── POST /host/v1/registrations/challenge, enroll ── the Host's own token
//! space ── POST /host/v1/registrations/challenge, register ── the space's own token
//! ```
//!
//! | Rule              | Here                                                                   |
//! | ----------------- | ---------------------------------------------------------------------- |
//! | who answers       | the server's attestation proves the identifier the space's configuration names, never the name it was dialled by |
//! | one token a call  | the registrant's own, from its attestation, its `aud` the Control Plane, bound to the certificate the connection shows |
//! | a refusal         | answered with its code, so the Host tells one to send again from one for good |

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::BoxFuture;
use permguard_core::codes;
use permguard_core::identifier::Identifier;
use permguard_core::tls::ServerTrust;
use permguard_host::membership::registration::host::{Coordinator, Registrant};
use permguard_host::session::Refusal;
use permguard_host::spaces::PlaneId;
use serde::Deserialize;

use crate::endpoint::Endpoint;
use crate::failure::Failure;
use crate::http::Client;
use crate::tls::{ServerTrusted, TlsOptions};
use crate::token_source::TokenSource;

/// How long one call may take.
const TIMEOUT: Duration = Duration::from_secs(10);

/// The token source of a registrant's attestation, the Host's own under `None`: made when first
/// asked, at the Authority Plane its platform record names then.
pub type Sources = Arc<dyn Fn(Option<PlaneId>) -> Result<Arc<TokenSource>, String> + Send + Sync>;

/// A Control Plane elsewhere, as the Host enrolls and registers its spaces' keys there.
pub struct PeerCoordinator {
    identifier: Identifier,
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
fn refused(failure: Failure) -> Refusal {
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

fn unavailable(reason: impl Into<String>) -> Refusal {
    Refusal {
        code: codes::common::UNAVAILABLE,
        reason: reason.into(),
    }
}

impl PeerCoordinator {
    /// The Control Plane `identifier`, its Peer API at `url`, each call made with the token of the
    /// registrant's attestation from `sources`, on a connection whose server `trust` proves to be
    /// `identifier`.
    pub fn new(
        identifier: Identifier,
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
        let client =
            Client::new(TIMEOUT, tls, true).map_err(|error| unavailable(error.to_string()))?;
        crate::rest::call(&client, &self.endpoint, "POST", path, body).map_err(refused)
    }
}

impl Coordinator for PeerCoordinator {
    fn identifier(&self) -> &Identifier {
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
