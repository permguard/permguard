// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Membership sessions on the Peer API (`req1-iam-community.md` APIs, Memberships, Transport): the
//! `IdentityService.PeerChannel` stream gets a [`Responder`] here, or the reason this listener
//! serves none.
//!
//! The stream is authenticated by its access token, verified by the transport for the
//! Certificate profile on the mutual TLS listener: the token's `aud` picks the space that answers,
//! a Control Plane space of this Host that coordinates, and any other `aud` is refused `forbidden`
//! before any space reads a frame. The REST `sessions` routes are refused: a session is bound to
//! one connection and never runs as stateless requests.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use permguard_core::api::ErrorClass;
use permguard_core::authz::Actor;
use permguard_core::{AccessDenial, ChannelBinding, PeerIdentity, PeerSessionsReport, codes};

use super::{HostApi, Refusal};
use crate::membership::registration::control::ControlRegistrations;
use crate::membership::registration::keys::AttestationKey;
use crate::session::{Context, CoordinatingSpace, Known, Responder, bounds};

/// Whether the listener serves peer sessions, as `GET /host/v1/status` answers it: `reason` is
/// always present, `null` when there is nothing to say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSessionsView {
    pub served: bool,
    pub reason: Option<String>,
}

impl From<PeerSessionsReport> for PeerSessionsView {
    fn from(report: PeerSessionsReport) -> Self {
        Self {
            served: report.served,
            reason: report.reason.map(str::to_owned),
        }
    }
}

/// What the composition hands the facade for membership sessions and registrations.
#[derive(Clone)]
pub struct PeerSessions {
    /// What the configuration amounts to.
    pub report: PeerSessionsReport,
    /// The time, audit and metrics a session needs; without them, none is served.
    pub context: Option<Context>,
    /// The Control Plane spaces of this Host that coordinate, by their identifier: what a
    /// session and a registration reach by their token's `aud`.
    pub spaces: Vec<CoordinatingSpace>,
}

impl PeerSessions {
    /// No peer sessions: no listener serves them.
    pub fn none() -> Self {
        Self {
            report: PeerSessionsReport {
                served: false,
                reason: Some(PeerSessionsReport::NO_LISTENER),
            },
            context: None,
            spaces: Vec::new(),
        }
    }
}

fn unserveable(message: impl Into<String>) -> Refusal {
    Refusal::new(
        ErrorClass::Unavailable,
        codes::host::PEER_SESSIONS_UNSERVEABLE,
        message,
    )
}

impl HostApi {
    /// The Control Plane space of this Host `actor`'s token is for: a token for no space that
    /// coordinates is refused `forbidden`, before any space reads anything of the call.
    pub(super) fn coordinating_space(&self, actor: &Actor) -> Result<&CoordinatingSpace, Refusal> {
        let Actor::Authenticated(context) = actor else {
            return Err(AccessDenial::unauthenticated("an access token is required").into());
        };
        let audience = context
            .audience()
            .ok_or_else(|| AccessDenial::unauthenticated("an access token is required"))?;
        self.peer_sessions
            .spaces
            .iter()
            .find(|space| space.identifier.to_string() == audience)
            .ok_or_else(|| {
                AccessDenial::forbidden(format!(
                    "`{audience}` is no Control Plane of this Host that coordinates memberships"
                ))
                .into()
            })
    }

    /// The registrations of the Control Plane `actor`'s token is for, once its Plane opened them:
    /// `unavailable` before, sent again.
    pub(super) fn registrations_for(
        &self,
        actor: &Actor,
    ) -> Result<Arc<ControlRegistrations>, Refusal> {
        let space = self.coordinating_space(actor)?;
        space.registrations.get().ok_or_else(|| {
            Refusal::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                format!(
                    "the registrations of `{}` are not open yet: send it again",
                    space.identifier
                ),
            )
        })
    }

    /// The responder of one `PeerChannel` stream opened with `actor`'s token, on a connection that
    /// presented `peer`'s certificate and exported `binding`: refused when the listener serves no
    /// peer sessions, the connection is not mutual TLS 1.3, no identity is open, or the token is
    /// for no Control Plane space of this Host that coordinates.
    pub fn peer_responder(
        &self,
        actor: &Actor,
        peer: Option<&PeerIdentity>,
        binding: Option<&ChannelBinding>,
    ) -> Result<Responder, Refusal> {
        let sessions = &self.peer_sessions;
        let refused = |refusal: Refusal| {
            // Refused before any frame is read, and recorded and counted all the same.
            if let (Some(context), Some(error)) = (&sessions.context, refusal.error()) {
                context.refused(
                    &Known::default(),
                    &crate::session::Refusal {
                        code: error.code(),
                        reason: error.message().to_owned(),
                    },
                );
            }
            refusal
        };
        if !sessions.report.served {
            return Err(refused(unserveable(format!(
                "this Host serves no peer sessions: {}",
                sessions.report.reason.unwrap_or("not configured")
            ))));
        }
        let Some(certificate) = peer.and_then(|peer| peer.chain().first()) else {
            return Err(refused(unserveable(
                "a peer session needs a client certificate on the connection",
            )));
        };
        let Some(binding) = binding else {
            return Err(refused(unserveable(
                "a peer session needs a TLS 1.3 connection, end to end: this one exports no \
                 channel binding",
            )));
        };
        let Some(context) = &sessions.context else {
            return Err(Refusal::new(
                ErrorClass::Unavailable,
                codes::host::IDENTITY_UNAVAILABLE,
                "no Host identity is open on this process",
            ));
        };
        self.host_identity()?;
        let space = self.coordinating_space(actor).map_err(refused)?;
        // Each principal holds at most its share of the open sessions, every principal together
        // at most the Host's capacity: past the first `principal_bound_exceeded`, past the
        // second `unavailable`, counted (SEC-009, SEC-014).
        let principal = actor.principal().map_err(Refusal::from)?.to_string();
        let admitted = self
            .session_bounds
            .admit(&principal)
            .map_err(|why| match why {
                bounds::Refused::Share => refused(Refusal::new(
                    ErrorClass::Unavailable,
                    codes::host::PRINCIPAL_BOUND_EXCEEDED,
                    format!(
                        "this principal already holds {} open peer sessions on this Host",
                        bounds::PER_PRINCIPAL
                    ),
                )),
                bounds::Refused::Saturated => {
                    context.metrics.count(&bounds::SATURATION, &[]);
                    tracing::warn!(
                        event.name = "host.session_saturation",
                        component = "host",
                        "a peer session was refused: this Host holds its whole capacity of open \
                         sessions"
                    );
                    refused(Refusal::new(
                        ErrorClass::Unavailable,
                        codes::common::UNAVAILABLE,
                        "this Host holds its whole capacity of open peer sessions; retry later",
                    ))
                }
            })?;
        let attestation = AttestationKey::of_certificate(certificate).map_err(|why| {
            refused(
                AccessDenial::forbidden(format!(
                    "the connection's certificate does not read: {why}"
                ))
                .into(),
            )
        })?;
        // One exchange authenticates one connection: a second channel on it is refused.
        if !binding.claim() {
            return Err(refused(unserveable(
                "this connection already carried a peer session: one exchange authenticates one \
                 connection",
            )));
        }
        Ok(Responder::new(
            context.clone(),
            space.clone(),
            Arc::clone(&self.keys),
            actor.clone(),
            attestation,
            *binding.exporter(),
        )
        .holding(admitted))
    }

    /// `POST /host/v1/sessions/hello` and `…/sessions/prove` over REST: refused, whoever asks.
    /// A session is bound to one connection and runs on the `PeerChannel` stream only.
    pub fn session_over_rest(&self) -> Refusal {
        unserveable(
            "peer sessions run on the `permguard.host.v1.IdentityService/PeerChannel` stream, \
             never as separate requests",
        )
    }

    /// Whether the listener serves peer sessions.
    pub fn peer_sessions(&self) -> PeerSessionsView {
        self.peer_sessions.report.into()
    }
}

#[cfg(test)]
mod tests;
