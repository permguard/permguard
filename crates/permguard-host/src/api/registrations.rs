// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Key registration at a Control Plane, an Audit Plane or an Inventory Plane of this Host, on its
//! Peer API (`req1-iam-community.md` Memberships, step 3; Key registration; Audit Plane, 2. keys;
//! APIs): the call reaches the space its token's `aud` names, which the listener already held to
//! the attestation the connection was shown, and the attestation key it proves is the
//! certificate the connection showed.
//!
//! | Route                                   | Answers                                     |
//! | --------------------------------------- | ------------------------------------------- |
//! | `POST /host/v1/registrations/challenge` | a single-use challenge                      |
//! | `POST /host/v1/registrations/enroll`    | the Host enrolled: the registry's revision  |
//! | `POST /host/v1/registrations/register`  | the registration held: its digest           |

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::authz::Actor;
use permguard_core::{AccessDenial, ErrorClass, codes};
use serde::{Deserialize, Serialize};

use super::{HostApi, Refusal};
use crate::membership::registration::keys::AttestationKey;
use crate::membership::registration::registrar::Registered;

/// A Host's enrollment: the COSE_Sign1 `permguard.host.enrollment.v1`, base64url.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollHost {
    pub enrollment: String,
}

/// A space's registration: the COSE_Sign `permguard.host.key-registration.v1`, base64url.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterKeys {
    pub registration: String,
}

/// A single-use challenge, what an enrollment or a registration signs.
#[derive(Debug, Serialize)]
pub struct RegistrationChallenge {
    pub challenge: String,
}

/// The Host enrolled: the revision of the registry that holds it.
#[derive(Debug, Serialize)]
pub struct HostEnrolled {
    pub revision: u64,
}

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new(
        ErrorClass::Validation,
        codes::common::INVALID_ARGUMENT,
        message,
    )
}

/// The bytes a member carries base64url.
fn bytes(name: &str, text: &str) -> Result<Vec<u8>, Refusal> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| invalid(format!("`{name}` is not base64url")))
}

impl HostApi {
    /// `POST /host/v1/registrations/challenge`: a single-use challenge, under `hosts.enroll` or
    /// `members.join` toward the Plane the token is for.
    pub fn registration_challenge(&self, actor: &Actor) -> Result<RegistrationChallenge, Refusal> {
        let challenge = match self.peer_served(actor) {
            Some(plane) => plane.challenge(actor)?,
            None => self.registrations_for(actor)?.challenge(actor)?,
        };
        Ok(RegistrationChallenge { challenge })
    }

    /// `POST /host/v1/registrations/enroll`: the Host's enrollment, with its own token
    /// (`hosts.enroll`).
    pub fn enroll_host(&self, actor: &Actor, enroll: EnrollHost) -> Result<HostEnrolled, Refusal> {
        let enrollment = bytes("enrollment", &enroll.enrollment)?;
        let revision = match self.peer_served(actor) {
            Some(plane) => plane.enroll(actor, &enrollment)?,
            None => self.registrations_for(actor)?.enroll(actor, &enrollment)?,
        };
        Ok(HostEnrolled { revision })
    }

    /// `POST /host/v1/registrations/register`: a space's registration, with its own token
    /// (`members.join`), on a connection that showed `peer`, the certificate whose key the
    /// registration names as its attestation.
    pub fn register_keys(
        &self,
        actor: &Actor,
        peer: Option<&permguard_core::PeerIdentity>,
        register: RegisterKeys,
    ) -> Result<Registered, Refusal> {
        let registration = bytes("registration", &register.registration)?;
        if let Some(plane) = self.peer_served(actor) {
            let attestation = super::peer_planes::attestation_of(peer)?;
            return plane.register(actor, &attestation, &registration);
        }
        let registrations = self.registrations_for(actor)?;
        let attestation = peer
            .and_then(|peer| peer.chain().first())
            .map(|certificate| AttestationKey::of_certificate(certificate))
            .transpose()
            .map_err(|why| {
                AccessDenial::forbidden(format!(
                    "the connection's certificate does not read: {why}"
                ))
            })?;
        registrations.register(actor, attestation.as_ref(), &registration)
    }
}
