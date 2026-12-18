// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Key registration at the Audit Plane (`req1-iam-community.md` Audit Plane, 2. keys; Key
//! registration): the Host enrolls its identity key, then registers its own space's
//! `host.operations` key and each space its keys, every call with its own token, all bound to the
//! Host's identity. The coordinator's checks are WP-21's registrar, composed for this Plane's
//! space; what the Audit Plane keeps to verify seals and bind a batch to its shipper is fed only
//! from a registration the registrar verified (D-WP22-2).
//!
//! | Step | Here                                                                                   |
//! | ---: | -------------------------------------------------------------------------------------- |
//! | 1    | [`AuditPlane::challenge`]: single use, under `hosts.enroll` or `members.join`           |
//! | 2    | [`AuditPlane::enroll`]: the Host's identity key, under `hosts.enroll`, with its own token |
//! | 3    | [`AuditPlane::register_keys`]: under `members.join`, the Audit Plane's checks first, the registrar's signatures, chain and clone checks, then what the Audit Plane keeps |
//!
//! Each step is checked against the token of its call at acceptance and again in the commit. A
//! registration's live session is an `audit.ship` stream of its space still open under an unexpired
//! token, whichever instance served it: another boot beside it is a clone (`registration_clone`).

use permguard_core::authz::{Actor, Resource};
use permguard_core::keys::{Jwk, JwkSet};
use permguard_core::{AccessDenial, ErrorClass, codes};
use permguard_host::keys::PublicKey;
use permguard_host::keys::ring::{HOST_OPERATIONS, jwk_of};
use permguard_host::membership::registration::keys::AttestationKey;
use permguard_host::membership::registration::record::{Body, Registration as KeyRegistration};
use permguard_host::membership::registration::registrar::{Caller, Registered, Sessions};
use permguard_host::session;
use permguard_host::spaces::PlaneId;
use permguard_objects::crypto::thumbprint;

use crate::Refusal;
use crate::ingest::{Call, Registration};
use crate::plane::{AuditPlane, JOIN};

/// The operation a Host enrolls under: `hosts.enroll`, on `plane/audit/*`.
pub const ENROLL: &str = "hosts.enroll";

/// A registration's live session at the Audit Plane, as the registrar asks it at `now`: an
/// `audit.ship` session of the space under that boot whose token still stands, read from the
/// store every instance shares. A store that does not answer counts the session live: the
/// registration is refused, and sent again, rather than a clone taken.
pub(crate) struct Live<'a> {
    store: &'a dyn crate::store::Store,
    now: u64,
}

impl Sessions for Live<'_> {
    fn live(&self, plane_id: &[u8; 16], boot_id: &[u8; 16]) -> bool {
        self.store
            .session(plane_id, boot_id)
            .map_or(true, |expires_at| {
                expires_at.is_some_and(|expires_at| !Call::expired_at(expires_at, self.now))
            })
    }
}

impl Refusal {
    /// The registrar's refusal, answered as the Audit Plane answers its own.
    pub(crate) fn of_registration(refusal: session::Refusal) -> Self {
        let session::Refusal { code, reason } = refusal;
        match code {
            codes::common::FORBIDDEN => Self::Denied(AccessDenial::forbidden(reason)),
            codes::common::UNAUTHENTICATED => Self::Denied(AccessDenial::unauthenticated(reason)),
            codes::common::INVALID_ARGUMENT => Self::api(ErrorClass::Validation, code, reason),
            codes::common::NOT_FOUND => Self::api(ErrorClass::NotFound, code, reason),
            codes::common::UNAVAILABLE => Self::api(ErrorClass::Unavailable, code, reason),
            _ => Self::api(ErrorClass::Conflict, code, reason),
        }
    }

    /// The Audit Plane's refusal, handed to the registrar inside its commit.
    fn to_registration(&self) -> session::Refusal {
        session::Refusal {
            code: self.code(),
            reason: self.to_string(),
        }
    }
}

impl Registration {
    /// What the Audit Plane keeps of a registration's `body`: the Host's own, with its
    /// `host.operations` keys added to those `held` already lists, so a seal of an earlier epoch
    /// still verifies, and the earlier epochs it carries added to those `carried` holds, apart,
    /// for verification only (D-942); a space's, bound to its Host.
    pub(crate) fn of_body(
        body: &Body,
        held: Option<&str>,
        carried: Option<&crate::store::Earlier>,
    ) -> Result<Self, String> {
        let plane_id = (body.plane_id != *PlaneId::HOST.as_bytes()).then_some(body.plane_id);
        let operations = match plane_id {
            Some(_) => None,
            None => {
                let key = body
                    .keys
                    .iter()
                    .filter(|key| key.purpose == HOST_OPERATIONS)
                    .max_by_key(|key| key.epoch)
                    .ok_or_else(|| {
                        format!("the Host registers its `{HOST_OPERATIONS}` key with its own space")
                    })?;
                let mut keys: Vec<Jwk> = match held {
                    Some(held) => {
                        serde_json::from_str::<JwkSet>(held)
                            .map_err(|error| format!("the keys held do not read: {error}"))?
                            .keys
                    }
                    None => Vec::new(),
                };
                let print = thumbprint::jwk_thumbprint(key.suite, &key.public)
                    .map_err(|error| error.to_string())?;
                let kid = thumbprint::kid(HOST_OPERATIONS, &print);
                if !keys.iter().any(|held| held.kid == kid) {
                    keys.push(jwk_of(
                        &kid,
                        &PublicKey {
                            suite: key.suite,
                            bytes: key.public.clone(),
                        },
                    ));
                }
                let document =
                    serde_json::to_string(&JwkSet::new(keys)).map_err(|error| error.to_string())?;
                Some((document, key.epoch))
            }
        };
        let earlier = match plane_id {
            Some(_) => None,
            None => earlier_of(body, carried)?,
        };
        Ok(Self {
            identifier: body.identifier.clone(),
            host_id: body.host_id,
            host_key: body.host_key.clone(),
            attestation: body.attestation.clone(),
            plane_id,
            boot_id: body.boot_id,
            generation: body.generation.value(),
            operations,
            earlier,
        })
    }
}

/// The earlier epochs `body` carries, added to those `carried` holds already: their keys, by the
/// kid each is published under, and their epochs; `None` when there are none.
fn earlier_of(
    body: &Body,
    carried: Option<&crate::store::Earlier>,
) -> Result<Option<crate::store::Earlier>, String> {
    let (mut epochs, mut keys) = match carried {
        Some(carried) => (
            carried.epochs.clone(),
            serde_json::from_str::<JwkSet>(&carried.keys)
                .map_err(|error| format!("the earlier keys held do not read: {error}"))?
                .keys,
        ),
        None => (Vec::new(), Vec::new()),
    };
    for earlier in &body.earlier {
        if !epochs.contains(&earlier.epoch) {
            epochs.push(earlier.epoch);
        }
        for (public, print) in earlier.keys.iter().zip(earlier.thumbprints()?) {
            let kid = thumbprint::kid(HOST_OPERATIONS, &print);
            if !keys.iter().any(|held| held.kid == kid) {
                keys.push(jwk_of(
                    &kid,
                    &PublicKey {
                        suite: earlier.suite,
                        bytes: public.clone(),
                    },
                ));
            }
        }
    }
    if epochs.is_empty() {
        return Ok(None);
    }
    epochs.sort_unstable();
    Ok(Some(crate::store::Earlier {
        epochs,
        keys: serde_json::to_string(&JwkSet::new(keys)).map_err(|error| error.to_string())?,
    }))
}

impl AuditPlane {
    /// A single-use challenge for an enrollment or a registration, to a caller holding
    /// `hosts.enroll` or `members.join` on `plane/audit/*`, toward this Audit Plane, active.
    pub fn challenge(&self, actor: &Actor) -> Result<String, Refusal> {
        let plane = Resource::plane(crate::PLANE);
        self.authorize(actor, ENROLL, &plane)
            .or_else(|_| self.authorize(actor, JOIN, &plane))?;
        let call = Call::of(actor)?;
        self.writable()?;
        call.stands(self.now())?;
        self.registrar()
            .challenge(&principal_of(actor)?, self.now())
            .map_err(Refusal::of_registration)
    }

    /// Step 1: the Host's identity key bound to its `host_id`, by the Host itself with its own
    /// token (`hosts.enroll`), checked at acceptance and in the commit: answers the registry's
    /// revision.
    pub fn enroll(&self, actor: &Actor, enrollment: &[u8]) -> Result<u64, Refusal> {
        self.authorize(actor, ENROLL, &Resource::plane(crate::PLANE))?;
        let call = Call::of(actor)?;
        self.commits(actor, &call)?;
        let principal = principal_of(actor)?;
        let stands = || {
            self.commits(actor, &call)
                .map_err(|refusal| refusal.to_registration())
        };
        self.registrar()
            .enroll(
                Caller {
                    principal: &principal,
                    attestation: None,
                    stands: Some(&stands),
                },
                enrollment,
                self.now(),
            )
            .map_err(Refusal::of_registration)
    }

    /// Step 2: a space's keys, or the Host's own `host.operations` key, by the space or the Host
    /// with its own token (`members.join`) on a call proving `attestation`. The Audit Plane's own
    /// checks run first on the body, then the registrar verifies every signature, the chain, the
    /// challenge and the generation and records it, and only then is it kept here: answers the
    /// registration held, its digest what the next one names as its `previous`.
    pub fn register_keys(
        &self,
        actor: &Actor,
        attestation: &AttestationKey,
        registration: &[u8],
    ) -> Result<Registered, Refusal> {
        self.authorize(actor, JOIN, &Resource::plane(crate::PLANE))?;
        let call = Call::of(actor)?;
        self.commits(actor, &call)?;
        let invalid = |why: String| {
            Refusal::api(ErrorClass::Validation, codes::common::INVALID_ARGUMENT, why)
        };
        let read = KeyRegistration::decode(registration).map_err(|error| invalid(error.0))?;
        let body = read.body();
        let held = if body.plane_id == *PlaneId::HOST.as_bytes() {
            self.store()
                .registered(&body.host_id, None)
                .map_err(Refusal::unavailable)?
        } else {
            None
        };
        let kept = Registration::of_body(
            body,
            held.as_ref().and_then(|host| host.operations.as_deref()),
            held.as_ref().and_then(|host| host.earlier.as_ref()),
        )
        .map_err(invalid)?;
        let prepared = self.prepare(&call, &kept)?;
        let principal = principal_of(actor)?;
        let stands = || {
            self.commits(actor, &call)
                .map_err(|refusal| refusal.to_registration())
        };
        let registered = self
            .registrar()
            .register(
                Caller {
                    principal: &principal,
                    attestation: Some(attestation),
                    stands: Some(&stands),
                },
                registration,
                &Live {
                    store: self.store(),
                    now: self.now(),
                },
                self.now(),
            )
            .map_err(Refusal::of_registration)?;
        self.keep(actor, &call, &prepared)?;
        Ok(registered)
    }

    /// Refuses a call once this Audit Plane is no longer the active one, the token of `actor`'s
    /// call no longer stands, as a unary call's is checked (its expiry, its status list, the
    /// Plane's degraded mode), or the Authority Plane's revocations have not been read within
    /// `revocation.max_staleness`: what every write asks at acceptance and in its commit.
    pub(crate) fn commits(&self, actor: &Actor, call: &Call) -> Result<(), Refusal> {
        self.writable()?;
        call.stands(self.now())?;
        self.authorization().token_stands(actor)?;
        self.revocations()
            .stands(self.now())
            .map_err(Refusal::of_registration)
    }
}

/// The principal of `actor`'s token: what the registrar binds an enrollment or a registration to.
fn principal_of(actor: &Actor) -> Result<permguard_core::authz::Principal, Refusal> {
    match actor {
        Actor::Authenticated(context) => Ok(context.authorization_principal().clone()),
        _ => Err(AccessDenial::unauthenticated("an access token is required").into()),
    }
}
