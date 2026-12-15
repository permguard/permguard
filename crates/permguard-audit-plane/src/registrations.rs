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
//! token: another boot beside it is a clone (`registration_clone`).

use std::collections::BTreeMap;
use std::sync::PoisonError;

use permguard_core::authz::{Actor, Principal, Resource};
use permguard_core::identifier::{Identifier, Kind};
use permguard_core::keys::{Jwk, JwkSet};
use permguard_core::{AccessDenial, ErrorClass, codes};
use permguard_host::keys::PublicKey;
use permguard_host::keys::ring::{HOST_OPERATIONS, jwk_of};
use permguard_host::membership::registration::keys::AttestationKey;
use permguard_host::membership::registration::record::{Body, Registration as KeyRegistration};
use permguard_host::membership::registration::registrar::{Caller, Sessions};
use permguard_host::session;
use permguard_host::spaces::PlaneId;
use permguard_objects::crypto::thumbprint;

use crate::Refusal;
use crate::ingest::{Call, Registration};
use crate::plane::{AuditPlane, JOIN};

/// The operation a Host enrolls under: `hosts.enroll`, on `plane/audit/*`.
pub const ENROLL: &str = "hosts.enroll";

/// A stream open: the boot of the registration it ships under, and its token's `exp`.
type Open = ([u8; 16], u64);

/// The `audit.ship` streams open in this process, by the space that ships (the Host's own under
/// the nil plane id).
#[derive(Debug, Default)]
pub(crate) struct Streams(std::sync::Mutex<BTreeMap<[u8; 16], Open>>);

impl Streams {
    /// A stream of `space`, under the registration of `boot`, open until `expires_at`.
    pub(crate) fn opened(&self, space: [u8; 16], boot: [u8; 16], expires_at: u64) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(space, (boot, expires_at));
    }
}

/// A registration's live session at the Audit Plane, as the registrar asks it at `now`.
pub(crate) struct Live<'a> {
    streams: &'a Streams,
    now: u64,
}

impl Sessions for Live<'_> {
    fn live(&self, plane_id: &[u8; 16], boot_id: &[u8; 16]) -> bool {
        self.streams
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(plane_id)
            .is_some_and(|(boot, expires_at)| {
                boot == boot_id && !Call::expired_at(*expires_at, self.now)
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
    /// still verifies; a space's, bound to its Host.
    pub(crate) fn of_body(body: &Body, held: Option<&str>) -> Result<Self, String> {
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
        Ok(Self {
            identifier: body.identifier.clone(),
            host_id: body.host_id,
            host_key: body.host_key.clone(),
            plane_id,
            boot_id: body.boot_id,
            generation: body.generation.value(),
            operations,
        })
    }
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
            .challenge(self.now())
            .map_err(Refusal::of_registration)
    }

    /// Step 1: the Host's identity key bound to its `host_id`, by the Host itself with its own
    /// token (`hosts.enroll`), checked at acceptance and in the commit.
    pub fn enroll(&self, actor: &Actor, enrollment: &[u8]) -> Result<(), Refusal> {
        self.authorize(actor, ENROLL, &Resource::plane(crate::PLANE))?;
        let call = Call::of(actor)?;
        self.writable()?;
        call.stands(self.now())?;
        let principal = principal_of(actor)?;
        let stands = || {
            self.commits(&call)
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
            .map(|_| ())
            .map_err(Refusal::of_registration)
    }

    /// Step 2: a space's keys, or the Host's own `host.operations` key, by the space or the Host
    /// with its own token (`members.join`) on a call proving `attestation`. The Audit Plane's own
    /// checks run first on the body, then the registrar verifies every signature, the chain, the
    /// challenge and the generation and records it, and only then is it kept here: answers the
    /// digest the next registration names as its `previous`.
    pub fn register_keys(
        &self,
        actor: &Actor,
        attestation: &AttestationKey,
        registration: &[u8],
    ) -> Result<String, Refusal> {
        self.authorize(actor, JOIN, &Resource::plane(crate::PLANE))?;
        let call = Call::of(actor)?;
        self.writable()?;
        call.stands(self.now())?;
        let invalid = |why: String| {
            Refusal::api(ErrorClass::Validation, codes::common::INVALID_ARGUMENT, why)
        };
        let read = KeyRegistration::decode(registration).map_err(|error| invalid(error.0))?;
        let body = read.body();
        let held = if body.plane_id == *PlaneId::HOST.as_bytes() {
            self.store()
                .registered(&body.host_id, None)
                .map_err(Refusal::unavailable)?
                .and_then(|host| host.operations)
        } else {
            None
        };
        let kept = Registration::of_body(body, held.as_deref()).map_err(invalid)?;
        let prepared = self.prepare(&call, &kept)?;
        let principal = principal_of(actor)?;
        let stands = || {
            self.commits(&call)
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
                    streams: self.streams(),
                    now: self.now(),
                },
                self.now(),
            )
            .map_err(Refusal::of_registration)?;
        self.keep(&call, &prepared)?;
        Ok(registered.digest)
    }

    /// Refuses a call once its token no longer stands, or this Audit Plane is no longer the
    /// active one: what every commit asks.
    pub(crate) fn commits(&self, call: &Call) -> Result<(), Refusal> {
        self.writable()?;
        call.stands(self.now())
    }

    /// The Hosts the Authority Plane revoked, as its revocations list them: each one enrolled here
    /// under that identifier, and not revoked here yet, is revoked now, so its enrollments,
    /// registrations and every batch proving a key it registered are refused, and its keys are
    /// pending a report to the Authority Plane (`req1-iam-community.md` Revocation, Host
    /// compromised). A Host of another partition, or never enrolled here, changes nothing. Answers
    /// how many were revoked now.
    pub fn hosts_revoked(
        &self,
        revoked: &[Identifier],
        initiator: &Principal,
    ) -> Result<usize, Refusal> {
        let registry = self
            .registrar()
            .registry()
            .map_err(Refusal::of_registration)?;
        let mut now_revoked = 0;
        for host in revoked {
            if host.kind() != Kind::Host
                || host.org() != self.identifier().org()
                || host.partition() != self.identifier().partition()
            {
                continue;
            }
            let Some(host_id) = host
                .name()
                .and_then(|name| permguard_host::secrets::parse_uuid(name.as_str()))
            else {
                continue;
            };
            let enrolled = registry
                .hosts
                .get(&permguard_host::identity::record::uuid_text(&host_id));
            if enrolled.is_none_or(|enrolled| {
                enrolled.revoked_at.is_some() || enrolled.identifier != host.to_string()
            }) {
                continue;
            }
            self.registrar()
                .revoke_host(initiator, &host_id, self.now())
                .map_err(Refusal::of_registration)?;
            now_revoked += 1;
        }
        Ok(now_revoked)
    }

    /// Whether the Host `host_id` is revoked at this Audit Plane: its registrations, and every
    /// batch signed by a key it registered, are refused (Revocation, Host compromised).
    pub(crate) fn revoked(&self, host_id: &[u8; 16]) -> Result<bool, Refusal> {
        let registry = self
            .registrar()
            .registry()
            .map_err(Refusal::of_registration)?;
        Ok(registry
            .hosts
            .get(&permguard_host::identity::record::uuid_text(host_id))
            .is_some_and(|host| host.revoked_at.is_some()))
    }
}

/// The principal of `actor`'s token: what the registrar binds an enrollment or a registration to.
fn principal_of(actor: &Actor) -> Result<permguard_core::authz::Principal, Refusal> {
    match actor {
        Actor::Authenticated(context) => Ok(context.authorization_principal().clone()),
        _ => Err(AccessDenial::unauthenticated("an access token is required").into()),
    }
}
