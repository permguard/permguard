// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane as its Host reaches it (`req1-iam-community.md` Audit Plane; Key registration):
//! in its own process, as the coordinator its Host enrolls and registers at and the link its Host
//! ships through, every call with the registrant's or the shipper's own token, verified by the
//! process's authenticator; and on the Host's Peer API, for every other Host.
//!
//! | Call        | Facade                                        | Token of                    |
//! | ----------- | --------------------------------------------- | --------------------------- |
//! | `challenge` | [`AuditPlane::challenge`]                     | the registrant              |
//! | `enroll`    | [`AuditPlane::enroll`]                        | the Host                    |
//! | `register`  | [`AuditPlane::register_keys`], with the certificate's key | the registrant  |
//! | `ship`      | [`AuditPlane::stream`] and its `accept`, with the certificate's key | the shipper |
//! | `heartbeat` | [`AuditPlane::heartbeat`], with the certificate's key | the Host            |

use std::sync::Arc;

use permguard_audit_plane::{AuditPlane, Composition};
use permguard_core::authz::Actor;
use permguard_core::identifier::Identifier;
use permguard_core::{BoxFuture, ErrorClass, PlaneContext, PlaneTask, codes};
use permguard_host::api::Refusal as Answer;
use permguard_host::api::peer_planes::{Delivery, PeerServed, PeerServedPlanes};
use permguard_host::audit::ship::{
    Ack, AuditPlane as Link, Batch, Destination, Heartbeat, HeartbeatAck, Shipper,
};
use permguard_host::membership::registration::host::{Coordinator, InProcess, Registrant};
use permguard_host::membership::registration::keys::AttestationKey;
use permguard_host::membership::registration::registrar::Registered;
use permguard_host::session::Refusal;
use permguard_server::plane::in_process::Registrants;

/// The Audit Plane's refusal, as a coordinator answers it.
fn refused(refusal: &permguard_audit_plane::Refusal) -> Refusal {
    Refusal {
        code: refusal.code(),
        reason: refusal.to_string(),
    }
}

/// The Audit Plane of this process, as the Host's coordinator and the link it ships through.
pub struct Coordinating {
    plane: Arc<AuditPlane>,
    registrants: Arc<Registrants>,
}

impl Coordinator for Coordinating {
    fn identifier(&self) -> &Identifier {
        self.plane.identifier()
    }

    fn challenge(&self, registrant: Registrant) -> BoxFuture<'_, Result<String, Refusal>> {
        Box::pin(async move {
            self.registrants
                .acting(registrant, self.plane.identifier(), |called| {
                    self.plane
                        .challenge(&called.actor)
                        .map_err(|refusal| refused(&refusal))
                })
        })
    }

    fn enroll<'a>(&'a self, enrollment: &'a [u8]) -> BoxFuture<'a, Result<(), Refusal>> {
        Box::pin(async move {
            self.registrants
                .acting(Registrant::Host, self.plane.identifier(), |called| {
                    self.plane
                        .enroll(&called.actor, enrollment)
                        .map(|_| ())
                        .map_err(|refusal| refused(&refusal))
                })
        })
    }

    fn register<'a>(
        &'a self,
        registrant: Registrant,
        registration: &'a [u8],
    ) -> BoxFuture<'a, Result<String, Refusal>> {
        Box::pin(async move {
            self.registrants
                .acting(registrant, self.plane.identifier(), |called| {
                    self.plane
                        .register_keys(&called.actor, &called.attestation, registration)
                        .map(|registered| registered.digest)
                        .map_err(|refusal| refused(&refusal))
                })
        })
    }
}

impl Link for Coordinating {
    fn ship<'a>(
        &'a self,
        _destination: &'a Destination,
        shipper: Shipper,
        batch: &'a Batch,
    ) -> BoxFuture<'a, Result<Ack, Refusal>> {
        Box::pin(async move {
            let registrant = match shipper {
                Shipper::Host => Registrant::Host,
                Shipper::Space(plane_id) => {
                    Registrant::Space(permguard_host::spaces::PlaneId::from_bytes(plane_id))
                }
            };
            self.registrants
                .acting(registrant, self.plane.identifier(), |called| {
                    accept(&self.plane, &called.actor, &called.attestation, batch)
                        .map_err(|refusal| refused(&refusal))
                })
        })
    }

    fn heartbeat<'a>(
        &'a self,
        _destination: &'a Destination,
        heartbeat: &'a Heartbeat,
    ) -> BoxFuture<'a, Result<HeartbeatAck, Refusal>> {
        Box::pin(async move {
            self.registrants
                .acting(Registrant::Host, self.plane.identifier(), |called| {
                    self.plane
                        .heartbeat(&called.actor, &called.attestation, heartbeat)
                        .map_err(|refusal| refused(&refusal))
                })
        })
    }
}

/// `batch` on a stream opened under the token of its own call, `actor`'s, proving `attestation`.
fn accept(
    plane: &Arc<AuditPlane>,
    actor: &Actor,
    attestation: &AttestationKey,
    batch: &Batch,
) -> Result<Ack, permguard_audit_plane::Refusal> {
    plane
        .stream(actor)
        .and_then(|stream| stream.accept(actor, attestation, batch))
}

/// The Audit Plane of this Host, as other Hosts reach it on its Peer API.
pub struct Served(Arc<AuditPlane>);

fn invalid(why: String) -> Answer {
    Answer::new(ErrorClass::Validation, codes::common::INVALID_ARGUMENT, why)
}

fn unencoded(why: String) -> Answer {
    Answer::new(ErrorClass::Unavailable, codes::common::UNAVAILABLE, why)
}

impl PeerServed for Served {
    fn identifier(&self) -> &Identifier {
        self.0.identifier()
    }

    fn challenge(&self, actor: &Actor) -> Result<String, Answer> {
        Ok(self.0.challenge(actor)?)
    }

    fn enroll(&self, actor: &Actor, enrollment: &[u8]) -> Result<u64, Answer> {
        Ok(self.0.enroll(actor, enrollment)?)
    }

    fn register(
        &self,
        actor: &Actor,
        attestation: &AttestationKey,
        registration: &[u8],
    ) -> Result<Registered, Answer> {
        Ok(self.0.register_keys(actor, attestation, registration)?)
    }

    fn deliver(
        &self,
        actor: &Actor,
        attestation: &AttestationKey,
        delivery: Delivery<'_>,
    ) -> Result<Vec<u8>, Answer> {
        match delivery {
            Delivery::Batch(bytes) => {
                let batch = Batch::decode(bytes)
                    .map_err(|error| invalid(format!("not an audit.ship batch: {}", error.0)))?;
                accept(&self.0, actor, attestation, &batch)?
                    .encode()
                    .map_err(|error| unencoded(error.0))
            }
            Delivery::AuditHeartbeat(bytes) => {
                let heartbeat = Heartbeat::decode(bytes).map_err(|error| {
                    invalid(format!("not an audit.ship heartbeat: {}", error.0))
                })?;
                self.0
                    .heartbeat(actor, attestation, &heartbeat)?
                    .encode()
                    .map_err(|error| unencoded(error.0))
            }
            Delivery::Report(_) | Delivery::ReportHeartbeat(_) => Err(invalid(
                "the Audit Plane takes `audit.ship`, never an inventory report".to_owned(),
            )),
        }
    }
}

/// Publishes the Audit Plane to its Host once it is composed: the coordinator and the link of its
/// own process, and the Plane its Peer API serves to every other Host.
pub struct Publish {
    composition: Arc<Composition>,
}

impl Publish {
    pub fn new(composition: Arc<Composition>) -> Self {
        Self { composition }
    }
}

impl PlaneTask for Publish {
    fn name(&self) -> &'static str {
        "audit-plane-in-process"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let Some(plane) = self.composition.plane(context) else {
                return Ok(());
            };
            if let Some(served) = context.extension::<PeerServedPlanes>() {
                served.publish(Arc::new(Served(Arc::clone(&plane))));
            }
            let Some(slot) = context.extension::<InProcess>() else {
                return Ok(());
            };
            let registrants = match Registrants::of(context) {
                Ok(registrants) => Arc::new(registrants),
                Err(error) => {
                    tracing::warn!(
                        event.name = "audit.in_process_unserved",
                        component = permguard_audit_plane::COMPONENT,
                        error = %error,
                        "the Host of this process cannot register at its own Audit Plane"
                    );
                    return Ok(());
                }
            };
            let coordinating = Arc::new(Coordinating { plane, registrants });
            slot.publish_audit(Arc::clone(&coordinating) as Arc<dyn Coordinator>);
            slot.publish_audit_link(coordinating);
            Ok(())
        })
    }
}
