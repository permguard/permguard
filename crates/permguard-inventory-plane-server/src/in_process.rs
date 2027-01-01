// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane as its Host reaches it (`req1-iam-community.md` Inventory Plane, Bound;
//! Key registration, step 1): in its own process, as the coordinator its Host enrolls at and the
//! link its Host reports through, every call with the Host's own token, verified by the process's
//! authenticator; and on the Host's Peer API, for every other Host. The Inventory Plane takes the
//! enrollment alone: no space registers keys here.
//!
//! | Call        | Facade                    | Token of  |
//! | ----------- | ------------------------- | --------- |
//! | `challenge` | [`Inventory::challenge`]  | the Host  |
//! | `enroll`    | [`Inventory::enroll`]     | the Host  |
//! | `report`    | [`Inventory::report`]     | the Host  |
//! | `heartbeat` | [`Inventory::heartbeat`]  | the Host  |

use std::sync::Arc;

use permguard_core::Refusal as Answer;
use permguard_core::authz::Actor;
use permguard_core::identifier::PermguardId;
use permguard_core::{BoxFuture, ErrorClass, PeerIdentity, PlaneContext, PlaneTask, codes};
use permguard_host::api::peer_planes::{Delivery, PeerServed, PeerServedPlanes, credential_of};
use permguard_host::inventory::{Ack, Destination, Heartbeat, InventoryPlane};
use permguard_host::refusal::Refusal;
use permguard_host::registration::host::{Coordinator, InProcess, Registrant};
use permguard_host::registration::keys::CredentialKey;
use permguard_host::registration::registrar::Registered;
use permguard_inventory_plane::plane::Composition;
use permguard_inventory_plane::{COMPONENT, Inventory, to_registration};
use permguard_server::plane::in_process::Registrants;

/// What a space's registration is answered here: no space registers keys at an Inventory Plane.
const KEYLESS: &str =
    "the Inventory Plane takes a Host's enrollment alone: no space registers keys here";

/// The Inventory Plane of this process, as the Host's coordinator and the link it reports through.
pub struct Coordinating {
    inventory: Arc<Inventory>,
    registrants: Arc<Registrants>,
}

impl Coordinator for Coordinating {
    fn identifier(&self) -> &PermguardId {
        self.inventory.own()
    }

    fn challenge(&self, registrant: Registrant) -> BoxFuture<'_, Result<String, Refusal>> {
        Box::pin(async move {
            self.registrants
                .acting(registrant, self.inventory.own(), |called| {
                    self.inventory
                        .challenge(&called.actor)
                        .map_err(|refusal| to_registration(&refusal))
                })
        })
    }

    fn enroll<'a>(&'a self, enrollment: &'a [u8]) -> BoxFuture<'a, Result<(), Refusal>> {
        Box::pin(async move {
            self.registrants
                .acting(Registrant::Host, self.inventory.own(), |called| {
                    self.inventory
                        .enroll(&called.actor, enrollment)
                        .map(|_| ())
                        .map_err(|refusal| to_registration(&refusal))
                })
        })
    }

    fn register<'a>(
        &'a self,
        _registrant: Registrant,
        _registration: &'a [u8],
    ) -> BoxFuture<'a, Result<String, Refusal>> {
        Box::pin(async move {
            Err(Refusal {
                code: codes::common::INVALID_ARGUMENT,
                reason: KEYLESS.to_owned(),
            })
        })
    }
}

impl InventoryPlane for Coordinating {
    fn report<'a>(
        &'a self,
        _destination: &'a Destination,
        report: &'a [u8],
    ) -> BoxFuture<'a, Result<Ack, Refusal>> {
        Box::pin(async move {
            self.registrants
                .acting(Registrant::Host, self.inventory.own(), |called| {
                    self.inventory
                        .report(&called.actor, report)
                        .map_err(|refusal| to_registration(&refusal))
                })
        })
    }

    fn heartbeat<'a>(
        &'a self,
        _destination: &'a Destination,
        heartbeat: &'a Heartbeat,
    ) -> BoxFuture<'a, Result<Ack, Refusal>> {
        Box::pin(async move {
            let bytes = heartbeat.encode().map_err(|error| Refusal {
                code: codes::common::INVALID_ARGUMENT,
                reason: error.0,
            })?;
            self.registrants
                .acting(Registrant::Host, self.inventory.own(), |called| {
                    self.inventory
                        .heartbeat(&called.actor, &bytes)
                        .map_err(|refusal| to_registration(&refusal))
                })
        })
    }
}

/// The Inventory Plane of this Host, as other Hosts reach it on its Peer API.
pub struct Served(Arc<Inventory>);

fn invalid(why: impl Into<String>) -> Answer {
    Answer::new(ErrorClass::Validation, codes::common::INVALID_ARGUMENT, why)
}

impl PeerServed for Served {
    fn identifier(&self) -> &PermguardId {
        self.0.own()
    }

    fn challenge(&self, actor: &Actor) -> Result<String, Answer> {
        self.0.challenge(actor)
    }

    fn enroll(&self, actor: &Actor, enrollment: &[u8]) -> Result<u64, Answer> {
        self.0.enroll(actor, enrollment)
    }

    fn register(
        &self,
        _actor: &Actor,
        peer: Option<&PeerIdentity>,
        _registration: &[u8],
    ) -> Result<Registered, Answer> {
        credential_of(peer)?;
        Err(invalid(KEYLESS))
    }

    fn deliver(
        &self,
        actor: &Actor,
        _credential: &CredentialKey,
        delivery: Delivery<'_>,
    ) -> Result<Vec<u8>, Answer> {
        let ack = match delivery {
            Delivery::Report(bytes) => self.0.report(actor, bytes)?,
            Delivery::ReportHeartbeat(bytes) => self.0.heartbeat(actor, bytes)?,
            Delivery::Batch(_) | Delivery::AuditHeartbeat(_) => {
                return Err(invalid(
                    "the Inventory Plane takes `inventory.report`, never an audit.ship batch",
                ));
            }
        };
        ack.encode().map_err(|error| {
            Answer::new(ErrorClass::Unavailable, codes::common::UNAVAILABLE, error.0)
        })
    }
}

/// Publishes the Inventory Plane to its Host once it is composed: the coordinator and the link of
/// its own process, and the Plane its Peer API serves to every other Host.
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
        "inventory-plane-in-process"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let Some(inventory) = self.composition.inventory(context) else {
                return Ok(());
            };
            if let Some(served) = context.extension::<PeerServedPlanes>() {
                served.publish(Arc::new(Served(Arc::clone(&inventory))));
            }
            let Some(slot) = context.extension::<InProcess>() else {
                return Ok(());
            };
            match Registrants::of(context) {
                Ok(registrants) => {
                    let coordinating = Arc::new(Coordinating {
                        inventory,
                        registrants: Arc::new(registrants),
                    });
                    slot.publish_inventory(Arc::clone(&coordinating) as Arc<dyn Coordinator>);
                    slot.publish_inventory_link(coordinating);
                }
                Err(error) => tracing::warn!(
                    event.name = "inventory.in_process_unserved",
                    component = COMPONENT,
                    error = %error,
                    "the Host of this process cannot enroll at its own Inventory Plane"
                ),
            }
            Ok(())
        })
    }
}
