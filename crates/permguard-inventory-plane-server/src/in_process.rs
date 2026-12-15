// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane as the coordinator of a Host that runs it in its own process
//! (`req1-iam-community.md` Inventory Plane, Bound; Key registration, step 1): the Host enrolls
//! through the facade, as the Plane's routes would call it, with its own token, verified by the
//! process's authenticator. The Inventory Plane takes the enrollment alone: no space registers
//! keys here.
//!
//! A Host whose Inventory Plane runs elsewhere reaches it on its Peer API instead (WP-26).

use std::sync::Arc;

use permguard_core::codes;
use permguard_core::identifier::Identifier;
use permguard_core::{BoxFuture, PlaneContext, PlaneTask};
use permguard_host::membership::registration::host::{Coordinator, InProcess, Registrant};
use permguard_host::session::Refusal;
use permguard_inventory_plane::plane::Composition;
use permguard_inventory_plane::{COMPONENT, Inventory};
use permguard_server::plane::in_process::Registrants;

/// The Inventory Plane of this process, as the Host's coordinator.
pub struct Coordinating {
    inventory: Arc<Inventory>,
    registrants: Arc<Registrants>,
}

impl Coordinator for Coordinating {
    fn identifier(&self) -> &Identifier {
        self.inventory.own()
    }

    fn challenge(&self, registrant: Registrant) -> BoxFuture<'_, Result<String, Refusal>> {
        Box::pin(async move {
            let called = self.registrants.call(registrant, self.inventory.own())?;
            self.inventory
                .challenge(&called.actor)
                .map_err(|refusal| refusal.to_registration())
        })
    }

    fn enroll<'a>(&'a self, enrollment: &'a [u8]) -> BoxFuture<'a, Result<(), Refusal>> {
        Box::pin(async move {
            let called = self
                .registrants
                .call(Registrant::Host, self.inventory.own())?;
            self.inventory
                .enroll(&called.actor, enrollment)
                .map_err(|refusal| refusal.to_registration())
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
                reason: "the Inventory Plane takes a Host's enrollment alone: no space registers \
                         keys here"
                    .to_owned(),
            })
        })
    }
}

/// Publishes the Inventory Plane to its Host as a coordinator in process, once it is composed.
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
            let (Some(inventory), Some(slot)) = (
                self.composition.inventory(context),
                context.extension::<InProcess>(),
            ) else {
                return Ok(());
            };
            match Registrants::of(context) {
                Ok(registrants) => slot.publish_inventory(Arc::new(Coordinating {
                    inventory,
                    registrants: Arc::new(registrants),
                })),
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
