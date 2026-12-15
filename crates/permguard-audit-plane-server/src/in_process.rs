// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane as the coordinator of a Host that runs it in its own process
//! (`req1-iam-community.md` Audit Plane, 2. keys; Key registration): the Host enrolls and each
//! space registers its keys through the facade, as the Plane's routes call it, every call with the
//! registrant's own token, verified by the process's authenticator.
//!
//! | Call        | Facade                       | Token of            |
//! | ----------- | ---------------------------- | ------------------- |
//! | `challenge` | [`AuditPlane::challenge`]    | the registrant      |
//! | `enroll`    | [`AuditPlane::enroll`]       | the Host            |
//! | `register`  | [`AuditPlane::register_keys`], with the certificate's key | the registrant |
//!
//! A Host whose Audit Plane runs elsewhere reaches it on its Peer API instead (WP-26).

use std::sync::Arc;

use permguard_audit_plane::{AuditPlane, Composition};
use permguard_core::identifier::Identifier;
use permguard_core::{BoxFuture, PlaneContext, PlaneTask};
use permguard_host::membership::registration::host::{Coordinator, InProcess, Registrant};
use permguard_host::session::Refusal;
use permguard_server::plane::in_process::Registrants;

/// The Audit Plane's refusal, as a coordinator answers it.
fn refused(refusal: &permguard_audit_plane::Refusal) -> Refusal {
    Refusal {
        code: refusal.code(),
        reason: refusal.to_string(),
    }
}

/// The Audit Plane of this process, as the Host's coordinator.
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
            let called = self.registrants.call(registrant, self.plane.identifier())?;
            self.plane
                .challenge(&called.actor)
                .map_err(|refusal| refused(&refusal))
        })
    }

    fn enroll<'a>(&'a self, enrollment: &'a [u8]) -> BoxFuture<'a, Result<(), Refusal>> {
        Box::pin(async move {
            let called = self
                .registrants
                .call(Registrant::Host, self.plane.identifier())?;
            self.plane
                .enroll(&called.actor, enrollment)
                .map_err(|refusal| refused(&refusal))
        })
    }

    fn register<'a>(
        &'a self,
        registrant: Registrant,
        registration: &'a [u8],
    ) -> BoxFuture<'a, Result<String, Refusal>> {
        Box::pin(async move {
            let called = self.registrants.call(registrant, self.plane.identifier())?;
            self.plane
                .register_keys(&called.actor, &called.attestation, registration)
                .map_err(|refusal| refused(&refusal))
        })
    }
}

/// Publishes the Audit Plane to its Host as a coordinator in process, once it is composed: the
/// Host's registrations at it start from then on.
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
            let (Some(plane), Some(slot)) = (
                self.composition.plane(context),
                context.extension::<InProcess>(),
            ) else {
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
            slot.publish_audit(Arc::new(Coordinating { plane, registrants }));
            Ok(())
        })
    }
}
