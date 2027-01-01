// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Planes this Host runs that other Hosts reach on its Peer API (`req1-iam-community.md` APIs;
//! Audit Plane; Inventory Plane; Key registration): every Host registers its keys there, ships its
//! trails and sends its reports there, each call with its own token and on a connection showing its
//! credential.
//!
//! | Route                                       | Under              | Answers                         |
//! | ------------------------------------------- | ------------------ | ------------------------------- |
//! | `POST /host/v1/audit-ship`                  | `audit.ship`       | the batch's `audit_ship_ack`     |
//! | `POST /host/v1/audit-ship/heartbeat`        | `audit.ship`       | an `audit_ship_heartbeat_ack`    |
//! | `POST /host/v1/inventory-report`            | `inventory.report` | an `inventory_ack`               |
//! | `POST /host/v1/inventory-report/heartbeat`  | `inventory.report` | an `inventory_ack`               |
//!
//! The call reaches the Plane its token's `aud` names, of the kind the route is for, among those
//! of this Host ([`PeerServedPlanes`]); any other `aud` is refused `forbidden` before a Plane reads
//! anything of the call. The Plane checks the rest: the token's operation, its subject, the key
//! the connection proves, whether the platform record names it active.

use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::authz::Actor;
use permguard_core::identifier::{Kind, PermguardId};
use permguard_core::{AccessDenial, ErrorClass, PeerIdentity, codes};
use serde::{Deserialize, Serialize};

use super::{HostApi, Refusal};
use crate::registration::keys::CredentialKey;
use crate::registration::registrar::Registered;

/// What a caller delivers to a shared Plane, as the bytes of its contract.
#[derive(Debug, Clone, Copy)]
pub enum Delivery<'a> {
    /// An `audit_ship` batch.
    Batch(&'a [u8]),
    /// An `audit_ship_heartbeat`.
    AuditHeartbeat(&'a [u8]),
    /// An `inventory_report`.
    Report(&'a [u8]),
    /// An `inventory_heartbeat`.
    ReportHeartbeat(&'a [u8]),
}

impl Delivery<'_> {
    /// The kind of the Plane it is for.
    fn kind(self) -> Kind {
        match self {
            Self::Batch(_) | Self::AuditHeartbeat(_) => Kind::AuditPlane,
            Self::Report(_) | Self::ReportHeartbeat(_) => Kind::InventoryPlane,
        }
    }
}

/// A Plane of this Host, as its Peer API reaches it: every call with the verified token of its
/// caller, `actor`, and what its connection showed.
pub trait PeerServed: Send + Sync {
    /// The Plane's identifier: the `aud` a call for it carries.
    fn identifier(&self) -> &PermguardId;

    /// A single-use challenge for an enrollment or a registration.
    fn challenge(&self, actor: &Actor) -> Result<String, Refusal>;

    /// The Host's enrollment, with its own token: answers the registry's revision.
    fn enroll(&self, actor: &Actor, enrollment: &[u8]) -> Result<u64, Refusal>;

    /// A space's registration, or the Host's own, on a connection that showed `peer`: its
    /// certificate's key is the credential key the call proves. What a connection that showed none
    /// is answered is the Plane's own.
    fn register(
        &self,
        actor: &Actor,
        peer: Option<&PeerIdentity>,
        registration: &[u8],
    ) -> Result<Registered, Refusal>;

    /// A batch, a report or a heartbeat, on a call proving `credential`: answers the bytes of
    /// its acknowledgement. A delivery the Plane does not take is refused `invalid_argument`.
    fn deliver(
        &self,
        actor: &Actor,
        credential: &CredentialKey,
        delivery: Delivery<'_>,
    ) -> Result<Vec<u8>, Refusal>;
}

/// The Planes of this Host the Peer API serves, each published by what composes it: a Plane not
/// published yet is reached by no call.
#[derive(Default)]
pub struct PeerServedPlanes(Mutex<Vec<Arc<dyn PeerServed>>>);

impl std::fmt::Debug for PeerServedPlanes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_list()
            .entries(held.iter().map(|plane| plane.identifier().to_string()))
            .finish()
    }
}

impl PeerServedPlanes {
    /// Serves `plane` from now on, in place of one published before under its identifier.
    pub fn publish(&self, plane: Arc<dyn PeerServed>) {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|served| served.identifier() != plane.identifier());
        held.push(plane);
    }

    /// The Plane whose identifier is `audience`, when this Host serves one.
    pub fn of(&self, audience: &str) -> Option<Arc<dyn PeerServed>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|plane| plane.identifier().to_string() == audience)
            .cloned()
    }
}

/// `POST /host/v1/audit-ship`'s body: an `audit_ship` batch, base64url.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShipBatch {
    pub batch: String,
}

/// `POST /host/v1/inventory-report`'s body: an `inventory_report`, base64url.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendReport {
    pub report: String,
}

/// The body of `POST /host/v1/audit-ship/heartbeat` and `/host/v1/inventory-report/heartbeat`: an
/// `audit_ship_heartbeat` or an `inventory_heartbeat`, base64url.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendHeartbeat {
    pub heartbeat: String,
}

/// What a delivery answers: its acknowledgement's bytes, base64url.
#[derive(Debug, Serialize)]
pub struct Delivered {
    pub ack: String,
}

/// The bytes a member carries base64url.
fn bytes(name: &str, text: &str) -> Result<Vec<u8>, Refusal> {
    URL_SAFE_NO_PAD.decode(text).map_err(|_| {
        Refusal::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            format!("`{name}` is not base64url"),
        )
    })
}

/// The credential key the connection proves: the key of the certificate `peer` showed.
pub fn credential_of(peer: Option<&PeerIdentity>) -> Result<CredentialKey, Refusal> {
    let certificate = peer.and_then(|peer| peer.chain().first()).ok_or_else(|| {
        AccessDenial::forbidden(
            "the call needs the connection's certificate: its key is what the call proves",
        )
    })?;
    CredentialKey::of_certificate(certificate).map_err(|why| {
        AccessDenial::forbidden(format!("the connection's certificate does not read: {why}")).into()
    })
}

/// What `actor`'s access token is for: a call without one is refused `unauthenticated`.
pub(super) fn audience_of(actor: &Actor) -> Result<&str, Refusal> {
    let Actor::Authenticated(context) = actor else {
        return Err(AccessDenial::unauthenticated("an access token is required").into());
    };
    context
        .audience()
        .ok_or_else(|| AccessDenial::unauthenticated("an access token is required").into())
}

/// The refusal of a call whose token is for `audience`, which names no Plane of this Host that
/// takes registrations or sessions.
pub(super) fn coordinates_nothing(audience: &str) -> Refusal {
    AccessDenial::forbidden(format!(
        "`{audience}` is no Control Plane of this Host that coordinates memberships"
    ))
    .into()
}

impl HostApi {
    /// The Plane of this Host `actor`'s token is for: a token for none is refused `forbidden`,
    /// before any Plane reads anything of the call.
    pub(super) fn peer_served(&self, actor: &Actor) -> Result<Arc<dyn PeerServed>, Refusal> {
        let audience = audience_of(actor)?;
        self.peer_planes
            .of(audience)
            .ok_or_else(|| coordinates_nothing(audience))
    }

    /// Delivers `delivery` to the Plane of its kind the token's `aud` names: any other `aud`
    /// refused `forbidden` before a Plane reads it.
    fn deliver(
        &self,
        actor: &Actor,
        peer: Option<&PeerIdentity>,
        delivery: Delivery<'_>,
    ) -> Result<Delivered, Refusal> {
        let audience = audience_of(actor)?;
        let kind = delivery.kind();
        let plane = self
            .peer_planes
            .of(audience)
            .filter(|plane| plane.identifier().kind() == kind)
            .ok_or_else(|| {
                AccessDenial::forbidden(format!(
                    "`{audience}` is no {} this Host serves",
                    match kind {
                        Kind::AuditPlane => "Audit Plane",
                        _ => "Inventory Plane",
                    }
                ))
            })?;
        let credential = credential_of(peer)?;
        let ack = plane.deliver(actor, &credential, delivery)?;
        Ok(Delivered {
            ack: URL_SAFE_NO_PAD.encode(ack),
        })
    }

    /// `POST /host/v1/audit-ship`: one batch, under the token of its own call.
    pub fn ship_audit(
        &self,
        actor: &Actor,
        peer: Option<&PeerIdentity>,
        body: ShipBatch,
    ) -> Result<Delivered, Refusal> {
        let batch = bytes("batch", &body.batch)?;
        self.deliver(actor, peer, Delivery::Batch(&batch))
    }

    /// `POST /host/v1/audit-ship/heartbeat`: `audit.ship` with no batch, the Host's own token.
    pub fn ship_audit_heartbeat(
        &self,
        actor: &Actor,
        peer: Option<&PeerIdentity>,
        body: SendHeartbeat,
    ) -> Result<Delivered, Refusal> {
        let heartbeat = bytes("heartbeat", &body.heartbeat)?;
        self.deliver(actor, peer, Delivery::AuditHeartbeat(&heartbeat))
    }

    /// `POST /host/v1/inventory-report`: a report whole, the Host's own token.
    pub fn send_inventory_report(
        &self,
        actor: &Actor,
        peer: Option<&PeerIdentity>,
        body: SendReport,
    ) -> Result<Delivered, Refusal> {
        let report = bytes("report", &body.report)?;
        self.deliver(actor, peer, Delivery::Report(&report))
    }

    /// `POST /host/v1/inventory-report/heartbeat`: the report last acknowledged, unchanged.
    pub fn send_inventory_heartbeat(
        &self,
        actor: &Actor,
        peer: Option<&PeerIdentity>,
        body: SendHeartbeat,
    ) -> Result<Delivered, Refusal> {
        let heartbeat = bytes("heartbeat", &body.heartbeat)?;
        self.deliver(actor, peer, Delivery::ReportHeartbeat(&heartbeat))
    }
}
