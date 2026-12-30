#![forbid(unsafe_code)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane served (`req1-iam-community.md` Inventory reads): its module for the
//! composition, its reads on both transports, `/inventory/v1` and `permguard.inventory.v1` on its
//! public listener (`10443`), each under `inventory.read`, and the documents every Plane serves
//! (`/`, `/version`, `/health`). What it keeps and how a report is taken is
//! `permguard-inventory-plane`'s; a report reaches it by `inventory.report`, a membership task the
//! Host sends with its own token. A Host that runs it in its own process enrolls here through the
//! coordinator its module publishes, and the Hosts the Authority Plane revoked are learnt every
//! `revocation.refresh` ([`revocations`]).

mod grpc;
mod http;
mod in_process;
mod measure;
mod module;
mod revocations;
#[cfg(test)]
mod testing;

#[allow(clippy::all, clippy::pedantic, missing_docs)]
mod v1 {
    pub use permguard_contracts::inventory::v1::*;
}

use permguard_server::wire::Wire;

pub use module::{InventoryPlaneModule, module};

/// How this Plane's refusals reach each wire.
const WIRE: Wire = Wire::new(permguard_inventory_plane::COMPONENT);
