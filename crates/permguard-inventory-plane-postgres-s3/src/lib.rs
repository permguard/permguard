// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane on the `postgresql-s3` backend of its Host: each Host it keeps, a row of its
//! space in the one database. A binary that serves the Inventory Plane composes [`PLANE`] into its
//! backend.

use std::sync::Arc;

use anyhow::Result;

use permguard_core::identifier::Kind;
use permguard_host::backend::Outage;
use permguard_host_postgres_s3::{Connected, Owner, OwnerOf, Stores, Unpaused};
use permguard_inventory_plane::hosts::HostStore;
use permguard_inventory_plane::hosts::postgres::PostgresHosts;
use permguard_inventory_plane::plane::InventoryStores;

/// The Inventory Plane, as the backend of a Host composes it. An import carries nothing of it: the
/// Hosts report themselves again.
pub const PLANE: Owner = Owner {
    of: OwnerOf::Plane {
        kind: Some(Kind::InventoryPlane),
        dormant: permguard_inventory_plane::plane::dormant,
        needs: &[],
    },
    schema: permguard_inventory_plane::database::SCHEMA,
    stores,
    import: None,
    left: None,
    unpaused: Unpaused::NONE,
    published: None,
};

/// The Inventory Plane's Hosts, a row each of its space by its plane id.
fn stores(connected: &Connected, _outage: &Outage) -> Result<Stores> {
    let database = connected.database.clone();
    Ok(Stores::of_the_planes(vec![Arc::new(InventoryStores {
        space: Box::new(move |plane| {
            Ok(Arc::new(PostgresHosts::new(database.clone(), plane)) as Arc<dyn HostStore>)
        }),
    })]))
}
