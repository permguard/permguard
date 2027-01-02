// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane on the `postgresql-s3` backend of its Host: its trails, quarantine, contacts and
//! registrations in the one database, opened for its space. A binary that serves the Audit Plane
//! composes [`PLANE`] into its backend.

use std::sync::Arc;

use anyhow::Result;

use permguard_audit_plane::AuditStores;
use permguard_audit_plane::store::Store;
use permguard_audit_plane::store::postgres::PostgresStore;
use permguard_core::identifier::Kind;
use permguard_host::backend::Outage;
use permguard_host_postgres_s3::{Connected, Owner, OwnerOf, Stores, Unpaused};

/// The Audit Plane, as the backend of a Host composes it. An import carries nothing of it: its
/// trails are the records its Hosts shipped to its volume, which stay there.
pub const PLANE: Owner = Owner {
    of: OwnerOf::Plane {
        kind: Some(Kind::AuditPlane),
        dormant: permguard_audit_plane::plane::dormant,
        needs: &[],
    },
    schema: permguard_audit_plane::database::SCHEMA,
    stores,
    import: None,
    left: None,
    unpaused: Unpaused::NONE,
    published: None,
};

/// The Audit Plane's store, opened for its space by its plane id.
fn stores(connected: &Connected, _outage: &Outage) -> Result<Stores> {
    let database = connected.database.clone();
    Ok(Stores::of_the_planes(vec![Arc::new(AuditStores {
        space: Box::new(move |plane| {
            Ok(Arc::new(PostgresStore::new(database.clone(), plane)) as Arc<dyn Store>)
        }),
    })]))
}
