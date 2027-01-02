// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Control Plane on the `postgresql-s3` backend of its Host (iteration 03, phases 27 and 28): the
//! stores whose objects the bucket keeps, with everything else of them in the database, and what an
//! import and a backup must know of it. A binary that serves the Control Plane composes [`PLANE`]
//! into its backend.
//!
//! They implement the Control Plane's contracts from outside its package: its domain links no
//! network client (`1-architecture/11`, Target dependency layers), and this package is one.

pub mod archives;
pub mod fences;
mod import;
pub mod ledgers;

use std::sync::Arc;

use anyhow::{Context, Result, bail};

use permguard_control_plane::catalog::postgres::PostgresCatalog;
use permguard_control_plane::decisions::cursorkey::postgres::{PostgresCursorRoots, rotate};
use permguard_control_plane::open::SharedCatalogs;
use permguard_control_plane::plane::{SharedEvidence, SharedZoneStores, ZoneStores};
use permguard_core::identifier::{Kind, Tenant, ZoneId};
use permguard_host::backend::Outage;
use permguard_host_core::ids::PlaneId;
use permguard_host_postgres_s3::{
    Connected, InPart, Owner, OwnerOf, Stores, Unpaused, never_dormant,
};

pub use archives::PostgresArchives;
pub use fences::PostgresFences;
pub use ledgers::PostgresLedgers;

/// The Control Plane, as the backend of a Host composes it.
pub const PLANE: Owner = Owner {
    of: OwnerOf::Plane {
        kind: Some(Kind::ControlPlane),
        dormant: never_dormant,
        // It coordinates members, and receives the streams they ship.
        needs: &["memberships", "streams"],
    },
    schema: permguard_control_plane::database::SCHEMA,
    stores,
    import: Some(import::stores),
    left: None,
    unpaused: Unpaused {
        in_part: &[InPart {
            table: "permguard_fence_rounds",
            refreshed: fences::refreshed,
        }],
        ..Unpaused::NONE
    },
    published: None,
};

/// The Control Plane's stores, each made for the space it is of by its plane id: its catalog, its
/// zone stores and its evidence's cursor roots.
fn stores(connected: &Connected, _outage: &Outage) -> Result<Stores> {
    Ok(Stores::of_the_planes(vec![
        Arc::new(catalogs(connected)),
        Arc::new(zone_stores(connected)),
        Arc::new(evidence(connected)),
    ]))
}

/// The catalog of each space, every write held to its tenant's fence in its own transaction
/// (Tenants).
fn catalogs(connected: &Connected) -> SharedCatalogs {
    let database = connected.database.clone();
    SharedCatalogs(Box::new(move |space| {
        Arc::new(
            PostgresCatalog::new(database.clone(), space)
                .with_fences(Arc::new(PostgresFences::new(database.clone(), space))),
        )
    }))
}

/// The Control Plane's zone stores of each space it runs in: its ledgers and their archives in
/// the bucket and the database, every ref update held to its tenant's fence in its own transaction
/// (Tenants), and the fences, each under the space's plane id.
fn zone_stores(connected: &Connected) -> SharedZoneStores {
    let connected = connected.clone();
    SharedZoneStores(Box::new(move |space| {
        let (database, bucket) = (connected.database.clone(), connected.bucket.clone());
        let fences = Arc::new(PostgresFences::new(database.clone(), space));
        ZoneStores {
            ledgers: Arc::new(
                PostgresLedgers::new(database.clone(), bucket.clone(), space)
                    .with_fences(fences.clone()),
            ),
            archives: Arc::new(PostgresArchives::new(database, bucket, space)),
            fences,
        }
    }))
}

/// The Control Plane's evidence: the cursor roots of each evidence store of its space, a row each,
/// sealed.
fn evidence(connected: &Connected) -> SharedEvidence {
    let database = connected.database.clone();
    SharedEvidence {
        cursor_roots: Box::new(move |sealer, space, store| {
            Arc::new(PostgresCursorRoots::new(
                database.clone(),
                sealer,
                space,
                store,
            ))
        }),
    }
}

/// Rotates the cursor root of the evidence store `store`, `decisions` or `events` (decision
/// X110): the issuing root becomes the previous, and the next ask mints another. Answers whether
/// the store held a root to rotate. An instance reads the roots at its start, so the servers are
/// stopped while it runs.
pub fn rotate_cursor_root(connected: &Connected, store: &str) -> Result<bool> {
    use permguard_control_plane::plane::{DECISIONS_API, EVENTS_API};

    if store != DECISIONS_API && store != EVENTS_API {
        bail!("`{store}` is no evidence store: `{DECISIONS_API}` or `{EVENTS_API}`");
    }
    // Every Control Plane space the Host's registry holds keeps its own.
    let spaces = permguard_host_postgres::host_state::SharedSpaces::read(&connected.database)
        .map_err(anyhow::Error::msg)
        .context("reading the Host's spaces")?;
    let mut rotated = false;
    for space in spaces
        .iter()
        .filter(|space| space.kind() == Kind::ControlPlane)
    {
        rotated |= rotate(&connected.database, space.plane_id(), store)?;
    }
    Ok(rotated)
}

/// Where the bucket keeps `tenant`'s objects of the space `space`, `<plane_id>/tenants/<tenant>/`
/// under the deployment's prefix, as a volume keeps them under its space's `tenants/<tenant>/`
/// (`req1-iam-community.md`, Tenants on the volume, Every backend): one space never lists,
/// collects or overwrites another's, and one tenant's listing never reads another's.
pub(crate) fn tenant_objects(space: PlaneId, tenant: Tenant) -> String {
    format!("{space}/tenants/{tenant}/")
}

/// Where the bucket keeps what `tenant`'s zone `zone` of the space `space` holds: its ledgers'
/// objects and its archives, `<plane_id>/tenants/<tenant>/zones/<zone>/`.
pub(crate) fn zone_objects(space: PlaneId, tenant: Tenant, zone: ZoneId) -> String {
    format!("{}zones/{zone}/", tenant_objects(space, tenant))
}
