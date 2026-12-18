// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Control Plane's stores on the PostgreSQL and S3 backend: the ones whose objects the
//! bucket keeps, with everything else of them in the database.
//!
//! They implement the Control Plane's contracts from outside its package: its domain links no
//! network client (`1-architecture/11`, Target dependency layers), and this package is one.

pub mod archives;
pub mod fences;
pub mod ledgers;

pub use archives::PostgresArchives;

use permguard_core::identifier::Tenant;
use permguard_host::spaces::PlaneId;

/// Where the bucket keeps `tenant`'s objects of the space `space`, `<plane_id>/tenants/<tenant>/`
/// under the deployment's prefix, as a volume keeps them under its space's `tenants/<tenant>/`
/// (`req1-iam-community.md`, Tenants on the volume, Every backend): one space never lists,
/// collects or overwrites another's, and one tenant's listing never reads another's.
pub(crate) fn tenant_objects(space: PlaneId, tenant: Tenant) -> String {
    format!("{space}/tenants/{tenant}/")
}

/// Where the bucket keeps what `tenant`'s zone `zone` of the space `space` holds: its ledgers'
/// objects and its archives, `<plane_id>/tenants/<tenant>/zones/<zone>/`.
pub(crate) fn zone_objects(space: PlaneId, tenant: Tenant, zone: &str) -> String {
    format!("{}zones/{zone}/", tenant_objects(space, tenant))
}
pub use fences::PostgresFences;
pub use ledgers::PostgresLedgers;
