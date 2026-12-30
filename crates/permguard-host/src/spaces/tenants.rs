// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Where a Plane keeps each tenant's data below its space (`req1-iam-community.md`, Tenants on
//! the volume): `tenants/<tenant>/`, a directory for each tenant, so a read for a tenant opens
//! that tenant's directory alone and deleting a tenant removes its directory whole.
//!
//! ```text
//! spaces/<plane_id>/data/tenants/<tenant>/zones/<zone>/…   a Control or Data Plane's zones
//! spaces/<plane_id>/data/tenants/<tenant>/identities/      the Authority Plane's identities
//! spaces/<plane_id>/data/tenants/<tenant>/tokens/          the Authority Plane's tokens
//! spaces/<plane_id>/secrets/tenants/<tenant>/              the tenant's secrets
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use permguard_core::identifier::{Tenant, ZoneId};

/// Where every tenant's data is kept, below a Plane's data or secrets: `tenants/<tenant>/`.
pub const TENANTS: &str = "tenants";

/// Where a tenant's zones are kept, below its directory: `zones/<zone>/`.
pub const ZONES: &str = "zones";

/// The directory of `tenant`'s data below `root`: `tenants/<tenant>/`.
pub fn tenant_directory(root: &Path, tenant: Tenant) -> PathBuf {
    root.join(TENANTS).join(tenant.to_string())
}

/// The directory of `tenant`'s zone `zone_id` below `root`: `tenants/<tenant>/zones/<zone>/`,
/// where its ledgers, its archives and the indexes of what its Data Planes shipped are kept.
pub fn zone_directory(root: &Path, tenant: Tenant, zone_id: ZoneId) -> PathBuf {
    tenant_directory(root, tenant)
        .join(ZONES)
        .join(zone_id.to_string())
}

/// The tenants that have a directory below `root`, each once, in their canonical order: a
/// directory whose name is not a tenant's is not one.
pub fn tenants_in(root: &Path) -> std::io::Result<Vec<Tenant>> {
    let mut tenants = Vec::new();
    let entries = match fs::read_dir(root.join(TENANTS)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(tenants),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        if let Some(tenant) = entry.file_name().to_str().and_then(Tenant::parse)
            && tenant.to_string() == entry.file_name().to_string_lossy()
        {
            tenants.push(tenant);
        }
    }
    tenants.sort();
    Ok(tenants)
}
