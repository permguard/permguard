// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What an import carries of a volume's memberships, each space's under its plane id on the backend
//! as under `spaces/<plane_id>/` on the volume.

use std::sync::Arc;

use anyhow::{Context, Result};

use permguard_host::membership::files::FileMembers;
use permguard_host::membership::keeps_a_side;
use permguard_host::secrets::SpaceSecrets as _;
use permguard_host::secrets::files::FileSpaceSecrets;
use permguard_host::spaces::{SpaceStore as _, Spaces, VolumeSpaces};
use permguard_host_postgres_s3::import::{Import, Imported, said};

use crate::members::PostgresMembers;
use crate::space_secrets::PostgresSpaceSecrets;

/// The memberships of each space, then the keys each keeps by tenant.
pub(crate) fn stores(import: &Import<'_>, imported: &mut Imported) -> Result<()> {
    let spaces = VolumeSpaces::new(import.volume)
        .load()
        .map_err(anyhow::Error::msg)
        .context("reading the space registry")?
        .unwrap_or_default();
    imported.carried("memberships", members(import, &spaces)?);
    let (roots, delivered) = secrets(import, &spaces)?;
    imported.carried("zone roots", roots);
    imported.carried("delivered zone keys", delivered);
    Ok(())
}

/// Each space's side of its memberships, `members/` below its directory: a space that never kept
/// one is laid out by nothing. Answers how many records there were.
fn members(import: &Import<'_>, spaces: &Spaces) -> Result<usize> {
    let mut carried = 0;
    for space in spaces.iter().filter(|space| {
        keeps_a_side(space.kind()) && FileMembers::held(import.volume, space.plane_id())
    }) {
        let plane_id = space.plane_id();
        let source = FileMembers::open(import.volume, plane_id)
            .map_err(said)
            .with_context(|| format!("opening the memberships of the space {plane_id}"))?;
        let target = PostgresMembers::new(import.connected.database.clone(), plane_id);
        carried += source
            .copy_into(&target)
            .map_err(said)
            .with_context(|| format!("importing the memberships of the space {plane_id}"))?;
    }
    Ok(carried)
}

/// Each space's secrets, `secrets/tenants/<tenant>/` below its directory: the zone roots a Control
/// Plane's space minted and the zone keys a member space was delivered, each sealed again for this
/// Host. Answers how many of each.
fn secrets(import: &Import<'_>, spaces: &Spaces) -> Result<(usize, usize)> {
    let (mut roots, mut delivered) = (0, 0);
    for space in spaces
        .iter()
        .filter(|space| FileSpaceSecrets::held(import.volume, space.plane_id()))
    {
        let source = FileSpaceSecrets::open(import.volume, space.plane_id()).map_err(said)?;
        let target = PostgresSpaceSecrets::new(
            import.connected.database.clone(),
            Arc::clone(import.sealer),
            space.plane_id(),
        );
        for (tenant, version, root) in source.export_roots().map_err(said)? {
            target
                .keep_root(tenant, version, &root)
                .map_err(said)
                .context("importing a zone root")?;
            roots += 1;
        }
        for (tuple, key) in source.export_delivered().map_err(said)? {
            target
                .keep(&tuple, &key)
                .map_err(said)
                .context("importing a delivered zone key")?;
            delivered += 1;
        }
    }
    Ok((roots, delivered))
}
