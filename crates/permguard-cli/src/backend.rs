// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `postgresql-s3` backend as the command line works on it: whatever process keeps its state
//! there, a stopped server's whole database and bucket, so every Plane of the Community Edition
//! that keeps its state on the backend is linked, and the server's configuration says which of them
//! a command opens.

use permguard_host::spaces::{Space, Spaces};
use permguard_host_postgres_s3::{Owner, OwnerOf};

/// Every Plane that keeps its state on the backend, in the order their tables are migrated, the
/// Host's before them (`1-architecture/8` The schema, by owner). A command reads and migrates the
/// tables of those the configuration serves ([`permguard_host_postgres_s3::served`]); an import
/// carries, and a backup is verified over, them all.
pub const PLANES: &[Owner] = &[
    permguard_authority_plane_postgres_s3::PLANE,
    permguard_control_plane_postgres_s3::PLANE,
    permguard_audit_plane_postgres_s3::PLANE,
    permguard_inventory_plane_postgres_s3::PLANE,
];

/// The first of `spaces` whose Plane keeps its state on the backend and is not among `served`, with
/// the Plane's name; a Plane that keeps nothing there has no store to open.
pub(crate) fn unserved<'a>(
    served: &[Owner],
    spaces: &'a Spaces,
) -> Option<(&'a Space, &'static str)> {
    let scope_of = |space: &Space| {
        PLANES.iter().find_map(|owner| match owner.of {
            OwnerOf::Plane { kind, .. } if kind == Some(space.kind()) => Some(owner.schema.scope),
            _ => None,
        })
    };
    spaces.iter().find_map(|space| {
        let scope = scope_of(space)?;
        let open = served.iter().any(|owner| owner.schema.scope == scope);
        (!open).then_some((space, scope))
    })
}
