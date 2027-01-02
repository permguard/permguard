// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane on the `postgresql-s3` backend of its Host (iteration 03, WP-28.1): its
//! stores, opened for its space over the one database and the one bucket, its layout manifest in
//! the bucket, and what an import and a backup must know of it. A binary that serves the Authority
//! Plane composes [`PLANE`] into its backend.

mod import;

use std::sync::Arc;

use anyhow::Result;

use permguard_core::identifier::Kind;
use permguard_host::backend::Outage;
use permguard_host_postgres_s3::{Connected, Owner, OwnerOf, Stores, Unpaused};
use permguard_s3::Put;

/// The Authority Plane, as the backend of a Host composes it.
///
/// Its tables a backup's barrier does not pause: the tokens it issues, the JWTs' `jti`s they spend
/// and the certificates they are given on are added past the prepare, and the status lists and
/// their signing marks are replaced with a later value (BUG-0206).
pub const PLANE: Owner = Owner {
    of: OwnerOf::Plane {
        kind: Some(Kind::AuthorityPlane),
        dormant: permguard_authority_plane::plane::dormant,
        needs: &[],
    },
    schema: permguard_authority_plane::database::SCHEMA,
    stores,
    import: Some(import::stores),
    left: None,
    unpaused: Unpaused {
        started: &[
            "permguard_authority_tokens",
            "permguard_authority_token_details",
            "permguard_authority_token_operations",
            "permguard_authority_assertions",
            "permguard_authority_certificates",
        ],
        refreshed: &["permguard_authority_lists", "permguard_authority_marks"],
        left_out: &[],
        in_part: &[],
    },
    published: Some(published),
};

/// The revision of the Identity Sources' document last published in the space `plane`, which
/// neither opens nor lays out its store.
fn published(
    connected: &Connected,
    plane: permguard_host_core::ids::PlaneId,
) -> Result<permguard_host::spaces::Floors> {
    use permguard_authority_plane::authority;
    let table = permguard_authority_plane::state::postgres::PostgresTable::new(
        connected.database.clone(),
        plane,
        authority::PUBLISHED_STORE,
    );
    let last = authority::last_published(&table)?;
    let mut floors = permguard_host::spaces::Floors::default();
    floors.raise(authority::PUBLISHED_DOCUMENT.name, last);
    Ok(floors)
}

/// The Authority Plane's state, each store opened for its space by its plane id.
fn stores(connected: &Connected, outage: &Outage) -> Result<Stores> {
    let database = connected.database.clone();
    let connected = connected.clone();
    Ok(Stores::of_the_planes(vec![Arc::new(
        permguard_authority_plane::plane::AuthorityStores {
            space: Box::new(move |plane| open_space(&connected, plane)),
            database,
            outage: outage.clone(),
        },
    )]))
}

/// The stores of the Authority Plane's space `plane` in `connected`, each keyed by its plane id,
/// served only at this build's layout ([`serve_layout`]), its revision rows made where it has
/// none yet.
fn open_space(
    connected: &Connected,
    plane: permguard_host_core::ids::PlaneId,
) -> std::result::Result<
    permguard_authority_plane::plane::SpaceStores,
    permguard_authority_plane::layout::Unserved,
> {
    use permguard_authority_plane::layout::{self, Unserved};
    use permguard_authority_plane::state::postgres::{PostgresTable, open_space as make_revisions};
    use permguard_authority_plane::{authority, identities, identity_sources, revocations};
    use permguard_authority_plane::{successions, tokens};

    serve_layout(connected, plane, permguard_core::time::unix_now())?;
    let database = &connected.database;
    make_revisions(database, &plane).map_err(|error| Unserved::Unavailable(error.to_string()))?;
    Ok(permguard_authority_plane::plane::SpaceStores {
        tokens: Arc::new(tokens::postgres::PostgresTokens::new(
            database.clone(),
            plane,
        )),
        marks: Arc::new(tokens::postgres::PostgresMarks::new(
            database.clone(),
            plane,
        )),
        identities: Arc::new(
            PostgresTable::of_tenants(
                database.clone(),
                plane,
                identities::STORE,
                layout::tables::IDENTITIES,
            )
            .map_err(|error| Unserved::Unavailable(error.to_string()))?,
        ),
        moves: Arc::new(PostgresTable::new(
            database.clone(),
            plane,
            identities::MOVES,
        )),
        identity_sources: Arc::new(
            PostgresTable::of_tenants(
                database.clone(),
                plane,
                identity_sources::STORE,
                layout::tables::IDENTITY_SOURCES,
            )
            .map_err(|error| Unserved::Unavailable(error.to_string()))?,
        ),
        published: Arc::new(PostgresTable::new(
            database.clone(),
            plane,
            authority::PUBLISHED_STORE,
        )),
        plans: Arc::new(PostgresTable::new(
            database.clone(),
            plane,
            authority::PLANS_STORE,
        )),
        revocations: Arc::new(PostgresTable::new(
            database.clone(),
            plane,
            revocations::STORE,
        )),
        successions: Arc::new(PostgresTable::new(
            database.clone(),
            plane,
            successions::STORE,
        )),
    })
}

/// The key of the Authority Plane's layout manifest in the bucket: below the Host's own prefix,
/// as `host/layout/authority/MANIFEST` is below a volume's `host/` (`req1-iam-community.md`
/// Files on the volume).
pub fn manifest_key() -> String {
    format!(
        "{}/{}/{}/{}",
        permguard_host_core::ids::PlaneId::HOST,
        permguard_host_core::storage::layout::LAYOUT,
        permguard_authority_plane::layout::SUBSYSTEM,
        permguard_host_core::storage::layout::MANIFEST
    )
}

/// Serves the Authority Plane's store of the space `plane` only at this build's layout (SEC-055):
/// the manifest is read before anything else of it; a store that holds nothing is laid out, the
/// manifest written first; a manifest of another version, or a store holding anything without
/// one, is refused. A database whose `0001` another release set up was refused before, when the
/// backend opened (`permguard-database`, `Changed`).
pub fn serve_layout(
    connected: &Connected,
    plane: permguard_host_core::ids::PlaneId,
    now: u64,
) -> std::result::Result<(), permguard_authority_plane::layout::Unserved> {
    use permguard_authority_plane::layout::{self, Unserved};
    use permguard_host_core::storage::layout::{LayoutManifest, MAX_RECORD_BYTES};

    let unavailable = |error: &dyn std::fmt::Display| Unserved::Unavailable(error.to_string());
    let key = manifest_key();
    let read = || -> std::result::Result<Option<u16>, Unserved> {
        connected
            .bucket
            .get(&key, MAX_RECORD_BYTES)
            .map_err(|error| unavailable(&error))?
            .map(|bytes| {
                LayoutManifest::decode(&bytes)
                    .map(|manifest| manifest.version)
                    .map_err(|error| unavailable(&format!("{key} does not read: {error}")))
            })
            .transpose()
    };
    let manifest = read()?;
    // What the Authority Plane keeps of the space: a row of any store's revision raised, or a list
    // of its tokens.
    let holds_anything = || -> std::result::Result<bool, Unserved> {
        connected
            .database
            .write(|unit| {
                Ok(unit
                    .query_one(
                        "SELECT EXISTS (SELECT 1 FROM permguard_authority_revisions
                                        WHERE plane_id = $1 AND revision > 0)
                             OR EXISTS (SELECT 1 FROM permguard_authority_lists
                                        WHERE plane_id = $1)",
                        &[&plane.as_bytes().as_slice()],
                    )?
                    .get::<_, bool>(0))
            })
            .map_err(|error| unavailable(&error))
    };
    let holds = match manifest {
        Some(_) => true,
        None => holds_anything()?,
    };
    if layout::judge(manifest, holds)? == layout::Judged::Served {
        return Ok(());
    }
    let declared = LayoutManifest {
        subsystem: layout::SUBSYSTEM.to_owned(),
        version: layout::VERSION,
        declared_at: now,
    };
    let bytes = declared.encode().map_err(|error| unavailable(&error))?;
    match connected.bucket.put_new(&key, &bytes) {
        Ok(Put::Written) => Ok(()),
        // Another instance laid it out first: what it wrote is judged as any manifest.
        Ok(Put::Exists) => layout::judge(read()?, true).map(|_| ()),
        Err(error) => Err(unavailable(&error)),
    }
}
