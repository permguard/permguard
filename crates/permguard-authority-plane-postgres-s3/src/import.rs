// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's state carried from a stopped volume.

use anyhow::{Context, Result};

use permguard_host_core::storage::Dir;
use permguard_host_postgres_s3::import::{Import, Imported, said};
use permguard_postgres as pg;

use crate::serve_layout;

/// The Authority Plane's identities, tokens, the certificates they were given on, marks and
/// Identity Sources, from its directory of
/// the volume, which is read only at this build's layout: the backend is laid out first, its
/// manifest written before any store (SEC-055). An offline mark stays where it is: a file of the
/// instance, beside its configuration (decision X105).
pub(crate) fn stores(import: &Import<'_>, imported: &mut Imported) -> Result<()> {
    use permguard_authority_plane::marks::MarkStore as _;

    let Import {
        volume, connected, ..
    } = *import;
    let database = &connected.database;

    let directory = permguard_host::spaces::state_at(
        volume.root(),
        permguard_core::identifier::Kind::AuthorityPlane,
    )
    .map_err(anyhow::Error::msg)?
    .unwrap_or_default();
    if !directory.is_dir() {
        imported.carried("identities", 0);
        imported.carried("tokens", 0);
        imported.carried("identity sources", 0);
        return Ok(());
    }
    // The space the volume's registry gives the Authority Plane: its stores are kept under its
    // plane id here as under `spaces/<plane_id>/` there.
    let space = {
        use permguard_host::spaces::SpaceStore as _;
        permguard_host::spaces::VolumeSpaces::new(volume)
            .load()
            .map_err(anyhow::Error::msg)
            .context("reading the space registry")?
            .and_then(|spaces| {
                spaces
                    .iter()
                    .find(|space| space.kind() == permguard_core::identifier::Kind::AuthorityPlane)
                    .map(permguard_host::spaces::Space::plane_id)
            })
            .context(
                "the volume keeps an Authority Plane's state and its registry no space of it",
            )?
    };
    // A volume of another layout is never read, here as at a start.
    let layout = permguard_host_core::storage::layout::Layout::open(
        volume,
        permguard_authority_plane::layout::SUBSYSTEM,
    )?;
    let manifest = layout.manifest()?.map(|manifest| manifest.version);
    permguard_authority_plane::layout::judge(manifest, true)?;
    serve_layout(connected, space, permguard_core::time::unix_now())?;
    permguard_authority_plane::state::postgres::open_space(database, &space)
        .context("making the revision rows of the Authority Plane's space")?;
    let dir = Dir::open(&directory)?;
    let options = volume.journal_options(permguard_host_core::storage::journal::Options::default());
    let (tokens, _) = permguard_authority_plane::tokens::files::FileTokens::open(&dir, options)
        .map_err(said)
        .context("opening the tokens")?;
    let tokens = tokens.export();
    permguard_authority_plane::tokens::postgres::PostgresTokens::new(database.clone(), space)
        .import(&tokens)
        .map_err(said)
        .context("importing the tokens")?;
    imported.carried("tokens", tokens.tokens.len());
    imported.carried("certificates given a token", tokens.certificates.len());
    let marks = permguard_authority_plane::marks::files::FileMarks::new(dir).held();
    permguard_authority_plane::tokens::postgres::PostgresMarks::new(database.clone(), space)
        .keep(&marks)
        .map_err(said)
        .context("importing the status lists' marks")?;
    imported.carried("status list marks", marks.len());
    let dir = Dir::open(&directory)?;
    table::<permguard_authority_plane::identities::Identity>(
        &dir,
        options,
        database,
        space,
        Names {
            directory: permguard_authority_plane::identities::STORE,
            store: permguard_authority_plane::identities::STORE,
            tenants_table: Some(permguard_authority_plane::layout::tables::IDENTITIES),
        },
        ("identities", imported),
    )?;
    table::<permguard_authority_plane::identity_sources::IdentitySource>(
        &dir,
        options,
        database,
        space,
        Names {
            directory: permguard_authority_plane::identity_sources::STORE,
            store: permguard_authority_plane::identity_sources::STORE,
            tenants_table: Some(permguard_authority_plane::layout::tables::IDENTITY_SOURCES),
        },
        ("identity sources", imported),
    )?;
    table::<permguard_authority_plane::identities::Move>(
        &dir,
        options,
        database,
        space,
        Names {
            directory: permguard_authority_plane::identities::MOVES_DIRECTORY,
            store: permguard_authority_plane::identities::MOVES,
            tenants_table: None,
        },
        ("moves", imported),
    )?;
    table::<permguard_authority_plane::successions::Held>(
        &dir,
        options,
        database,
        space,
        Names {
            directory: permguard_authority_plane::successions::DIRECTORY,
            store: permguard_authority_plane::successions::STORE,
            tenants_table: None,
        },
        ("successions", imported),
    )?;
    table::<permguard_authority_plane::revocations::Revoked>(
        &dir,
        options,
        database,
        space,
        Names {
            directory: permguard_authority_plane::revocations::DIRECTORY,
            store: permguard_authority_plane::revocations::STORE,
            tenants_table: None,
        },
        ("revocations", imported),
    )?;
    Ok(())
}

/// Where one table of the Authority Plane's state is kept, on the volume and in the space.
struct Names {
    /// Its directory of the volume.
    directory: &'static str,
    /// Its store of the space.
    store: &'static str,
    /// Its table of `0001`, for a table of the tenants' data; none for the space's own state.
    tenants_table: Option<&'static str>,
}

/// One table of the Authority Plane's state, from its directory of the volume into its store of
/// the space `space`, counted as `counted.0`.
fn table<T: permguard_authority_plane::state::Item>(
    dir: &Dir,
    options: permguard_host_core::storage::journal::Options,
    database: &pg::Database,
    space: permguard_host_core::ids::PlaneId,
    names: Names,
    counted: (&'static str, &mut Imported),
) -> Result<()> {
    use permguard_authority_plane::state::files::FileTable;
    use permguard_authority_plane::state::postgres::PostgresTable;

    let opened = match names.tenants_table {
        Some(_) => FileTable::<T>::of_tenants(dir, names.directory, options),
        None => FileTable::<T>::open(dir, names.directory, options),
    };
    let (held, _) = opened
        .map_err(said)
        .with_context(|| format!("opening the {}", counted.0))?;
    let held = held.export();
    let target = match names.tenants_table {
        Some(rows) => PostgresTable::<T>::of_tenants(database.clone(), space, names.store, rows)
            .map_err(said)?,
        None => PostgresTable::<T>::new(database.clone(), space, names.store),
    };
    target
        .import(&held)
        .map_err(said)
        .with_context(|| format!("importing the {}", counted.0))?;
    counted.1.carried(counted.0, held.items.len());
    Ok(())
}
