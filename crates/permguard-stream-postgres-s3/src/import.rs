// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What an import carries of a volume's streams, the runs of every consumer, and what it says of them
//! when it carries none.

use anyhow::{Context, Result};

use permguard_host::spaces::{DIRECTORY, SpaceStore as _, VolumeSpaces};
use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::Dir;
use permguard_host_core::storage::journal::DEFAULT_SEGMENT_BYTES;
use permguard_host_core::storage::volume::Volume;
use permguard_host_postgres_s3::Connected;
use permguard_host_postgres_s3::import::{Import, Imported, existing, said};
use permguard_stream::engine::consumer::export;
use permguard_stream::engine::consumer::store::FileRuns;
use permguard_stream::engine::{Place, STREAMS};

use crate::runs::PostgresRuns;

/// Every stream consumer's runs, below `spaces/<plane_id>/streams/<type>/<version>/consumer` of
/// each space the Host's registry holds, and below `spaces/<nil>/streams/<plane>/` for a Plane that
/// runs in none, each under its space's plane id and the name the backend keeps its consumer's runs
/// under. A producer is the Data Plane's, and stays on files (decision X103).
pub(crate) fn stores(import: &Import<'_>, imported: &mut Imported) -> Result<()> {
    let (volume, connected) = (import.volume, import.connected);
    let spaces = VolumeSpaces::new(volume)
        .load()
        .map_err(anyhow::Error::msg)
        .context("reading the space registry")?
        .unwrap_or_default();
    let mut consumers = 0;
    for space in spaces.iter() {
        let directory = volume.root().join(space.directory());
        if !directory.is_dir() {
            continue;
        }
        if let Some(streams) = existing(&Dir::open(&directory)?, STREAMS)? {
            consumers += consumers_of(volume, connected, &streams, Place::Space(space.plane_id()))?;
        }
    }
    let of_no_space = volume
        .root()
        .join(DIRECTORY)
        .join(PlaneId::HOST.to_string());
    if of_no_space.is_dir()
        && let Some(streams) = existing(&Dir::open(&of_no_space)?, STREAMS)?
    {
        for plane in streams.subdirs()? {
            let kept = streams.subdir(&plane, false)?;
            consumers += consumers_of(volume, connected, &kept, Place::Host(&plane))?;
        }
    }
    imported.carried("stream consumers", consumers);
    Ok(())
}

/// Says, for an import that serves no Plane that needs the streams, each Plane that runs in no space
/// and whose received streams stay in the Host's. Those of a space are said with the space.
pub(crate) fn left(volume: &Volume, imported: &mut Imported) -> Result<()> {
    let of_no_space = volume
        .root()
        .join(DIRECTORY)
        .join(PlaneId::HOST.to_string());
    if !of_no_space.is_dir() {
        return Ok(());
    }
    let Some(streams) = existing(&Dir::open(&of_no_space)?, STREAMS)? else {
        return Ok(());
    };
    for plane in streams.subdirs()? {
        if receives(&streams.subdir(&plane, false)?)? {
            imported.leaves(
                None,
                format!(
                    "the streams the `{plane}` Plane received, kept in the Host's space, are not \
                     carried: no Plane this configuration serves needs streams on the backend"
                ),
            );
        }
    }
    Ok(())
}

/// Whether any stream below `streams`, `<type>/<version>`, has a consumer.
fn receives(streams: &Dir) -> Result<bool> {
    for stream_type in streams.subdirs()? {
        let type_dir = streams.subdir(&stream_type, false)?;
        for version in type_dir.subdirs()? {
            if existing(&type_dir.subdir(&version, false)?, CONSUMER)?.is_some() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Imports the runs of every consumer below `streams`, `<type>/<version>/consumer`, whose streams
/// live in `place`; answers how many there were.
fn consumers_of(
    volume: &Volume,
    connected: &Connected,
    streams: &Dir,
    place: Place<'_>,
) -> Result<usize> {
    let mut consumers = 0;
    for stream_type in streams.subdirs()? {
        let type_dir = streams.subdir(&stream_type, false)?;
        for version in type_dir.subdirs()? {
            let Some(consumer) = existing(&type_dir.subdir(&version, false)?, CONSUMER)? else {
                continue;
            };
            let files = FileRuns::new(consumer, volume.generation(), DEFAULT_SEGMENT_BYTES);
            let name = place.name_of(&stream_type, &version);
            PostgresRuns::new(
                connected.database.clone(),
                connected.bucket.clone(),
                place.plane_id(),
                &name,
            )
            .import(&export(&files).map_err(said)?)
            .map_err(said)
            .with_context(|| format!("importing the runs of the consumer `{name}` of {place}"))?;
            consumers += 1;
        }
    }
    Ok(consumers)
}

/// The role directory of a stream's consumer, below its version.
const CONSUMER: &str = "consumer";
