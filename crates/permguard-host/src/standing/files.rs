// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The entries a space keeps of its memberships on a volume, `spaces/<plane_id>/members/`, read and
//! never written here.

use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::volume::Volume;
use permguard_host_core::storage::{Dir, StorageError, format, sequence, write};
use permguard_objects::cbor::Value;

use crate::registration::store::MEMBERS;

/// The file that says the layout of a side.
pub const FORMAT: &str = "FORMAT";
/// The layout version `FORMAT` holds.
pub const LAYOUT_VERSION: u64 = 1;
/// The entries of a side, oldest first.
pub const JOURNAL: &str = "journal.cborseq";
/// The most bytes one entry takes.
pub const MAX_ENTRY_BYTES: usize = permguard_host_core::statement::MAX_RECORD_BYTES * 2;

/// The entries of the space `plane_id` on `volume`; none when it keeps no side. Nothing is laid out
/// or cut: an entry left half written was never answered for.
pub(super) fn entries(volume: &Volume, plane_id: PlaneId) -> Result<Vec<Value>, StorageError> {
    let mut side = Dir::open(volume.root())?;
    for part in [crate::spaces::DIRECTORY, &plane_id.to_string(), MEMBERS] {
        if !side.subdirs()?.iter().any(|held| held == part) {
            return Ok(Vec::new());
        }
        side = side.subdir(part, false)?;
    }
    match write::read_view(&side, FORMAT, format::VIEW)? {
        Some(version) if version != LAYOUT_VERSION.to_be_bytes() => {
            Err(StorageError::Corruption(format!(
                "{} is a layout this build does not read",
                side.child_path(FORMAT).display()
            )))
        }
        _ => Ok(sequence::read(&side, JOURNAL, MAX_ENTRY_BYTES)?.items),
    }
}

/// A side written with none of what runs the memberships (tests and `test-support` only).
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use super::*;

    /// Writes `entries` as the side of the space `plane_id` on the volume at `root`.
    pub fn keep(
        root: &std::path::Path,
        plane_id: PlaneId,
        entries: &[Vec<u8>],
    ) -> Result<(), String> {
        let side = Dir::open(root)
            .and_then(|dir| dir.subdir(crate::spaces::DIRECTORY, true))
            .and_then(|dir| dir.subdir(&plane_id.to_string(), true))
            .and_then(|dir| dir.subdir(MEMBERS, true))
            .map_err(|error| error.to_string())?;
        write::replace_view(&side, FORMAT, format::VIEW, &LAYOUT_VERSION.to_be_bytes())
            .map_err(|error| error.to_string())?;
        for entry in entries {
            sequence::append(&side, JOURNAL, entry).map_err(|error| error.to_string())?;
        }
        Ok(())
    }
}
