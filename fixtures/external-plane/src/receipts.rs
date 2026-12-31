// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Plane keeps of its own: how many receipts it issued, on the Host's volume, or in a
//! table of the Plane's on the shared backend ([`crate::table`]).
//!
//! The Host calls `PlaneModule::open` once it holds its storage, and keeps what is answered without
//! knowing what it is; the Plane's routes read it back with `PlaneContext::state`. The Plane runs
//! in no space of its own, so on a volume its directory is in the Host's, where a backup takes it.

use std::sync::{Mutex, PoisonError};

use anyhow::Context as _;
use permguard_host::composition::Opening;
use permguard_host_core::storage::Dir;
use permguard_host_core::storage::format::VIEW;
use permguard_host_core::storage::write::{read_view, replace_view};

/// The view that holds the count, eight bytes, big-endian.
const ISSUED: &str = "ISSUED";

/// The receipts the Plane issued, counted across restarts.
pub struct Receipts(Kept);

/// Where the count is kept.
enum Kept {
    /// A view of the Plane's directory on the volume.
    Volume { dir: Dir, issued: Mutex<u64> },
    /// The Plane's table.
    #[cfg(feature = "postgresql-s3")]
    Table(std::sync::Arc<crate::table::Issued>),
}

impl Receipts {
    /// Opens the count where the Host keeps its state. On the shared backend it is the Plane's own
    /// table, which a build has with the feature `postgresql-s3`.
    pub fn open(opening: &Opening<'_>) -> anyhow::Result<Self> {
        #[cfg(feature = "postgresql-s3")]
        if let permguard_host::composition::Backend::Shared(shared) = opening.backend {
            return shared
                .handle::<crate::table::Issued>()
                .map(|table| Self(Kept::Table(table)))
                .context("the backend of this Host was composed without the fixture's table");
        }

        let data = opening
            .data()
            .context("this build of the fixture keeps its receipts on a volume alone")?;
        let dir = Dir::create_root(&data)?;
        let issued = match read_view(&dir, ISSUED, VIEW)? {
            None => 0,
            Some(held) => {
                u64::from_be_bytes(<[u8; 8]>::try_from(held.as_slice()).with_context(|| {
                    format!("{} is not a count", dir.child_path(ISSUED).display())
                })?)
            }
        };

        Ok(Self(Kept::Volume {
            dir,
            issued: Mutex::new(issued),
        }))
    }

    /// How many were issued. It may ask the database: a route calls it on a blocking thread.
    pub fn issued(&self) -> anyhow::Result<u64> {
        match &self.0 {
            Kept::Volume { issued, .. } => {
                Ok(*issued.lock().unwrap_or_else(PoisonError::into_inner))
            }
            #[cfg(feature = "postgresql-s3")]
            Kept::Table(table) => table.issued(),
        }
    }

    /// Counts one more, durable once this answers. It writes to the disk or to the database: a
    /// route calls it on a blocking thread.
    pub fn note(&self) -> anyhow::Result<u64> {
        match &self.0 {
            Kept::Volume { dir, issued } => {
                let mut issued = issued.lock().unwrap_or_else(PoisonError::into_inner);
                let next = issued.saturating_add(1);
                replace_view(dir, ISSUED, VIEW, &next.to_be_bytes())?;
                *issued = next;
                Ok(next)
            }
            #[cfg(feature = "postgresql-s3")]
            Kept::Table(table) => table.note(),
        }
    }
}
