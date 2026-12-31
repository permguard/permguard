// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Plane keeps of its own: how many receipts it issued, on the Host's volume.
//!
//! The Host calls `PlaneModule::open` once it holds the volume, and keeps what is answered without
//! knowing what it is; the Plane's routes read it back with `PlaneContext::state`. The Plane runs
//! in no space of its own, so its directory is in the Host's, where a backup takes it.

use std::sync::{Mutex, PoisonError};

use anyhow::Context as _;
use permguard_host::composition::Opening;
use permguard_host_core::storage::format::VIEW;
use permguard_host_core::storage::write::{read_view, replace_view};
use permguard_host_core::storage::{Dir, StorageError};

/// The view that holds the count, eight bytes, big-endian.
const ISSUED: &str = "ISSUED";

/// The receipts the Plane issued, counted across restarts.
pub struct Receipts {
    dir: Dir,
    issued: Mutex<u64>,
}

impl Receipts {
    /// Opens the count in the Plane's data. A Host on the shared backend keeps none here.
    pub fn open(opening: &Opening<'_>) -> anyhow::Result<Self> {
        let data = opening
            .data()
            .context("the fixture keeps its receipts on a volume, and this Host runs on none")?;
        let dir = Dir::create_root(&data)?;
        let issued = match read_view(&dir, ISSUED, VIEW)? {
            None => 0,
            Some(held) => {
                u64::from_be_bytes(<[u8; 8]>::try_from(held.as_slice()).with_context(|| {
                    format!("{} is not a count", dir.child_path(ISSUED).display())
                })?)
            }
        };

        Ok(Self {
            dir,
            issued: Mutex::new(issued),
        })
    }

    /// How many were issued.
    pub fn issued(&self) -> u64 {
        *self.issued.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts one more, durable once this answers. It writes to the disk: a route calls it on a
    /// blocking thread.
    pub fn note(&self) -> Result<u64, StorageError> {
        let mut issued = self.issued.lock().unwrap_or_else(PoisonError::into_inner);
        let next = issued.saturating_add(1);
        replace_view(&self.dir, ISSUED, VIEW, &next.to_be_bytes())?;
        *issued = next;
        Ok(next)
    }
}
