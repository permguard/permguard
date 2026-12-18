// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Where a Host's rings are kept on a volume (WP-3.1): the Host's own `host.operations` set below
//! `host/keys/<set>`, laid out under the WP-1.9 framework at its layout version, and each space's
//! sets below `spaces/<plane_id>/keys/<set>`, made where they are kept with no layout to declare.
//!
//! A first setup reads no ring of before (`req1-iam-community.md` A structural change): the
//! version is declared where the ring is made, and a volume holding another version is refused at
//! start, as every layout this build does not read is.

use std::sync::Arc;

use crate::storage::migrate::{Layout, Reads};
use crate::storage::volume::Volume;
use crate::storage::{Result, StorageError};
use crate::time::TimeGuard;

use super::registry::{Home, OpenError, Stores};

/// The layout version of `host/keys/<set>`.
pub const LAYOUT_VERSION: u16 = 2;

/// The layout subsystem of `ring`: `keys-<ring>`, its dots as hyphens.
pub fn subsystem(ring: &str) -> String {
    format!("keys-{}", ring.replace('.', "-"))
}

/// The layouts a Host's rings are laid out under, each at the one version this build reads: only
/// the Host's own operations ring has one, a Plane's space laying its key sets out in it at once.
pub fn layouts() -> Vec<(&'static str, Reads)> {
    vec![("keys-host-operations", Reads::only(LAYOUT_VERSION))]
}

/// Where `ring` lives, relative to the volume root.
pub fn target(ring: &str) -> String {
    super::ring::files::relative(ring)
}

/// Declares the layout of `ring` the first time it is opened.
fn lay_out(volume: &Volume, ring: &str, now: u64) -> Result<()> {
    let layout = Layout::open(volume, &subsystem(ring))?;
    if layout.manifest()?.is_none() {
        layout.declare(LAYOUT_VERSION, &target(ring), now)?;
    }
    Ok(())
}

/// The rings of a volume: the home of the file backend.
pub struct VolumeHome<'a> {
    pub volume: &'a Volume,
    pub time: Arc<TimeGuard>,
}

impl Home for VolumeHome<'_> {
    fn stores(&self, ring: &'static str) -> std::result::Result<Stores, OpenError> {
        // A Plane's space keeps its sets where they are made, with no layout to declare.
        if super::ring::space_of(ring).is_none() {
            lay_out(self.volume, ring, self.time.now_secs())
                .map_err(|error: StorageError| OpenError::Layout(Box::new(error)))?;
        }
        // A ring whose journal does not read is the ring's refusal, as before it was opened
        // through a store.
        super::ring::files::stores(self.volume, ring)
            .map_err(|error| OpenError::Ring(super::ring::RingError::from(error)))
    }
}
