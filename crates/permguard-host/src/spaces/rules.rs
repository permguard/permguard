// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Plane declares of its space for the backup, the restore and the removal of a space, which
//! the Host does as a whole and which know no Plane.
//!
//! | Rule                                     | Read by                                                 |
//! | ---------------------------------------- | ------------------------------------------------------- |
//! | what its tenants' stores issue meanwhile | the backup's inventory, and its verification            |
//! | what it signs again                      | the backup's verification                               |
//! | what it writes while a backup is taken   | the backup's verification                               |
//! | whether it awaits `restore reconcile`    | the restore for disaster recovery                       |
//! | the layouts it lays out                  | the start, and the removal of the space                 |
//! | the documents it publishes to Hosts      | the removal of the space, a restore, and the next start |
//!
//! A rule holds in the spaces of its Plane alone: one Plane's never excuses a difference in
//! another's. A space whose Plane declares nothing, or whose Plane this process does not know, is
//! held to the strict reading: every store of a tenant bound exactly, every view the same.

use std::collections::BTreeMap;
use std::path::Path;

use permguard_core::identifier::Kind;
use permguard_host_core::ids::PlaneId;

use super::{Space, Spaces};

/// A Plane's part in a backup and in a restore, in the space it runs in.
#[derive(Debug, Clone, Copy, Default)]
pub struct StorageRules {
    /// The stores of a tenant it writes outside the mutation transaction, so the backup's barrier
    /// does not hold them: directories below `data/tenants/<tenant>/`, each ending with `/`.
    pub issued_outside_the_barrier_in_a_tenant: &'static [&'static str],
    /// The views it signs again on a cadence for the same state, by their path below the space: one
    /// that changed since the inventory is information, never a difference.
    pub signed_again: &'static [&'static str],
    /// What is written in the space outside the mutation transaction while a backup's barrier
    /// holds, each stated by what writes it.
    pub meanwhile: &'static [Meanwhile],
    /// Whether a restore for disaster recovery leaves its space awaiting `restore reconcile`.
    pub awaits_reconcile: bool,
    /// The layouts its spaces are laid out under on a volume, `host/layout/<subsystem>/MANIFEST`,
    /// each at the one version this build reads: one for every space of the Plane, so it goes with
    /// the last of them.
    pub layouts: &'static [(&'static str, u16)],
    /// The documents it publishes to other Hosts under a number each of them keeps, refusing a
    /// lower one: a space added after one was removed publishes above it ([`super::Floors`]).
    pub documents: &'static [Document],
}

/// A document a Plane publishes to other Hosts under a number that only rises.
#[derive(Debug, Clone, Copy)]
pub struct Document {
    /// The name its number is kept under, beside the kinds of the key sets.
    pub name: &'static str,
    /// The number it was last published at, 0 for never, as the space's `data/` on a volume holds
    /// it, which is there. Reads only.
    pub last: fn(&Path) -> Result<u64, String>,
}

/// Files of a space a writer outside the mutation transaction goes on writing while a backup's
/// barrier holds. One of them the manifest binds and the snapshot does not hold is a difference,
/// whatever this says.
#[derive(Debug, Clone, Copy)]
pub struct Meanwhile {
    /// The directory they are in, below the space, ending with `/`.
    pub below: &'static str,
    /// What the file the snapshot holds is: `None` for one that is not such a file, or that does not
    /// read as what its name says, which is a difference.
    pub told: fn(&Written<'_>) -> Option<Told>,
}

/// A file of a snapshot that the manifest binds otherwise, or does not bind.
#[derive(Debug, Clone, Copy)]
pub struct Written<'a> {
    /// Its path below the rule's directory.
    pub path: &'a str,
    /// Where it is.
    pub at: &'a Path,
    /// When the backup was prepared, seconds since the epoch.
    pub since: u64,
}

/// What the verification of a backup tells of a file written past its prepare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told {
    /// It is new, and never written again. One the manifest binds otherwise is a difference.
    Started,
    /// It is new, or replaces an earlier state of itself.
    Refreshed,
}

/// The rules of the Planes a process knows, by the kind of their spaces: those a server composes,
/// or those the CLI links for its offline commands.
#[derive(Debug, Clone, Default)]
pub struct PlaneRules(BTreeMap<Kind, StorageRules>);

impl PlaneRules {
    /// These and `rules`, those of the Plane whose spaces are of `kind`.
    #[must_use]
    pub fn with(mut self, kind: Kind, rules: StorageRules) -> Self {
        self.0.insert(kind, rules);
        self
    }

    /// The rules of `space`: the strict ones when its Plane declares none.
    pub fn of(&self, space: &Space) -> StorageRules {
        self.0.get(&space.kind()).copied().unwrap_or_default()
    }

    /// The rules of each space the registry of the volume at `root` holds.
    pub fn at(&self, root: &Path) -> Result<SpaceRules, String> {
        Ok(self.of_spaces(&super::registry_at(root)?.unwrap_or_default()))
    }

    /// Every layout the Planes known here lay out, by subsystem.
    pub fn layouts(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0
            .values()
            .flat_map(|rules| rules.layouts.iter().map(|(subsystem, _)| *subsystem))
    }

    /// The name of every document the Planes known here publish to other Hosts.
    pub fn documents(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0
            .values()
            .flat_map(|rules| rules.documents.iter().map(|document| document.name))
    }

    /// The layouts `space` is laid out under that no space of `left` is.
    pub(super) fn layouts_left_by(&self, space: &Space, left: &Spaces) -> Vec<&'static str> {
        let used = |subsystem: &str| {
            left.iter().any(|other| {
                self.of(other)
                    .layouts
                    .iter()
                    .any(|(known, _)| *known == subsystem)
            })
        };
        self.of(space)
            .layouts
            .iter()
            .map(|(subsystem, _)| *subsystem)
            .filter(|subsystem| !used(subsystem))
            .collect()
    }

    fn of_spaces(&self, spaces: &Spaces) -> SpaceRules {
        SpaceRules(
            spaces
                .iter()
                .map(|space| (space.plane_id(), self.of(space)))
                .collect(),
        )
    }
}

/// The rules of the spaces of one volume. The default holds none, so every space to the strict
/// reading.
#[derive(Debug, Clone, Default)]
pub struct SpaceRules(BTreeMap<PlaneId, StorageRules>);

impl SpaceRules {
    /// The rules of the space whose directory is named `plane_id`.
    pub(crate) fn of(&self, plane_id: &str) -> StorageRules {
        PlaneId::parse(plane_id)
            .and_then(|plane_id| self.0.get(&plane_id))
            .copied()
            .unwrap_or_default()
    }
}

/// The rules the tests of the Host read, those of no Plane but shaped as one's.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use super::{Kind, PlaneRules, StorageRules};

    /// A Plane of `kind` that keeps `tokens/` in its tenants outside the barrier, signs
    /// `data/lists/signed.json` again, awaits a reconcile and is laid out under `notes`.
    pub fn issuing(kind: Kind) -> PlaneRules {
        PlaneRules::default().with(
            kind,
            StorageRules {
                issued_outside_the_barrier_in_a_tenant: &["tokens/"],
                signed_again: &["data/lists/signed.json"],
                meanwhile: &[],
                awaits_reconcile: true,
                layouts: &[("notes", 1)],
                documents: &[],
            },
        )
    }
}
