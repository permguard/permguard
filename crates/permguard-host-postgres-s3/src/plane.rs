// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Plane adds to the backend of its Host.

use std::any::Any;
use std::sync::Arc;

use anyhow::Result;

use permguard_core::identifier::Kind;
use permguard_database::schema::Schema;
use permguard_host::backend::Outage;

use crate::Connected;
use crate::import::{Import, Imported};

/// Stores a Plane keeps on the backend, found by their type where the Plane asks for them
/// (`permguard_host::backend::Shared::handles`).
pub type Handle = Arc<dyn Any + Send + Sync>;

/// A Plane kept on the backend: its tables, its stores and what an import and a backup must know
/// of it. A constant of the Plane's own adapter package.
pub struct Plane {
    /// The kind of the spaces it keeps; `None` for a Plane that runs in no space.
    pub kind: Option<Kind>,
    /// Its tables, in the deployment's schema beside the Host's.
    pub schema: Schema,
    /// Its stores over the connection, reading the outage the Host's running check holds.
    pub stores: fn(&Connected, &Outage) -> Vec<Handle>,
    /// Carries its state from a volume; `None` for a Plane an import carries nothing of, which it
    /// says for a volume that keeps a space of it.
    pub import: Option<fn(&Import<'_>, &mut Imported) -> Result<()>>,
    /// Its tables a backup's barrier does not pause.
    pub unpaused: Unpaused,
}

/// The tables a writer writes while a backup's barrier holds every mutation: what a snapshot
/// taken inside the barrier may hold otherwise than its manifest, and still be consistent.
#[derive(Debug, Clone, Copy)]
pub struct Unpaused {
    /// The tables such a writer adds rows to past the prepare: a row of theirs the inventory does
    /// not bind is information, never a difference.
    pub started: &'static [&'static str],
    /// The tables whose rows such a writer replaces with a later value, never another state.
    pub refreshed: &'static [&'static str],
}

impl Unpaused {
    /// None declared: a row of the Plane that changed past the prepare is a difference.
    pub const NONE: Self = Self {
        started: &[],
        refreshed: &[],
    };
}

/// The owners of the tables a process serving `planes` reads, the Host first and each Plane in its
/// order (`1-architecture/8` The schema, by owner): what a start checks, and what
/// `permguard database` reports and brings to this build's.
pub fn owners(planes: &[Plane]) -> Vec<Schema> {
    std::iter::once(permguard_host_postgres::SCHEMA)
        .chain(planes.iter().map(|plane| plane.schema))
        .collect()
}
