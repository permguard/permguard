// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What an owner of tables adds to the backend of its Host.

use std::any::Any;
use std::sync::Arc;

use anyhow::Result;

use permguard_core::identifier::Kind;
use permguard_database::schema::Schema;
use permguard_host::backend::Outage;

use crate::Connected;
use crate::import::{Import, Imported};

/// Stores an owner keeps on the backend, found by their type where they are asked for
/// (`permguard_host::backend::Shared::handles`).
pub type Handle = Arc<dyn Any + Send + Sync>;

/// What keeps tables on the backend beside the Host: its tables, its stores and what an import and a
/// backup must know of it. A constant of the owner's own adapter package.
#[derive(Clone, Copy)]
pub struct Owner {
    /// Whose they are.
    pub of: OwnerOf,
    /// Its tables, in the deployment's schema beside the Host's.
    pub schema: Schema,
    /// Its stores over the connection, reading the outage the Host's running check holds.
    pub stores: fn(&Connected, &Outage) -> Vec<Handle>,
    /// Carries its state from a volume; `None` for an owner an import carries nothing of, which it
    /// says for a volume that keeps a space of its Plane.
    pub import: Option<fn(&Import<'_>, &mut Imported) -> Result<()>>,
    /// Its tables a backup's barrier does not pause.
    pub unpaused: Unpaused,
}

/// Whose an owner's tables are.
#[derive(Debug, Clone, Copy)]
pub enum OwnerOf {
    /// A Plane's. Its scope is the Plane's id.
    Plane {
        /// The kind of the spaces it keeps; `None` for a Plane that runs in no space.
        kind: Option<Kind>,
    },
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
    /// None declared: a row of the owner's that changed past the prepare is a difference.
    pub const NONE: Self = Self {
        started: &[],
        refreshed: &[],
    };
}

/// The schemas of the Host and of `owners`, the Host first and each owner in its order (`1-architecture/8` The schema, by owner): what a start checks, and what
/// `permguard database` reports and brings to this build's.
pub fn schemas(owners: &[Owner]) -> Vec<Schema> {
    std::iter::once(permguard_host_postgres::SCHEMA)
        .chain(owners.iter().map(|owner| owner.schema))
        .collect()
}
