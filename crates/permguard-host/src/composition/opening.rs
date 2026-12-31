// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Plane opens of its own when its Host starts: once for each space it runs in, after the
//! Host opened the storage, its identity and its rings, and before any Plane registers.
//!
//! The Host calls it and keeps what it answers; it never knows what the state is. A Plane reads its
//! own back with `PlaneContext::state`, by the type it opened it as.

use std::any::Any;
use std::sync::Arc;

use permguard_core::Config;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::volume::Volume;

use crate::backend::Shared;
use crate::spaces::Space;

/// Where a Host keeps its state: what a Plane opens its own stores over.
#[derive(Clone, Copy)]
pub enum Backend<'a> {
    /// The volume this process claimed.
    Volume(&'a Volume),
    /// The shared backend, with the stores its adapters made, each found by its type
    /// ([`Shared::handle`]).
    Shared(&'a Shared),
}

/// What a Plane is given to open what it keeps, once for each space it runs in.
pub struct Opening<'a> {
    /// The Plane that opens, by its id.
    pub plane: &'static str,
    /// The Plane's configuration: the process's, its section the space's own entry.
    pub config: &'a Config,
    /// The space it opens for; `None` for a Plane that runs in none.
    pub space: Option<&'a Space>,
    pub backend: Backend<'a>,
}

impl Opening<'_> {
    /// Where the Plane keeps its data on the volume; `None` on a shared backend. It is
    /// `spaces/<plane_id>/data` of its space, and for a Plane that runs in none a directory of its
    /// own in the data of the Host's, `spaces/<nil>/data/<plane>`: a backup takes it either way.
    pub fn data(&self) -> Option<std::path::PathBuf> {
        let Backend::Volume(volume) = self.backend else {
            return None;
        };
        Some(match self.space {
            Some(space) => volume
                .root()
                .join(space.directory())
                .join(crate::spaces::DATA),
            None => volume
                .root()
                .join(crate::spaces::DIRECTORY)
                .join(PlaneId::HOST.to_string())
                .join(crate::spaces::DATA)
                .join(self.plane),
        })
    }
}

/// What a Plane opened: the Host holds it until it stops.
#[derive(Default)]
pub struct Opened {
    /// The Plane's own stores, handed back to its routes and its background work alone.
    pub state: Option<Arc<dyn Any + Send + Sync>>,
}

impl Opened {
    /// A Plane that keeps `state`.
    pub fn with_state<T: Any + Send + Sync>(state: T) -> Self {
        Self {
            state: Some(Arc::new(state)),
        }
    }
}

/// What opens a Plane's own state. An error stops the start, naming the Plane.
pub type Open = Arc<dyn Fn(&Opening<'_>) -> anyhow::Result<Opened> + Send + Sync>;
