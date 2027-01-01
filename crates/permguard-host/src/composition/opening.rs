// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Plane opens of its own when its Host starts: once for each space it runs in, after the
//! Host opened the storage, its identity and its rings, and before any Plane registers.
//!
//! The Host calls it and keeps what it answers; it never knows what the state is. A Plane reads its
//! own back with `PlaneContext::state`, by the type it opened it as.

use std::any::Any;
use std::sync::Arc;

use anyhow::Context as _;
use permguard_core::Config;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::volume::Volume;

use super::RingId;
use crate::backend::Shared;
use crate::identity::Identity;
use crate::keys::ring::Ring;
use crate::spaces::Space;
use crate::streams::{Retention, Served};
use crate::time::TimeGuard;

/// Where a Host keeps its state: what a Plane opens its own stores over.
#[derive(Clone, Copy)]
pub enum Backend<'a> {
    /// The volume this process claimed.
    Volume(&'a Volume),
    /// The shared backend, with the stores its adapters made, each found by its type: a Plane asks
    /// for its own with [`Shared::handle`], the Host and its parts for theirs with
    /// [`Shared::host_handle`].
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
    /// What its streams are opened over; `None` on a Host that keeps no operations ring, which
    /// signs no run and keeps no stream.
    pub streams: Option<StreamOpening<'a>>,
}

/// What a Plane's streams are opened over: the Host's own, but for the key sets, which are the
/// Plane's.
#[derive(Clone, Copy)]
pub struct StreamOpening<'a> {
    pub identity: &'a Identity,
    /// The Host's operations ring, which signs what starts each run.
    pub operations: &'a Arc<Ring>,
    pub time: &'a Arc<TimeGuard>,
    /// How long what is shipped here is kept, as the memberships that bring it say. They are open
    /// after every Plane: until then nothing is said, and nothing is deleted.
    pub retention: &'a Arc<dyn Retention>,
    /// The key sets the Plane declared, each with its ring; `None` for one its configuration turns
    /// off.
    pub rings: &'a [(RingId, Option<Arc<Ring>>)],
    /// The Planes this Host runs, by id.
    pub planes: &'a [&'static str],
}

impl StreamOpening<'_> {
    /// The ring of the Plane's own key set `id`; `None` for one its configuration turns off.
    /// Refused for a key set the Plane did not declare: what it seals would verify under nothing it
    /// publishes.
    pub fn ring(&self, id: &str) -> anyhow::Result<Option<&Arc<Ring>>> {
        self.rings
            .iter()
            .find(|(held, _)| held.as_str() == id)
            .map(|(_, ring)| ring.as_ref())
            .with_context(|| format!("the key set `{id}` is not one this Plane declares"))
    }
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
            None => spaceless_data(volume.root(), self.plane),
        })
    }
}

/// Where the Plane `plane`, which runs in no space, keeps its state on the volume at `root`: a
/// directory of its own in the data of the Host's space, `spaces/<nil>/data/<plane>/`.
pub fn spaceless_data(root: &std::path::Path, plane: &str) -> std::path::PathBuf {
    root.join(crate::spaces::DIRECTORY)
        .join(PlaneId::HOST.to_string())
        .join(crate::spaces::DATA)
        .join(plane)
}

/// What a Plane opened: the Host holds it until it stops.
#[derive(Default)]
pub struct Opened {
    /// The Plane's own stores, handed back to its routes and its background work alone.
    pub state: Option<Arc<dyn Any + Send + Sync>>,
    /// The streams it writes and those it keeps, which the Host runs; each is one it declared
    /// ([`super::Declaration::stream`]).
    pub streams: Served,
}

impl Opened {
    /// A Plane that keeps `state`.
    pub fn with_state<T: Any + Send + Sync>(state: T) -> Self {
        Self {
            state: Some(Arc::new(state)),
            ..Self::default()
        }
    }

    /// The same, with the `streams` the Plane opened.
    pub fn with_streams(mut self, streams: Served) -> Self {
        self.streams = streams;
        self
    }
}

/// What opens a Plane's own state. An error stops the start, naming the Plane.
pub type Open = Arc<dyn Fn(&Opening<'_>) -> anyhow::Result<Opened> + Send + Sync>;
