// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What each Plane of a Host keeps of its own, opened by the Plane in each space it runs in.

use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_host::streams::{Retention, Served};

use super::super::Composition;
use super::super::identity::{Identified, instances_of};
use super::super::storage::OpenedStorage;
use super::rings::Rings;
use crate::streams::HostStreams;

/// What the Planes opened, which the Host holds and never knows what it is.
pub(in crate::composition) struct OpenedPlanes {
    /// What each Plane that opens something keeps, by its key: `None` for one that keeps nothing.
    pub(in crate::composition) states: BTreeMap<&'static str, Option<Arc<dyn Any + Send + Sync>>>,
    /// Every stream of the Host together: what it ships, what the garbage collection runs
    /// (WP-5.6b) and what the Operations API reads (WP-5.7a). `None` when the Planes open none.
    pub(in crate::composition) all: Option<Arc<Served>>,
    /// The streams each Plane opened.
    pub(in crate::composition) streams: HostStreams,
}

impl Composition {
    /// Opens what each Plane keeps, in each space it runs in: its streams sign under `rings`, and a
    /// batch a member still waits for is kept by `retention`.
    pub(super) fn open_planes(
        &self,
        storage: &OpenedStorage,
        identified: &Identified,
        rings: &Rings,
        retention: &Arc<dyn Retention>,
    ) -> Result<OpenedPlanes> {
        let (backend, time, config) = (storage.backend.open(), &storage.time, &identified.config);
        let running: Vec<&'static str> = self
            .plane_declarations
            .iter()
            .filter_map(|declare| declare(config))
            .map(|(plane, _, _)| plane)
            .collect();
        let mut states = BTreeMap::new();
        // The streams each Plane opens, kept apart by the space it runs in or, in none, by its name
        // (Host Space Capabilities, Streams): the Host runs them all, and hands each Plane its own.
        let mut streams = HostStreams::default();
        for declare in &self.plane_declarations {
            let Some((plane, _, _)) = declare(config) else {
                continue;
            };
            let Some(open) = self.plane_opens.get(plane) else {
                continue;
            };
            for instance in instances_of(plane, &identified.placed, config) {
                let Some((_, _, declaration)) = declare(&instance.config) else {
                    continue;
                };
                let space = instance.space.map(permguard_host::spaces::Space::plane_id);
                let kept_rings: Vec<_> = match space {
                    Some(space) => rings
                        .of_spaces
                        .iter()
                        .filter(|(held, _, _)| *held == space)
                        .map(|(_, id, ring)| (*id, Some(Arc::clone(ring))))
                        .collect(),
                    None => rings
                        .of_no_space
                        .iter()
                        .filter(|(id, _)| id.is_under(plane))
                        .map(|(id, ring)| (*id, Some(Arc::clone(ring))))
                        .collect(),
                };
                let kept_rings: Vec<_> = kept_rings
                    .into_iter()
                    .chain(declaration.rings_turned_off().map(|id| (id, None)))
                    .collect();
                let mut kept = open(&permguard_host::composition::Opening {
                    plane,
                    config: &instance.config,
                    space: instance.space,
                    backend,
                    streams: rings.operations.as_ref().map(|operations| {
                        permguard_host::composition::StreamOpening {
                            identity: &identified.identity,
                            operations,
                            time,
                            retention,
                            rings: &kept_rings,
                            planes: &running,
                        }
                    }),
                })
                .with_context(|| format!("opening what the {} plane keeps", instance.key))?;
                streams
                    .hold(space, &declaration, std::mem::take(&mut kept.streams))
                    .with_context(|| {
                        format!("opening the streams of the {} plane", instance.key)
                    })?;
                states.insert(instance.key, kept.state);
            }
        }
        let all = streams.all().map(Arc::new);
        Ok(OpenedPlanes {
            states,
            all,
            streams,
        })
    }
}
