// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The capabilities of the whole Host a build selects ([`HostPart`]), each told apart by its name,
//! and how the phases of a start call them.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use permguard_host::api::Answers;
use permguard_host::audit::ActionSchema;
use permguard_host::composition::{
    Declaration, HostPart, HostState, OpenedPart, PartServing, PlacedPlane, ServedPart,
};
use permguard_host::inventory::SpaceMemberships;
use permguard_host::streams::Retention;
use permguard_host::tasks::contracts::Contracts;
use permguard_host_core::ids::PlaneId;

use super::Composition;
use super::capabilities::{OpenedPlanes, Rings};
use super::identity::Identified;
use super::storage::OpenedStorage;

impl Composition {
    /// Gives the Host `part`. They open, serve and run in the order they are given. One given twice,
    /// the same instance as two Planes bring it, is one; another of its name refuses the start.
    pub fn with_host_part(mut self, part: Arc<dyn HostPart>) -> Self {
        let held =
            |held: &Arc<dyn HostPart>| std::ptr::addr_eq(Arc::as_ptr(held), Arc::as_ptr(&part));
        if !self.parts.iter().any(held) {
            self.parts.push(part);
        }

        self
    }

    /// Refuses two different parts of one name: which of them the Host runs is never settled by the
    /// order of what brought them.
    pub(super) fn refuse_parts_of_one_name(&self) -> Result<()> {
        let mut names = BTreeSet::new();
        match self.parts.iter().find(|part| !names.insert(part.name())) {
            Some(twice) => bail!(
                "two different parts of this Host are named `{}`: a Host runs one part of each \
                 name, and the Planes that bring it bring the same one",
                twice.name()
            ),
            None => Ok(()),
        }
    }

    /// The actions the parts of this Host record, which the audit trails open with beside the
    /// Host's own.
    pub(super) fn part_actions(&self) -> impl Iterator<Item = ActionSchema> {
        self.parts.iter().flat_map(|part| part.actions()).copied()
    }

    /// The contracts of the tasks the parts of this Host read, with the sides of them they take.
    pub(super) fn part_contracts(&self) -> Result<Contracts> {
        self.parts
            .iter()
            .try_fold(Contracts::default(), |known, part| {
                known
                    .and(part.contracts())
                    .with_context(|| format!("reading the task contracts of the {}", part.name()))
            })
    }

    /// Opens each part over `host`.
    pub(super) fn open_parts(&self, host: &HostState<'_>) -> Result<OpenedParts> {
        self.parts
            .iter()
            .map(|part| Ok((part.name(), part.open(host)?)))
            .collect::<Result<_>>()
            .map(OpenedParts)
    }
}

/// The parts of a Host, open, each by its name.
pub(super) struct OpenedParts(Vec<(&'static str, Box<dyn OpenedPart>)>);

impl OpenedParts {
    /// What each says of how long what the Host receives is kept.
    pub(super) fn retention(&self) -> Vec<Arc<dyn Retention>> {
        self.0
            .iter()
            .filter_map(|(_, part)| part.retention())
            .collect()
    }

    /// The memberships of each space, as the Inventory Plane is told of them.
    pub(super) fn memberships(&self) -> SpaceMemberships {
        let kept: Vec<_> = self
            .0
            .iter()
            .filter_map(|(_, part)| part.memberships())
            .collect();
        Arc::new(move |space| kept.iter().flat_map(|of| of(space)).collect())
    }

    /// Whether this Host joined a coordinator, when it follows one and is none itself.
    pub(super) fn joined(&self) -> Option<Arc<dyn permguard_host::authz::bootstrap::Joined>> {
        self.0.iter().find_map(|(_, part)| part.joined())
    }

    /// Whether one of them opens connections of its own on a Host that listens to nobody.
    pub(super) fn calls_out(&self, host: &HostState<'_>) -> Result<bool> {
        self.0
            .iter()
            .try_fold(false, |calls, (_, part)| Ok(part.calls_out(host)? || calls))
    }

    /// What each serves, by its name, and the Host's facade given what they answer, all of it at once.
    pub(super) fn serve(
        &self,
        host: &HostState<'_>,
        serving: &PartServing<'_>,
    ) -> Result<Vec<(&'static str, ServedPart)>> {
        let mut served = self
            .0
            .iter()
            .map(|(name, part)| Ok((*name, part.serve(host, serving)?)))
            .collect::<Result<Vec<_>>>()?;
        if let Some(api) = serving.api {
            let answers: Vec<Answers> = served
                .iter_mut()
                .map(|(_, part)| std::mem::take(&mut part.answers))
                .collect();
            api.with_parts(answers).map_err(anyhow::Error::msg)?;
        }
        Ok(served)
    }
}

/// The Host as its parts read it: what `planes` opened under `rings`, each in its space, knowing
/// the tasks of `contracts`.
pub(super) fn host_state<'a>(
    declared: &'a [Declaration],
    storage: &'a OpenedStorage,
    identified: &'a Identified,
    rings: &'a Rings,
    planes: &OpenedPlanes,
    contracts: &'a Arc<Contracts>,
) -> HostState<'a> {
    HostState {
        config: &identified.config,
        backend: storage.backend.open(),
        time: &storage.time,
        jobs: &storage.jobs,
        identity: &identified.identity,
        custodian: &identified.custodian,
        trails: &identified.trails,
        mutations: &identified.mutations,
        barrier: identified
            .file_mutations
            .as_ref()
            .map(|engine| Arc::new(engine.barrier()) as _),
        credentials: &identified.credentials,
        keys: &rings.registry,
        rings: &rings.of_spaces,
        declared,
        planes: identified
            .placed
            .iter()
            .map(|placed| PlacedPlane {
                plane: placed.served.plane,
                config: &placed.served.config,
                space: &placed.space,
                declaration: &placed.declaration,
            })
            .collect(),
        contracts,
        streams: planes
            .streams
            .by_space()
            .map(|(space, served): (PlaneId, _)| (space, Arc::clone(served)))
            .collect(),
        every_stream: planes.all.clone(),
    }
}
