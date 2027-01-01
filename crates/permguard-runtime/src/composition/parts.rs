// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The capabilities of the whole Host a build selects ([`HostPart`]), each told apart by its name,
//! and how the phases of a start call them.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use permguard_core::Config;
use permguard_host::api::Answers;
use permguard_host::audit::ActionSchema;
use permguard_host::authz::bootstrap::Coordinators;
use permguard_host::composition::{
    Declaration, HostPart, HostState, OpenedPart, PartServing, PlacedPlane, ServedPart,
};
use permguard_host::inventory::Followed;
use permguard_host::streams::Retention;
use permguard_host::tasks::contracts::Contracts;
use permguard_host_core::ids::PlaneId;

use super::Composition;
use super::capabilities::{OpenedPlanes, Rings};
use super::identity::Identified;
use super::storage::OpenedStorage;

/// A part this build carries, and what brings it.
pub(super) struct Brought {
    /// The Plane that brings it, by its id; `None` for one the composition gives itself.
    plane: Option<&'static str>,
    pub(super) part: Arc<dyn HostPart>,
}

impl Composition {
    /// Gives the Host `part`, whatever Planes it runs. They open, serve and run in the order they
    /// are given. One given twice, the same instance as two Planes bring it, is one; another of its
    /// name refuses the start.
    pub fn with_host_part(mut self, part: Arc<dyn HostPart>) -> Self {
        self.parts.push(Brought { plane: None, part });

        self
    }

    /// Gives the Host `part` when the configuration runs the Plane `plane`, which brings it: as
    /// [`Self::with_host_part`] otherwise.
    pub fn with_plane_part(mut self, plane: &'static str, part: Arc<dyn HostPart>) -> Self {
        self.parts.push(Brought {
            plane: Some(plane),
            part,
        });

        self
    }

    /// The parts of this Host under `config`: those the composition gives itself and those of the
    /// Planes `config` runs, each once, in the order they are given. What a Plane that does not run
    /// would bring is not there, as it is not on a server that does not link it.
    fn host_parts(&self, config: &Config) -> Vec<&Arc<dyn HostPart>> {
        let mut parts: Vec<&Arc<dyn HostPart>> = Vec::new();
        for Brought { plane, part } in &self.parts {
            let runs = plane.is_none_or(|plane| self.runs_plane(config, plane));
            let held =
                |held: &&Arc<dyn HostPart>| std::ptr::addr_eq(Arc::as_ptr(held), Arc::as_ptr(part));
            if runs && !parts.iter().any(held) {
                parts.push(part);
            }
        }

        parts
    }

    /// Refuses two different parts of one name: which of them the Host runs is never settled by the
    /// order of what brought them.
    pub(super) fn refuse_parts_of_one_name(&self, config: &Config) -> Result<()> {
        let mut names = BTreeSet::new();
        match self
            .host_parts(config)
            .iter()
            .find(|part| !names.insert(part.name()))
        {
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
    pub(super) fn part_actions(&self, config: &Config) -> impl Iterator<Item = ActionSchema> {
        self.host_parts(config)
            .into_iter()
            .flat_map(|part| part.actions())
            .copied()
    }

    /// The contracts of the tasks the parts of this Host read, with the sides of them they take.
    pub(super) fn part_contracts(&self, config: &Config) -> Result<Contracts> {
        self.host_parts(config)
            .iter()
            .try_fold(Contracts::default(), |known, part| {
                known
                    .and(part.contracts())
                    .with_context(|| format!("reading the task contracts of the {}", part.name()))
            })
    }

    /// Refuses a Host one of whose spaces holds a membership with another Host that has not ended,
    /// when no part of it reads them: everything it then says of them, its reset, its status, its
    /// drain and what its Inventory Plane is told, would be that there is none.
    pub(super) fn refuse_unread_memberships(
        &self,
        storage: &OpenedStorage,
        identified: &Identified,
    ) -> Result<()> {
        let mut parts = self.host_parts(&identified.config).into_iter();
        if parts.any(|part| part.reads_sides()) {
            return Ok(());
        }
        for space in identified.placed.iter().map(|placed| &placed.space) {
            let standing =
                permguard_host::standing::of_space(storage.backend.open(), space.plane_id())
                    .map_err(anyhow::Error::msg)
                    .with_context(|| {
                        format!(
                            "reading the memberships of {}, which no part of this Host reads",
                            space.identifier()
                        )
                    })?;
            let Some(first) = standing.first() else {
                continue;
            };
            bail!(
                "memberships of `{}` with another Host have not ended, {} of them, the first {first}: \
                 nothing this Host is composed of reads them, and a revocation, a fence or evidence \
                 still to ship would be forgotten; start it again with what reads its memberships, \
                 or end them first, with a build that does, by `permguard host members revoke`",
                space.identifier(),
                standing.len()
            );
        }
        Ok(())
    }

    /// Opens each part over `host`.
    pub(super) fn open_parts(&self, host: &HostState<'_>) -> Result<OpenedParts> {
        self.host_parts(host.config)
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

    /// Whom each space follows, as the Inventory Plane is told.
    pub(super) fn followed(&self) -> Followed {
        let kept: Vec<_> = self
            .0
            .iter()
            .filter_map(|(_, part)| part.followed())
            .collect();
        Arc::new(move |space| kept.iter().flat_map(|of| of(space)).collect())
    }

    /// How many coordinators took this Host, when it follows one and is none itself.
    pub(super) fn coordinators(&self) -> Option<Arc<dyn Coordinators>> {
        self.0.iter().find_map(|(_, part)| part.coordinators())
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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_host::standing::files::testing::keep;
    use permguard_host::standing::testing::{ANOTHER, entry, joined};
    use permguard_membership::MembershipsPart;

    use super::super::testing::TestHost;
    use super::*;

    const ID: [u8; 16] = [5; 16];

    /// A Host whose Data Plane keeps a side, started by a build with nothing that reads it: refused
    /// over a membership with another Host that has not ended, naming it and both ways out, and
    /// over one it cannot read; not over any other.
    #[test]
    fn a_membership_no_part_reads_refuses_the_start() {
        let stands = "start it again with what reads its memberships, or end them first";
        let unread = "which no part of this Host reads";
        for (case, shared) in [("volume", false), ("shared", true)] {
            for (at, (why, entries, refused)) in [
                ("no side", None, None),
                ("an empty side", Some(vec![]), None),
                (
                    "a membership with another Host",
                    Some(vec![(ANOTHER, "")]),
                    Some(stands),
                ),
                ("one that ended", Some(vec![(ANOTHER, "orphaned")]), None),
                (
                    "an entry no build wrote yet",
                    Some(vec![(ANOTHER, "renewed")]),
                    Some(unread),
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let host = TestHost::new(&format!("unread-{case}-{at}"));
                let composition = host
                    .with_data_plane(|data| data)
                    .with_keys_factory(permguard_offline::factories::key_manager_for)
                    .without_its_part("memberships");
                let (composition, root) = if shared {
                    (host.on_a_shared_backend(composition), host.backend())
                } else {
                    host.signing();
                    (composition, host.volume())
                };
                let config = host.data_plane(&composition, "default", &[]);
                let (storage, identified) = host.identified_with(&composition, &config);
                let own = identified.identity.host_id();
                let space = identified
                    .placed
                    .iter()
                    .find(|placed| placed.served.plane == "data")
                    .expect("its space")
                    .space
                    .plane_id();
                // A membership of the Host with itself stands beside each, and refuses none.
                let entries: Option<Vec<_>> = entries.map(|entries| {
                    let with_itself = joined([1; 16], own, own).expect("encodes");
                    entries
                        .into_iter()
                        .flat_map(|(coordinator, then)| {
                            [
                                Some(joined(ID, coordinator, own)),
                                (!then.is_empty()).then(|| entry(then, ID, None)),
                            ]
                        })
                        .flatten()
                        .map(|entry| entry.expect("encodes"))
                        .chain([with_itself])
                        .collect()
                });
                if let Some(entries) = &entries {
                    keep(&root, space, entries).expect("the side is written");
                }

                let opened = composition.open_capabilities(
                    &[Declaration::new("data")],
                    &storage,
                    &identified,
                );

                match (refused, opened) {
                    (None, opened) => drop(opened.expect(why)),
                    (Some(said), opened) => {
                        let error = format!("{:#}", opened.err().expect(why));
                        assert!(error.contains(said), "{case}, {why}: {error}");
                        assert!(
                            error.contains("data-plane/default"),
                            "{case}, {why}: {error}"
                        );
                        assert_eq!(
                            error.contains(
                                "05050505-0505-0505-0505-050505050505 of \
                                 `permguard://cluster.local/global/local-region/platform/\
                                 data-plane/default` with `permguard://cluster.local/global/\
                                 local-region/platform/control-plane/default`, pending"
                            ),
                            said == stands,
                            "{case}, {why}: {error}"
                        );
                    }
                }
            }
        }
    }

    /// The whole start, refused and then given back: the side is as it was, the volume is free, and
    /// the same Host opens with what reads its memberships.
    #[tokio::test]
    async fn a_start_refused_over_a_membership_leaves_the_volume_as_it_was() {
        let host = TestHost::new("unread-start");
        host.signing();
        let without = || {
            host.with_data_plane(|data| data)
                .with_keys_factory(permguard_offline::factories::key_manager_for)
                .without_its_part("memberships")
        };
        let config = host.data_plane(&without(), "default", &[]);
        let (storage, identified) = host.identified_with(&without(), &config);
        let space = identified
            .placed
            .iter()
            .find(|placed| placed.served.plane == "data")
            .expect("its space")
            .space
            .plane_id();
        let own = identified.identity.host_id();
        drop((storage, identified));
        keep(
            &host.volume(),
            space,
            &[joined(ID, ANOTHER, own).expect("encodes")],
        )
        .expect("the side is written");
        let journal = host
            .volume()
            .join(permguard_host::spaces::DIRECTORY)
            .join(space.to_string())
            .join(permguard_host::registration::store::MEMBERS)
            .join(permguard_host::standing::files::JOURNAL);
        let before = std::fs::read(&journal).expect("the entries");

        let mut out = Vec::new();
        let refusing = without();
        let refused = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            refusing.serve(&config, &host.file(), &mut out),
        )
        .await
        .expect("refused, and never served")
        .expect_err("nothing reads the membership");

        assert!(
            format!("{refused:#}").contains("have not ended"),
            "{refused:#}"
        );
        assert_eq!(std::fs::read(&journal).expect("the entries"), before);
        drop(host.claimed().expect("the volume is free"));

        // What reads them counts when the Plane that brings it runs, and only then.
        let (storage, identified) = host.identified_with(&without(), &config);
        for (plane, read) in [("data", true), ("control", false)] {
            let outcome = without()
                .with_plane_part(plane, Arc::new(MembershipsPart::default()))
                .refuse_unread_memberships(&storage, &identified);
            assert_eq!(outcome.is_ok(), read, "{plane}: {outcome:?}");
        }
    }
}
