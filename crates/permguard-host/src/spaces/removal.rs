// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A space removed, offline: out of the registry, its files or rows with it
//! (`req1-iam-community.md` Configuration and runtime state: `permguard host spaces remove`).
//!
//! ```text
//! intent > number > record > layouts no space left uses > registry, the space out > its state > commit
//! ```
//!
//! What the space published is read before all of it, and goes into the record and into the registry
//! with the write that takes the space out ([`Floors`]): one that does not read stops the removal
//! before anything changed, or a space added since would publish below it.
//!
//! So a space the registry names is whole, but for its layouts, and one it names no more is removed,
//! whatever is left of it: its private keys first. A removal cut half way is resolved by that rule,
//! at the next start or by the next removal ([`recover`]).
//!
//! | Cut                            | The next start                                | The same command               |
//! | ------------------------------ | --------------------------------------------- | ------------------------------ |
//! | before the layouts             | serves the space; the removal is marked failed | removes the space              |
//! | layouts gone, the space named  | its Plane refuses a store with no layout       | removes the space              |
//! | the space named no more        | removes what is left; the removal is committed | the same, and answers removed  |
//!
//! v0.4.4 named the identifier in the intent, and removed the data before it wrote the registry. So
//! a space it left named may have lost any part of what it held: no start serves it, and only the
//! same command, which asks for its removal again, finishes it.

use std::cell::RefCell;
use std::path::Path;

use permguard_core::identifier::PermguardId;
use permguard_host_core::ids::{OperationId, PlaneId};
use permguard_host_core::storage::{Dir, StorageError, crash, format, layout, volume, write};

use super::rules::PlaneRules;
use super::{DIRECTORY, FILE, Floors, Lease, Space, SpaceStore, Spaces};
use crate::audit;
use crate::operations::mutation::{Domain, Engine, MutationError, Observed};

/// The mutation domain of the space registry's offline changes.
pub const DOMAIN: &str = "spaces";
/// The operation that removes a space.
pub const REMOVE: &str = "spaces.remove";
/// The audit action of a space removed, the operation's outcome.
pub const AUDIT_REMOVED: &str = "host.spaces.removed";

/// What a space keeps outside the registry, on one backend, as its removal takes it away.
pub trait SpaceState {
    /// The highest number `space` published under each name ([`Floors`]).
    fn published(&self, space: &Space) -> Result<Floors, String>;
    /// Takes off the layouts `space` is laid out under that no space of `left` is. Before the
    /// registry is written, so no crash leaves the layout of a Plane the Host runs no more.
    fn unlay(&self, space: &Space, left: &Spaces) -> Result<(), String>;
    /// Removes everything the space `plane_id` holds, which the registry names no more; `false`
    /// when nothing was left of it.
    fn remove(&self, plane_id: PlaneId) -> Result<bool, String>;
}

/// The state of a space on the volume at `root`, whose `LOCK` the caller holds: its directory,
/// `spaces/<plane_id>/`, and the layouts `planes` says its Plane lays out.
pub struct VolumeState<'a> {
    pub root: &'a Path,
    pub planes: &'a PlaneRules,
}

impl VolumeState<'_> {
    /// The space whose removal the operation `operation_id` recorded in the Host's own trail;
    /// `None` when it recorded none.
    fn recorded(&self, operation_id: &OperationId) -> Result<Option<PlaneId>, String> {
        let trail = Dir::open(self.root)
            .and_then(|root| root.subdir(volume::HOST, false))
            .and_then(|host| host.subdir(audit::DIRECTORY, false))
            .and_then(|audit| audit.subdir(audit::TRAILS, false))
            .and_then(|trails| {
                audit::trail::directory(&trails, audit::Class::Security, audit::HOST, false)
            });
        match trail {
            Ok(trail) => crate::restore::host::space_removed_by(&trail, operation_id),
            Err(StorageError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                Ok(None)
            }
            Err(error) => Err(format!("reading the Host's trail: {error}")),
        }
    }
}

impl SpaceState for VolumeState<'_> {
    fn published(&self, space: &Space) -> Result<Floors, String> {
        let mut floors = crate::keys::ring::files::published_in(self.root, space.plane_id())
            .map_err(|error| format!("reading the keys it signed with: {error}"))?;
        let documents = self.planes.of(space).documents;
        if documents.is_empty() {
            return Ok(floors);
        }
        let data = super::area_held(self.root, space.plane_id(), super::DATA)
            .map_err(|error| format!("reading what it published: {error}"))?;
        if let Some(data) = data {
            for document in documents {
                let last = (document.last)(data.path())
                    .map_err(|error| format!("reading its `{}`: {error}", document.name))?;
                floors.raise(document.name, last);
            }
        }
        Ok(floors)
    }

    fn unlay(&self, space: &Space, left: &Spaces) -> Result<(), String> {
        for subsystem in self.planes.layouts_left_by(space, left) {
            layout::retire(self.root, subsystem)
                .map_err(|error| format!("removing host/layout/{subsystem}: {error}"))?;
        }
        Ok(())
    }

    fn remove(&self, plane_id: PlaneId) -> Result<bool, String> {
        Dir::open(self.root)
            .and_then(|root| root.subdir(DIRECTORY, true))
            .and_then(|spaces| spaces.remove_tree(&plane_id.to_string()))
            .map_err(|error| format!("removing {DIRECTORY}/{plane_id}: {error}"))
    }
}

/// Removes the space `plane_id` (`req1-iam-community.md` Configuration and runtime state: `permguard
/// host spaces remove`), offline, with every instance of the Host stopped and the caller holding
/// the volume's `LOCK` or the Host's lease, which `store` writes under: one operation of `engine`,
/// a security mutation of the Host's own space, numbered and recorded whole
/// ([`crate::restore::host::Mutation::SpaceRemoved`]), then the registry is written without the
/// space and `state` removes what it holds. Answers the space removed; refused when the registry
/// holds no space `plane_id`, or the Host's own, or when what it published does not read. An earlier removal a crash left open is the
/// caller's to resolve first ([`recover`]).
pub fn remove(
    engine: &dyn Engine,
    store: &dyn SpaceStore,
    plane_id: PlaneId,
    initiator: &str,
    state: &dyn SpaceState,
) -> Result<Space, MutationError<String>> {
    use crate::operations::journal::Initiator;
    use crate::operations::mutation::{Applied, Begin, Failure, Outcome};

    if store.lease() == Lease::NotHeld {
        return Err(MutationError::Refused(
            "another instance holds the Host's lease: a space is removed with every instance of \
             the Host stopped"
                .to_owned(),
        ));
    }
    let held = store
        .load()
        .map_err(MutationError::Refused)?
        .unwrap_or_default();
    let (space, rest) = held.without(plane_id).ok_or_else(|| {
        MutationError::Refused(format!("the Host's registry holds no space {plane_id}"))
    })?;
    let published = state.published(&space).map_err(|error| {
        MutationError::Refused(format!(
            "what the space {plane_id} published does not read, and a space added after it would \
             publish below it, so it is not removed: {error}"
        ))
    })?;
    let rest = rest.above(&published);
    let recorded = (!published.is_empty())
        .then(|| published.to_json())
        .transpose()
        .map_err(MutationError::Refused)?;
    let outcome = crate::operations::mutation::run_checked_on(
        engine,
        Begin {
            domain: DOMAIN,
            operation: REMOVE,
            action: AUDIT_REMOVED,
            initiator: Initiator::System(initiator.to_owned()),
            request: None,
            // The plane id and not the identifier, which a space added since may have: what a
            // recovery asks the registry about.
            target: Some(plane_id.to_string()),
        },
        || Ok(()),
        |applying| {
            // A security mutation of the Host's own space: it takes the next number of its
            // `security_seq`, and its record carries the space whole (Restore and clone).
            if let Some(seq) = engine
                .security_seq(applying, &PlaneId::HOST)
                .map_err(Failure::Refused)?
            {
                crate::restore::host::record(
                    engine,
                    applying,
                    permguard_core::Subject::System(initiator),
                    seq,
                    &crate::restore::host::Mutation::SpaceRemoved {
                        plane_id: space.plane_id.to_string(),
                        identifier: space.identifier.to_string(),
                        published: recorded.clone(),
                    },
                )
                .map_err(Failure::Indeterminate)?;
            }
            state.unlay(&space, &rest).map_err(Failure::Indeterminate)?;
            crash::point("spaces.unlaid");
            store.store(&rest).map_err(Failure::Indeterminate)?;
            crash::point("spaces.unnamed");
            state.remove(plane_id).map_err(Failure::Indeterminate)?;
            Ok(Applied {
                revision: 0,
                target: Some(plane_id.to_string()),
                value: (),
            })
        },
    )?;
    match outcome {
        Outcome::Applied(()) => Ok(space),
        _ => Err(MutationError::Unrecorded(
            "the removal answered without applying".to_owned(),
        )),
    }
}

/// Resolves the removals a crash left open in `engine`, on the volume of `state`, before anything
/// else is done to the spaces of `store`: one whose space the registry still names removed nothing
/// and is marked failed; one it names no more is finished, what is left of the space removed, and
/// committed. Answers the spaces whose removal was finished now.
///
/// Refused, the removal left open, when what is left does not go, and when v0.4.4 left it with its
/// space still named, unless it is the space `asked`, whose removal the operator asks for again.
pub fn recover(
    engine: &dyn Engine,
    store: &dyn SpaceStore,
    state: &VolumeState<'_>,
    asked: Option<PlaneId>,
) -> Result<Vec<PlaneId>, String> {
    let removals = Removals {
        store,
        state,
        asked,
        finished: RefCell::default(),
    };
    engine.recover(&removals)?;
    Ok(removals.finished.into_inner())
}

/// The removals of spaces, as the recovery of the mutations asks about them.
struct Removals<'a> {
    store: &'a dyn SpaceStore,
    state: &'a VolumeState<'a>,
    asked: Option<PlaneId>,
    finished: RefCell<Vec<PlaneId>>,
}

impl Removals<'_> {
    /// The space `plane_id`, which the registry names no more, removed: what is left of it goes.
    /// Only the space an intent names: a directory no registry names may be all that is left of a
    /// registry lost.
    fn finish(&self, plane_id: PlaneId) -> Result<Option<Observed>, String> {
        self.state.remove(plane_id)?;
        self.finished.borrow_mut().push(plane_id);
        Ok(Some(Observed {
            revision: 0,
            target: Some(plane_id.to_string()),
        }))
    }

    /// The removal of the space running `identifier` that v0.4.4 left open. Its record, written
    /// before anything was removed, says which space it was: one added since runs the same
    /// identifier.
    fn left_by_v0_4_4(
        &self,
        operation_id: &OperationId,
        identifier: &PermguardId,
    ) -> Result<Option<Observed>, String> {
        let held = self.store.load()?.unwrap_or_default();
        let recorded = self.state.recorded(operation_id)?;
        let named = match recorded {
            Some(plane_id) => held.get(plane_id),
            None => held.of(identifier),
        };
        match (named, recorded) {
            (None, Some(plane_id)) => self.finish(plane_id),
            (None, None) => Ok(Some(Observed {
                revision: 0,
                target: Some(identifier.to_string()),
            })),
            (Some(space), _) if self.asked != Some(space.plane_id()) => Err(format!(
                "v0.4.4 was stopped while it removed the space {} ({}), and may have removed a \
                 part of what it held: finish its removal with `permguard host spaces remove \
                 --volume {} --space {} --confirm {}`",
                space.identifier(),
                space.plane_id(),
                self.state.root.display(),
                space.plane_id(),
                space.identifier(),
            )),
            // No record, so nothing was removed: the removal asked for now is one of its own.
            (Some(_), None) => Ok(None),
            (Some(space), Some(plane_id)) => {
                let (_, rest) = held
                    .without(plane_id)
                    .ok_or_else(|| format!("the registry holds no space {plane_id}"))?;
                // What it published first, for what is left of its keys goes below.
                let published = self.state.published(space)?;
                self.store.store(&held.clone().above(&published))?;
                let rest = rest.above(&published);
                self.state.unlay(space, &rest)?;
                // Its order, the registry last: stopped here, the space is named and its removal
                // open still, so no start serves it.
                let finished = self.finish(plane_id)?;
                self.store.store(&rest)?;
                Ok(finished)
            }
        }
    }
}

impl Domain for Removals<'_> {
    fn name(&self) -> &'static str {
        DOMAIN
    }

    fn observe(
        &self,
        operation_id: &OperationId,
        target: Option<&str>,
    ) -> Result<Option<Observed>, String> {
        let target = target.ok_or("the removal names no space")?;
        let Some(plane_id) = PlaneId::parse(target) else {
            let identifier = PermguardId::parse(target)
                .map_err(|error| format!("the removal names no space: {error}"))?;
            return self.left_by_v0_4_4(operation_id, &identifier);
        };
        if self
            .store
            .load()?
            .is_some_and(|held| held.get(plane_id).is_some())
        {
            return Ok(None);
        }
        self.finish(plane_id)
    }
}

/// The space `plane_id` removed again on the volume at `root`, whose `LOCK` the caller holds, in the
/// order of a removal: the layouts `planes` says none of the spaces left uses, its entry of
/// `host/spaces.cbor`, its directory. What `restore reconcile` does when it replays a `host spaces
/// remove` on a volume, and does again after a crash. The registry holds what the record says it
/// `published` from then on, whether the restored Host has the space or not, and what the restored
/// space did. Answers whether anything of it was there.
pub fn remove_on_volume(
    root: &Path,
    planes: &PlaneRules,
    plane_id: PlaneId,
    published: &Floors,
) -> Result<bool, String> {
    let state = VolumeState { root, planes };
    let host = Dir::open(root)
        .and_then(|dir| dir.subdir(volume::HOST, false))
        .map_err(|error| error.to_string())?;
    let held = write::read_view(&host, FILE, format::VIEW)
        .map_err(|error| format!("reading host/{FILE}: {error}"))?
        .map(|body| Spaces::decode(&body).map_err(|error| format!("host/{FILE}: {error}")))
        .transpose()?
        .unwrap_or_default();
    let named = held.without(plane_id);
    let rest = match &named {
        Some((space, rest)) => {
            state.unlay(space, rest)?;
            rest.clone().above(&state.published(space)?)
        }
        None => held.clone(),
    }
    .above(published);
    if rest != held {
        write::replace_view(&host, FILE, format::VIEW, &rest.encode()?)
            .map_err(|error| format!("writing host/{FILE}: {error}"))?;
    }
    Ok(state.remove(plane_id)? || named.is_some())
}
