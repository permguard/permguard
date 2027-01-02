// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A space removed, offline: out of the registry, its files or rows with it
//! (`req1-iam-community.md` Configuration and runtime state: `permguard host spaces remove`).

use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::{format, write};

use super::{DIRECTORY, FILE, Lease, Space, SpaceStore, Spaces};

/// The mutation domain of the space registry's offline changes.
pub const DOMAIN: &str = "spaces";
/// The operation that removes a space.
pub const REMOVE: &str = "spaces.remove";
/// The audit action of a space removed, the operation's outcome.
pub const AUDIT_REMOVED: &str = "host.spaces.removed";

/// Removes the space `plane_id` (`req1-iam-community.md` Configuration and runtime state: `permguard
/// host spaces remove`), offline, with every instance of the Host stopped and the caller holding
/// the volume's `LOCK` or the Host's lease, which `store` writes under: one operation of `engine`,
/// a security mutation of the Host's own space, numbered and recorded whole
/// ([`crate::restore::host::Mutation::SpaceRemoved`]), then `data` removes the space's files or
/// rows and the registry is written without it. A crash after its data went and before the
/// registry was written leaves the space named and empty, and the same command removes it again.
/// Answers the space removed; refused when the registry holds no space `plane_id`, or the Host's
/// own.
pub fn remove(
    engine: &dyn crate::operations::mutation::Engine,
    store: &dyn SpaceStore,
    plane_id: PlaneId,
    initiator: &str,
    data: &dyn Fn(&Space) -> Result<(), String>,
) -> Result<Space, crate::operations::mutation::MutationError<String>> {
    use crate::operations::journal::Initiator;
    use crate::operations::mutation::{Applied, Begin, Failure, MutationError, Outcome};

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
    let outcome = crate::operations::mutation::run_checked_on(
        engine,
        Begin {
            domain: DOMAIN,
            operation: REMOVE,
            action: AUDIT_REMOVED,
            initiator: Initiator::System(initiator.to_owned()),
            request: None,
            target: Some(space.identifier.to_string()),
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
                    },
                )
                .map_err(Failure::Indeterminate)?;
            }
            data(&space).map_err(Failure::Indeterminate)?;
            store.store(&rest).map_err(Failure::Indeterminate)?;
            Ok(Applied {
                revision: 0,
                target: Some(space.identifier.to_string()),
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

/// Removes the directory of `space` below the volume `root`, `spaces/<plane_id>/`, whole: what a
/// space's removal deletes on a volume. Answers whether there was one.
pub fn remove_directory(
    root: &std::path::Path,
    space: &Space,
) -> Result<bool, permguard_host_core::storage::StorageError> {
    permguard_host_core::storage::Dir::open(root)?
        .subdir(DIRECTORY, true)?
        .remove_tree(&space.plane_id.to_string())
}

/// The space `plane_id` removed again on the volume at `root`, whose `LOCK` the caller holds: out
/// of `host/spaces.cbor`, its directory with it. What `restore reconcile` does when it replays a
/// `host spaces remove` on a volume. Answers whether the registry held it.
pub fn remove_on_volume(root: &std::path::Path, plane_id: PlaneId) -> Result<bool, String> {
    let host = permguard_host_core::storage::Dir::open(root)
        .and_then(|dir| dir.subdir(permguard_host_core::storage::volume::HOST, false))
        .map_err(|error| error.to_string())?;
    let held = write::read_view(&host, FILE, format::VIEW)
        .map_err(|error| format!("reading host/{FILE}: {error}"))?
        .map(|body| Spaces::decode(&body).map_err(|error| format!("host/{FILE}: {error}")))
        .transpose()?
        .unwrap_or_default();
    let Some((space, rest)) = held.without(plane_id) else {
        return Ok(false);
    };
    remove_directory(root, &space).map_err(|error| error.to_string())?;
    write::replace_view(&host, FILE, format::VIEW, &rest.encode()?)
        .map_err(|error| format!("writing host/{FILE}: {error}"))?;
    Ok(true)
}
