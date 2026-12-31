// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The names of the key rings: their kinds, and the name of one Host's ring of a kind.
//!
//! A signature names the ring it was made with, so whoever verifies one reads the ring's name: the
//! Host that keeps the ring, and a program that keeps none.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use crate::ids::PlaneId;

/// The Host identity's ring: a view of the identity's keys, with no store of its own.
pub const HOST_IDENTITY: &str = "host.identity";
/// The Host's operations ring.
pub const HOST_OPERATIONS: &str = "host.operations";
/// The key set of a Control Plane's space, by its kind: what the Control Plane's artifacts and the
/// configuration name. The ring of one space is [`in_space`]'s name, `<plane_id>.control.attest`.
pub const CONTROL_ATTEST: &str = "control.attest";
/// The key set of a Data Plane's space, by its kind.
pub const DATA_ATTEST: &str = "data.attest";
/// The key set of the Authority Plane's space that signs access tokens and status list tokens, by
/// its kind.
pub const AUTHORITY_TOKENS: &str = "authority.tokens";
/// The key set of the Authority Plane's space that signs the Identity Sources it publishes, never a
/// token, by its kind.
pub const AUTHORITY_TRUST: &str = "authority.trust";
/// The kinds of key set this build registers: the Host's own two, and the sets a Plane's space
/// holds (`req1-iam-community.md` Keys).
pub const REGISTERED: &[&str] = &[
    HOST_IDENTITY,
    HOST_OPERATIONS,
    CONTROL_ATTEST,
    DATA_ATTEST,
    AUTHORITY_TOKENS,
    AUTHORITY_TRUST,
];
/// The kinds of key set a Plane's space holds, each in a space of its own.
pub const SPACE_SETS: &[&str] = &[
    CONTROL_ATTEST,
    DATA_ATTEST,
    AUTHORITY_TOKENS,
    AUTHORITY_TRUST,
];

/// The set a ring's kind or name names: what follows its last dot, `attest` for `control.attest`
/// and for `<plane_id>.control.attest`.
pub fn set_of(ring: &str) -> &str {
    ring.rsplit_once('.').map_or(ring, |(_, set)| set)
}

/// The space a ring's name names: the plane id before its kind, for a Plane's space; `None` for
/// the Host's own rings, named by their kind.
pub fn space_of(ring: &str) -> Option<PlaneId> {
    let (space, _) = ring.split_once('.')?;
    PlaneId::parse(space)
}

/// The kind a ring's name names: what follows its plane id for a Plane's space's set, the name
/// itself for the Host's own rings.
pub fn kind_of(ring: &str) -> &str {
    match space_of(ring) {
        Some(_) => ring.split_once('.').map_or(ring, |(_, kind)| kind),
        None => ring,
    }
}

/// The name of the ring of `kind` in the space `plane_id`: `<plane_id>.<kind>`, so every signature
/// names the space and the key set it was made with (`req1-iam-community.md` Host Space
/// Capabilities, Today and target). Made once per process and kept for its life, as the kinds'
/// names it stands beside are.
pub fn in_space(plane_id: PlaneId, kind: &str) -> &'static str {
    static NAMES: Mutex<BTreeSet<&'static str>> = Mutex::new(BTreeSet::new());
    let wanted = format!("{plane_id}.{kind}");
    let mut names = NAMES.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(held) = names.get(wanted.as_str()) {
        return held;
    }
    let made: &'static str = Box::leak(wanted.into_boxed_str());
    names.insert(made);
    made
}

/// Whether `ring` names a ring with keys of its own: the Host's operations ring by its kind, or a
/// set of a Plane's space by its plane id and kind. The Host identity's is a view, and no kind of a
/// space's set names a ring.
pub fn has_keys(ring: &str) -> bool {
    ring == HOST_OPERATIONS
        || (space_of(ring).is_some_and(|space| space != PlaneId::HOST)
            && SPACE_SETS.contains(&kind_of(ring)))
}

/// Whether the ring named `ring` holds a set of `kind`: the Host's own ring by its kind, a Plane's
/// space's set by its plane id and kind. What a verifier of another Host's ring asks, the space read
/// from the statement its Host identity binds, never from the kind.
pub fn of_kind(ring: &str, kind: &str) -> bool {
    if !SPACE_SETS.contains(&kind) {
        return ring == kind;
    }
    space_of(ring).is_some_and(|space| space != PlaneId::HOST) && kind_of(ring) == kind
}
