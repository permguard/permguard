// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The memberships of a Host: the relationships its spaces hold with the Control Planes they
//! follow, or with the members they coordinate.
//!
//! They are a part of a Host ([`HostPart`](permguard_host::composition::HostPart)), which the
//! Planes that hold one bring to it. A Host whose Planes hold none links nothing of this crate:
//! no shared crate does, neither the Host nor its runtime, the calls it makes or the server kit.
//!
//! | Module    | What it holds                                                                        |
//! | --------- | ------------------------------------------------------------------------------------ |
//! | [`run`]   | the part: each space's side opened and served, and the passes that keep it           |
//! | `dial`    | with the feature `dial`: how a member reaches the Control Plane it follows, a client |
//! | `channel` | with `dial`: the frames of a session and its limits, as its two halves speak them    |
//!
//! What must not enter: a listener, or the coordinator's half of a session, which are
//! `permguard-membership-server`'s; a Plane, whose tasks are its own and which names itself to the
//! Host.

#![forbid(unsafe_code)]
#![deny(clippy::all, clippy::unwrap_used, clippy::expect_used)]

#[cfg(feature = "dial")]
pub mod channel;
#[cfg(feature = "dial")]
pub mod dial;
pub mod run;

pub use run::MembershipsPart;

/// The memberships of a Host that reaches, as a member, the Control Planes its spaces follow: each
/// session with the token of the space it acts for, the server proved by its credential as the
/// identifier the space's configuration names. The same one at every call, so the Planes of a Host
/// that bring it bring one.
#[cfg(feature = "dial")]
pub fn part() -> std::sync::Arc<dyn permguard_host::composition::HostPart> {
    use std::sync::{Arc, LazyLock};

    static PART: LazyLock<Arc<dyn permguard_host::composition::HostPart>> =
        LazyLock::new(|| Arc::new(MembershipsPart::reaching(dial::connector)));

    Arc::clone(&PART)
}

#[cfg(all(test, feature = "dial"))]
mod tests {
    use std::sync::Arc;

    use super::part;

    /// Two Planes of one Host bring one part of each name, which a Host refuses two of.
    #[test]
    fn the_part_every_plane_brings_is_the_same_one() {
        assert!(std::ptr::addr_eq(
            Arc::as_ptr(&part()),
            Arc::as_ptr(&part())
        ));
    }
}
