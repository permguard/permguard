// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Where a stream lives on disk, decided by one rule instead of by each writer.
//!
//! # The layout
//!
//! ```text
//! <data root>/streams/<plane>/<stream type>/<role>/
//! ```
//!
//! One name per (plane, type, role), which the [registry](permguard_host::streams::StreamRegistry)
//! checks at start so that no two declared streams collide. Nothing is written under it: the
//! Host's stream engine keeps every stream in the space of its Plane,
//! `spaces/<plane_id>/streams/<type>/<version>/`, versioned there (`req1-iam-community.md` Files
//! on the volume), so the volume keeps no `data/streams` and no marker of a layout beside it.

use std::path::{Path, PathBuf};

use permguard_host::streams::{Role, StreamIdentity};

/// The root every declared stream's name is under: a name the registry checks, never written.
pub fn streams_root(data_root: &Path) -> PathBuf {
    data_root.join("streams")
}

/// The name one stream is registered under, which no other declared stream may nest with.
pub fn stream_directory(data_root: &Path, identity: &StreamIdentity, role: Role) -> PathBuf {
    streams_root(data_root)
        .join(identity.plane())
        .join(identity.stream_type())
        .join(role.as_str())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_is_plane_then_type_then_role() {
        let identity = StreamIdentity::new("data-plane", "events").unwrap();

        assert_eq!(
            stream_directory(Path::new("data"), &identity, Role::Producer),
            PathBuf::from("data/streams/data-plane/events/producer")
        );
    }
}
