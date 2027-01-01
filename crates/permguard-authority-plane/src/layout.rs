// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's store at version 3 (`req1-iam-community.md` Configuration and runtime
//! state, Files on the volume, Tenants on the volume): the same names on every backend.
//!
//! ```text
//! host/layout/authority/MANIFEST                  the layout, at version 3
//! spaces/<plane_id>/data/lists/                   the space's own state: the status lists, the
//!                                                 `jti`s spent and the certificates given a token
//! spaces/<plane_id>/data/trust/                   the published document, revocations, plans, and
//!                                                 the commits of each table of the tenants' data
//! spaces/<plane_id>/data/tenants/<tenant>/        `platform`, or an Account ID
//!     identity-sources/                           the tenant's Identity Sources
//!     identities/                                 its identities, each with its assignments
//!     tokens/                                     the tokens issued to its identities
//! ```
//!
//! | Backend    | Version 3                                                                                                   |
//! | ---------- | ----------------------------------------------------------------------------------------------------------- |
//! | A volume   | the tree above, and the manifest through the Host's `storage::layout`                                       |
//! | S3         | the same names under `…/<plane_id>/tenants/<tenant>/`; the manifest below the Host's prefix, read first     |
//! | PostgreSQL | migration `0001` ([`crate::database`]), the tables of [`tables`]; on `postgresql-s3`, the bucket's manifest |
//!
//! The Authority Plane serves a store only when it holds this layout, or nothing of the Authority
//! Plane at all, in which case its first start writes the manifest before anything else; any other
//! store is refused at start and never read (SEC-055).
//!
//! | Store holds                              | At start                                   |
//! | ---------------------------------------- | ------------------------------------------ |
//! | the manifest at [`VERSION`]              | served                                     |
//! | nothing of the Authority Plane           | the manifest written first, then served    |
//! | the manifest at another version          | refused, [`REFUSED`]                       |
//! | anything without the manifest            | refused, [`REFUSED`]                       |
//! | on PostgreSQL, `0001` of another release | refused by `permguard-database`, `Changed` |
//!
//! The refusal names what it found in no word, and says what to do: nothing converts such a store,
//! and nothing reads it as a fallback. On a volume, which may hold the ledgers of a Control Plane
//! beside it, the Authority Plane's space alone is removed, `permguard host spaces remove`, and the
//! next start lays its store out; on `postgresql-s3`, whose layout is one for the whole database,
//! the start is on a new one. Version 3 records, among the lists, each
//! certificate given a token until it ends, which a CRL read later denies the key of. A store of
//! version 2 holds none, so served it would deny nothing of what it gave before, in silence; one
//! of version 1 is under the tenants `administration` and `application`. Both are of another
//! version.

use permguard_host_core::storage::Dir;
use permguard_host_core::storage::layout::Layout;

/// The subsystem the layout manifest names, `host/layout/authority/MANIFEST`.
pub const SUBSYSTEM: &str = "authority";
/// The layout this build lays out and reads.
pub const VERSION: u16 = 3;

/// The space's status lists, the `jti`s spent and the certificates given a token, below
/// `spaces/<plane_id>/data/`.
pub const LISTS: &str = "lists";
/// The space's published document, revocations, plans and successions, and the commits of each
/// table of the tenants' data, below `spaces/<plane_id>/data/`.
pub const TRUST: &str = "trust";
/// One directory a tenant, below `spaces/<plane_id>/data/`.
pub const TENANTS: &str = "tenants";

/// A tenant's Identity Sources, below `data/tenants/<tenant>/`.
pub const IDENTITY_SOURCES: &str = "identity-sources";
/// A tenant's identities, below `data/tenants/<tenant>/`.
pub const IDENTITIES: &str = "identities";
/// A tenant's tokens, below `data/tenants/<tenant>/`.
pub const TOKENS: &str = "tokens";

/// The tables of migration `0001` that hold each tenant's data, `tenant` beside `plane_id` in the
/// key of every row.
pub mod tables {
    pub const IDENTITY_SOURCES: &str = "permguard_authority_identity_sources";
    pub const IDENTITIES: &str = "permguard_authority_identities";
    pub const TOKENS: &str = "permguard_authority_tokens";
}

/// What the start answers a store another release laid out (SEC-055): it says what to do, never to
/// empty what the Host's other Planes hold, and names no directory or table of the store.
pub const REFUSED: &str = "the Authority Plane's store was laid out by another release, and this \
                           build never reads or converts it: on a volume, with the server stopped, \
                           remove the Authority Plane's space alone, `permguard host spaces remove \
                           --space <plane_id>`, and start again, and never empty the volume, which \
                           holds what the Host's other Planes keep; on `postgresql-s3`, start on a \
                           new store";

/// Why the Authority Plane does not serve its store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unserved {
    /// The store holds another layout, or something without this build's manifest (SEC-055).
    Refused,
    /// The store did not answer, or what it holds does not read.
    Unavailable(String),
}

impl std::fmt::Display for Unserved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused => f.write_str(REFUSED),
            Self::Unavailable(detail) => f.write_str(detail),
        }
    }
}

impl std::error::Error for Unserved {}

impl From<permguard_host_core::storage::StorageError> for Unserved {
    fn from(error: permguard_host_core::storage::StorageError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// What the rule makes of a store it serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// It holds this build's manifest: served as it is.
    Served,
    /// It holds nothing yet: its manifest is written first, then it is served.
    LayOut,
}

/// The rule every backend keeps, given the version of the manifest the store holds and whether it
/// holds anything else of the Authority Plane: this build's manifest is served, an empty store
/// laid out, and any other refused.
pub fn judge(manifest: Option<u16>, holds_anything: bool) -> Result<Judged, Unserved> {
    match manifest {
        Some(VERSION) => Ok(Judged::Served),
        Some(_) => Err(Unserved::Refused),
        None if holds_anything => Err(Unserved::Refused),
        None => Ok(Judged::LayOut),
    }
}

/// Serves the Authority Plane's store on a volume, `layout` its manifest and `data` its space's
/// `spaces/<plane_id>/data/`, before anything of it is opened: an empty one is laid out, its
/// manifest written first, and any other refused.
pub fn on_volume(layout: &Layout, data: &Dir, now: u64) -> Result<(), Unserved> {
    let manifest = layout.manifest()?.map(|manifest| manifest.version);
    let holds_anything = !data.subdirs()?.is_empty() || !data.names()?.is_empty();
    if judge(manifest, holds_anything)? == Judged::LayOut {
        layout.declare(VERSION, now)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::assurance::AssuranceProfile;
    use permguard_host_core::storage::volume::Volume;

    use super::*;

    fn volume(tag: &str) -> (std::path::PathBuf, Volume) {
        let root =
            std::env::temp_dir().join(format!("pg-authority-layout-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        (root, volume)
    }

    fn data(root: &std::path::Path) -> Dir {
        Dir::create_root(&root.join("spaces/0198f2aa-0000-7000-8000-000000000004/data"))
            .expect("the space's data")
    }

    /// An empty store is laid out at its first start, the manifest first, and served after it.
    #[test]
    fn an_empty_store_is_laid_out_at_version_3() {
        let (root, volume) = volume("empty");
        let layout = Layout::open(&volume, SUBSYSTEM).expect("opens");
        on_volume(&layout, &data(&root), 7).expect("served");
        let manifest = layout.manifest().expect("reads").expect("written");
        assert_eq!(
            (manifest.subsystem.as_str(), manifest.version),
            ("authority", 3)
        );
        assert!(root.join("host/layout/authority/MANIFEST").is_file());
        std::fs::create_dir_all(
            root.join("spaces/0198f2aa-0000-7000-8000-000000000004/data/trust"),
        )
        .expect("a store");
        on_volume(&layout, &data(&root), 8).expect("served again");
        let _ = std::fs::remove_dir_all(root);
    }

    /// SEC-055: a store of v0.4.0, its state below the space's `data/` and no manifest, is refused
    /// and left as it was; the refusal names the removal of the Authority Plane's space alone, for
    /// the volume may hold ledgers, and nothing it found.
    #[test]
    fn sec_055_a_volume_of_another_release_is_refused() {
        let (root, volume) = volume("before");
        let space = root.join("spaces/0198f2aa-0000-7000-8000-000000000004/data");
        std::fs::create_dir_all(space.join("rights/journal")).expect("a store of before");
        std::fs::create_dir_all(space.join("tenants/application/accounts/journal"))
            .expect("a store of before");
        let layout = Layout::open(&volume, SUBSYSTEM).expect("opens");
        let refused = on_volume(&layout, &data(&root), 7).expect_err("refused");
        assert_eq!(refused, Unserved::Refused);
        let said = refused.to_string();
        assert_eq!(said, REFUSED);
        assert!(said.contains("permguard host spaces remove"), "{said}");
        assert!(said.contains("never empty the volume"), "{said}");
        assert!(!said.contains("recreate"), "{said}");
        for found in ["rights", "accounts", "tenants", "journal", "data"] {
            assert!(!said.contains(found), "{found}: {said}");
        }
        assert!(
            layout.manifest().expect("reads").is_none(),
            "nothing written"
        );
        assert!(space.join("rights/journal").is_dir(), "nothing removed");
        let _ = std::fs::remove_dir_all(root);
    }

    /// SEC-055: a manifest at another version is refused, whatever the store holds.
    #[test]
    fn sec_055_another_version_is_refused() {
        let (root, volume) = volume("version");
        let layout = Layout::open(&volume, SUBSYSTEM).expect("opens");
        layout.declare(VERSION + 1, 7).expect("declared");
        assert_eq!(on_volume(&layout, &data(&root), 8), Err(Unserved::Refused));
        let _ = std::fs::remove_dir_all(root);
    }

    /// SEC-055: a volume of version 2, which records no certificate, is refused and left as it
    /// was: served, a CRL would deny no key of the certificates used before, in silence.
    #[test]
    fn sec_055_a_volume_of_version_2_is_refused() {
        let (root, volume) = volume("version-2");
        let layout = Layout::open(&volume, SUBSYSTEM).expect("opens");
        layout.declare(2, 7).expect("declared");
        let space = root.join("spaces/0198f2aa-0000-7000-8000-000000000004/data");
        std::fs::create_dir_all(space.join("lists/journal")).expect("its lists");
        assert_eq!(on_volume(&layout, &data(&root), 8), Err(Unserved::Refused));
        assert_eq!(
            layout.manifest().expect("reads").expect("kept").version,
            2,
            "nothing written"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn the_rule_serves_this_version_lays_out_nothing_and_refuses_the_rest() {
        assert_eq!(judge(Some(VERSION), true), Ok(Judged::Served));
        assert_eq!(judge(Some(VERSION), false), Ok(Judged::Served));
        assert_eq!(judge(None, false), Ok(Judged::LayOut));
        assert_eq!(judge(None, true), Err(Unserved::Refused));
        assert_eq!(judge(Some(0), false), Err(Unserved::Refused));
        // Version 1, under the tenants `administration` and `application`, is never served.
        assert_eq!(judge(Some(1), true), Err(Unserved::Refused));
        assert_eq!(judge(Some(1), false), Err(Unserved::Refused));
        // Version 2, which records no certificate given a token, neither.
        assert_eq!(judge(Some(2), true), Err(Unserved::Refused));
        assert_eq!(judge(Some(2), false), Err(Unserved::Refused));
        assert_eq!(judge(Some(4), true), Err(Unserved::Refused));
    }
}
