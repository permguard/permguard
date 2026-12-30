// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Where the mirrors live on the volume, and what is there that should not be.
//!
//! ```text
//! <volume>/spaces/<plane_id>/data/                                the Data Plane's space: the root
//! └── tenants/<tenant>/zones/<zone-id>/ledgers/<ledger-id>/{FORMAT, objects/, refs/<ref>, LEDGER}
//! ```
//!
//! A mirror lives in its Data Plane's space, under the tenant its coordinator listed the zone of
//! (`req1-iam-community.md` Files on the volume, Tenants on the volume): a read for a tenant opens
//! only that tenant's directory, and deleting the tenant removes it whole. Its identity is
//! `(tenant, zone_id, ledger_id)`; the coordinator that serves it is no part of the path, a Data
//! Plane mirroring the one Control Plane it follows, and is kept in its `LEDGER` file, which the
//! round reads before it writes into a mirror another coordinator left.
//!
//! The same shape the Control Plane keeps its own ledgers in, on purpose: an operator who has seen
//! one directory has seen both. Identities, not names, name the directories — a zone renamed on the
//! server must not orphan a mirror, and two zones may not collide because somebody reused a name.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use permguard_core::identifier::{LedgerId, Tenant, ZoneId};

/// The directory below the root each tenant's mirrors live under, `tenants/<tenant>/`.
pub const TENANTS: &str = "tenants";
/// The directory below a tenant its zones live under, `zones/<zone-id>/`.
pub const ZONES: &str = "zones";
/// The directory below a zone its ledgers live under, `ledgers/<ledger-id>/`.
pub const LEDGERS: &str = "ledgers";

/// One mirror this plane keeps: which ledger it is, of which tenant, and where it lives.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mirror {
    /// The tenant the zone belongs to, as its coordinator listed it.
    pub tenant: Tenant,
    pub zone_id: ZoneId,
    pub ledger_id: LedgerId,
}

impl Mirror {
    /// Where this mirror lives under the root, `tenants/<tenant>/zones/<zone>/ledgers/<ledger>`.
    pub fn path(&self, root: &Path) -> PathBuf {
        tenant_path(root, self.tenant)
            .join(ZONES)
            .join(self.zone_id.to_string())
            .join(LEDGERS)
            .join(self.ledger_id.to_string())
    }

    /// How it reads in a log line or an audit record: `<tenant>/<zone>/<ledger>`, ids only.
    pub fn label(&self) -> String {
        format!("{}/{}/{}", self.tenant, self.zone_id, self.ledger_id)
    }
}

/// A tenant's directory under the root, `tenants/<tenant>`.
pub fn tenant_path(root: &Path, tenant: Tenant) -> PathBuf {
    root.join(TENANTS).join(tenant.to_string())
}

/// Every mirror currently on disk, whether or not it is still wanted.
///
/// Tolerant by design: a directory that does not look like a mirror, or one whose name is no
/// tenant, no zone's id or no ledger's, is ignored rather than reported, because the volume belongs
/// to the operator and this plane is a guest in it.
pub fn on_disk(root: &Path) -> Result<Vec<Mirror>> {
    let mut found = Vec::new();
    let tenants = root.join(TENANTS);
    let entries = match std::fs::read_dir(&tenants) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(found),
        Err(error) => return Err(error).context(format!("listing {}", tenants.display())),
    };

    for tenant in entries {
        let tenant = tenant.with_context(|| format!("listing {}", tenants.display()))?;
        let Some(held) = Tenant::parse(&tenant.file_name().to_string_lossy()) else {
            continue;
        };
        found.extend(on_disk_of(root, held));
    }

    found.sort();
    Ok(found)
}

/// Every mirror of `tenant` on disk, reading that tenant's directory alone, never another's
/// (`req1-iam-community.md` Tenants on the volume, At rest, by directory).
pub fn on_disk_of(root: &Path, tenant: Tenant) -> Vec<Mirror> {
    let zones = tenant_path(root, tenant).join(ZONES);
    let mut found = Vec::new();
    for zone in subdirectories(&zones) {
        let Some(zone_id) = ZoneId::parse(&zone) else {
            continue;
        };
        for ledger in subdirectories(&zones.join(&zone).join(LEDGERS)) {
            found.extend(LedgerId::parse(&ledger).map(|ledger_id| Mirror {
                tenant,
                zone_id,
                ledger_id,
            }));
        }
    }
    found.sort();
    found
}

/// The names of the directories below `path`; none when it cannot be read.
fn subdirectories(path: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(path) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect()
}

/// Removes a mirror the configuration no longer follows — or whose ledger the
/// server no longer has.
///
/// Three guards, because this deletes data: the path must be **inside** the
/// mirrors root, it must be a directory and not a link, and it must look like
/// a mirror (it carries the `LEDGER` identity this loop writes, the `FORMAT`
/// pin, or an `objects` directory). Anything
/// else is left exactly where it is and reported, because a plane that
/// deletes what it does not recognise is a plane nobody should run.
pub fn remove(root: &Path, mirror: &Mirror) -> Result<()> {
    let path = mirror.path(root);
    let root = root
        .canonicalize()
        .with_context(|| format!("resolving {}", root.display()))?;
    let resolved = path
        .canonicalize()
        .with_context(|| format!("resolving {}", path.display()))?;

    if !resolved.starts_with(&root) {
        anyhow::bail!(
            "{} resolves outside the mirrors root: refusing to remove it",
            path.display()
        );
    }
    let metadata = std::fs::symlink_metadata(&resolved)
        .with_context(|| format!("reading {}", resolved.display()))?;
    if !metadata.is_dir() {
        anyhow::bail!(
            "{} is not a directory: refusing to remove it",
            path.display()
        );
    }
    // Ours to remove if it looks like a mirror — the `LEDGER` file is the
    // strongest marker, because this loop is what writes it — or if it holds
    // no files at all, which is what a mirror of a ledger with no history yet
    // looked like before that file existed. Anything else is somebody's data
    // in our directory, and it stays.
    let looks_like_a_mirror = resolved.join(crate::held::IDENTITY_FILE).exists()
        || resolved.join("FORMAT").exists()
        || resolved.join("objects").exists();
    if !looks_like_a_mirror && holds_files(&resolved) {
        anyhow::bail!(
            "{} does not look like a mirror: refusing to remove it",
            path.display()
        );
    }

    std::fs::remove_dir_all(&resolved)
        .with_context(|| format!("removing {}", resolved.display()))?;

    // The directories a removal leaves empty, up to the tenant's, are noise on the volume; removing
    // them is best-effort and never an error — another mirror may have just landed, and a tenant's
    // directory that holds anything else stays.
    for empty in resolved.ancestors().skip(1).take(4) {
        if std::fs::remove_dir(empty).is_err() {
            break;
        }
    }

    Ok(())
}

/// Whether a directory tree holds any regular file.
fn holds_files(path: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(path) else {
        return false;
    };
    entries.flatten().any(|entry| match entry.file_type() {
        Ok(kind) if kind.is_dir() => holds_files(&entry.path()),
        Ok(kind) => kind.is_file(),
        Err(_) => false,
    })
}

/// How many bytes one mirror occupies, for the gauge an operator watches to
/// see which zone is growing. Walks the directory rather than trusting a
/// cached number: the objects are immutable, but pulls add to them.
pub fn size_of(root: &Path, mirror: &Mirror) -> u64 {
    fn walk(path: &Path) -> u64 {
        let Ok(entries) = std::fs::read_dir(path) else {
            return 0;
        };
        entries
            .flatten()
            .map(|entry| match entry.file_type() {
                Ok(kind) if kind.is_dir() => walk(&entry.path()),
                Ok(kind) if kind.is_file() => entry.metadata().map(|m| m.len()).unwrap_or(0),
                _ => 0,
            })
            .sum()
    }

    walk(&mirror.path(root))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pg-mirrors-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");
        dir
    }

    fn plant(root: &Path, zone: u8, ledger: u8) -> Mirror {
        plant_of(root, Tenant::Platform, zone, ledger)
    }

    fn plant_of(root: &Path, tenant: Tenant, zone: u8, ledger: u8) -> Mirror {
        let mirror = Mirror {
            tenant,
            zone_id: ZoneId::from_bytes([zone; 16]),
            ledger_id: LedgerId::from_bytes([ledger; 16]),
        };
        let path = mirror.path(root);
        std::fs::create_dir_all(path.join("objects/ab")).expect("the mirror is planted");
        std::fs::write(path.join("FORMAT"), b"1\n").expect("the pin is written");
        std::fs::write(path.join("objects/ab/cdef"), b"12345").expect("an object is written");
        mirror
    }

    #[test]
    fn an_absent_root_lists_nothing_rather_than_failing() {
        let root = scratch("absent").join("never-created");
        assert!(on_disk(&root).expect("an absent root is empty").is_empty());
    }

    #[test]
    fn what_is_on_disk_is_listed_by_identity() {
        let root = scratch("listing");
        plant(&root, 1, 1);
        plant(&root, 1, 2);
        plant(&root, 2, 3);
        let tenant = Tenant::parse("2000000000000077").expect("a tenant");
        plant_of(&root, tenant, 1, 1);
        std::fs::write(root.join("stray-file"), b"not a mirror").expect("writes");
        std::fs::create_dir_all(root.join("tenants/not-a-tenant/zones/z/ledgers/l"))
            .expect("a stray directory");
        for stray in [
            "not-a-zone/ledgers/l".to_owned(),
            format!("{}/ledgers/not-a-ledger", ZoneId::from_bytes([1; 16])),
        ] {
            std::fs::create_dir_all(root.join("tenants/platform/zones").join(stray))
                .expect("a stray directory");
        }
        std::fs::create_dir_all(root.join("fences")).expect("the fences beside the tenants");

        let found = on_disk(&root).expect("the listing works");
        assert_eq!(
            found.iter().map(Mirror::label).collect::<Vec<_>>(),
            vec![
                "platform/01010101-0101-0101-0101-010101010101/01010101-0101-0101-0101-010101010101",
                "platform/01010101-0101-0101-0101-010101010101/02020202-0202-0202-0202-020202020202",
                "platform/02020202-0202-0202-0202-020202020202/03030303-0303-0303-0303-030303030303",
                "2000000000000077/01010101-0101-0101-0101-010101010101/01010101-0101-0101-0101-010101010101",
            ]
        );
        assert_eq!(
            plant(&root, 9, 9).path(&root),
            root.join("tenants/platform/zones/09090909-0909-0909-0909-090909090909/ledgers/09090909-0909-0909-0909-090909090909"),
            "a mirror lives under its tenant, its zone and its ledger"
        );
    }

    #[test]
    fn a_mirror_is_removed_and_its_empty_zone_with_it() {
        let root = scratch("remove");
        let mirror = plant(&root, 1, 1);

        std::fs::write(root.join("tenants/platform/ZONE_KEYS"), b"v1\t-\n")
            .expect("the tenant's zone keys");

        remove(&root, &mirror).expect("the mirror is removed");
        assert!(!mirror.path(&root).exists());
        assert!(
            !root.join("tenants/platform/zones").exists(),
            "an empty zone directory is noise"
        );
        assert!(
            root.join("tenants/platform/ZONE_KEYS").exists(),
            "what else the tenant's directory holds stays"
        );
    }

    #[test]
    fn a_zone_with_another_mirror_survives_a_removal() {
        let root = scratch("remove-one");
        let kept = plant(&root, 1, 1);
        let dropped = plant(&root, 1, 2);

        remove(&root, &dropped).expect("the mirror is removed");
        assert!(kept.path(&root).exists(), "the sibling is untouched");
    }

    #[test]
    fn what_does_not_look_like_a_mirror_is_never_removed() {
        let root = scratch("refuse");
        let stranger = Mirror {
            tenant: Tenant::Platform,
            zone_id: ZoneId::from_bytes([1; 16]),
            ledger_id: LedgerId::from_bytes([2; 16]),
        };
        let path = stranger.path(&root);
        std::fs::create_dir_all(&path).expect("the directory exists");
        std::fs::write(path.join("important.txt"), b"not ours").expect("writes");

        let error = remove(&root, &stranger)
            .expect_err("an unrecognised directory is left alone")
            .to_string();
        assert!(error.contains("does not look like a mirror"), "{error}");
        assert!(path.join("important.txt").exists(), "and it is still there");
    }

    #[test]
    fn an_empty_mirror_is_ours_to_remove() {
        // What a mirror of a ledger with no history looks like: a directory,
        // and nothing in it.
        let root = scratch("empty");
        let mirror = Mirror {
            tenant: Tenant::Platform,
            zone_id: ZoneId::from_bytes([1; 16]),
            ledger_id: LedgerId::from_bytes([1; 16]),
        };
        std::fs::create_dir_all(mirror.path(&root)).expect("the directory exists");

        remove(&root, &mirror).expect("an empty mirror is removed");
        assert!(!mirror.path(&root).exists());
    }

    #[test]
    fn size_counts_what_the_mirror_actually_holds() {
        let root = scratch("size");
        let mirror = plant(&root, 1, 1);

        // The object (5 bytes) plus the FORMAT pin (2).
        assert_eq!(size_of(&root, &mirror), 7);
    }

    /// Two mirrors holding one object hold it each in their own store: content-addressed, never
    /// hard-linked, so removing one mirror leaves the other's object whole.
    #[test]
    fn mirrors_sharing_an_object_hold_it_apart() {
        use crate::objects;
        use crate::store::FsStore;

        let root = scratch("shared-object");
        let mirrors: Vec<Mirror> = [1, 2]
            .into_iter()
            .map(|ledger| Mirror {
                tenant: Tenant::Platform,
                zone_id: ZoneId::from_bytes([1; 16]),
                ledger_id: LedgerId::from_bytes([ledger; 16]),
            })
            .collect();
        let mut digests = Vec::new();
        for mirror in &mirrors {
            let path = mirror.path(&root);
            std::fs::create_dir_all(&path).expect("the mirror");
            std::fs::write(path.join(crate::held::IDENTITY_FILE), b"{}").expect("marked");
            digests.push(
                objects::put(&FsStore::new(&path), "objects", b"one shared object")
                    .expect("stored"),
            );
        }
        assert_eq!(digests[0], digests[1], "one content, one address");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let mut held = Vec::new();
            for mirror in &mirrors {
                for entry in walk(&mirror.path(&root).join("objects")) {
                    held.push(std::fs::metadata(&entry).expect("the object").nlink());
                }
            }
            assert_eq!(held, vec![1, 1], "each its own file, none linked");
        }
        remove(&root, &mirrors[0]).expect("removed");
        assert_eq!(
            objects::get(
                &FsStore::new(mirrors[1].path(&root)),
                "objects",
                &digests[1]
            )
            .expect("reads"),
            Some(b"one shared object".to_vec()),
            "the other mirror's object is whole"
        );
    }

    /// The regular files below `path`.
    fn walk(path: &Path) -> Vec<PathBuf> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(path).expect("lists").flatten() {
            if entry.path().is_dir() {
                files.extend(walk(&entry.path()));
            } else {
                files.push(entry.path());
            }
        }
        files
    }
}
