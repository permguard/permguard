// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The fences of a Control Plane on its volume: one file a tenant under `tenants/`, one a replica
//! under `rounds/`, each replaced whole and flushed, under one lock of this process, which is the
//! volume's one writer.
//!
//! A write of a tenant's data, a catalog write or a push's ref update, holds that lock shared
//! from the read of its fence to its commit ([`FenceStore::hold_for_write`]), and a change of a
//! fence takes it exclusive: on a volume as on `postgresql-s3`, a write the fence served commits
//! before any change of it, and one it no longer serves commits nothing (`req1-iam-community.md`,
//! Tenants).

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use crate::catalog::{CatalogError, WriteFence};
use permguard_core::identifier::{HostId, Tenant};
use permguard_host::spaces::rules::{Meanwhile, Told};

use super::{FenceHold, FenceRecord, FenceStore, Round, Updated};

/// The rounds of a Control Plane's space, written while a backup's barrier holds
/// ([`Round::refreshed_as`]). The tenants' fences are not: one says whether it is in force.
pub const ROUNDS: Meanwhile = Meanwhile {
    below: "data/fences/rounds/",
    told: |written| {
        let (host_id, plane_id) = written.path.strip_suffix(".json")?.split_once('.')?;
        let bytes = std::fs::read(written.at).ok()?;
        Round::refreshed_as(host_id, plane_id, &bytes, written.since).then_some(Told::Refreshed)
    },
};

/// The fences under one directory, `data/fences` beside the zones.
pub struct FileFences {
    directory: PathBuf,
    /// Exclusive for a change of a fence or a round, shared for a write held to its fence.
    lock: RwLock<()>,
}

impl FileFences {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
            lock: RwLock::new(()),
        }
    }

    fn tenants(&self) -> PathBuf {
        self.directory.join("tenants")
    }

    fn rounds(&self) -> PathBuf {
        self.directory.join("rounds")
    }

    fn held(&self) -> std::sync::RwLockWriteGuard<'_, ()> {
        self.lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The record a file holds, `None` when there is no file.
fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| format!("{} does not read: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("reading {}: {error}", path.display())),
    }
}

/// Replaces the file `name` of `directory` with `value`, atomically and flushed.
fn write<T: serde::Serialize>(directory: &Path, name: &str, value: &T) -> Result<(), String> {
    let bytes =
        serde_json::to_vec(value).map_err(|error| format!("encoding a fence record: {error}"))?;
    std::fs::create_dir_all(directory)
        .map_err(|error| format!("creating {}: {error}", directory.display()))?;
    permguard_host_core::storage::Dir::open(directory)
        .and_then(|dir| permguard_host_core::storage::write::replace_bytes(&dir, name, &bytes))
        .map_err(|error| format!("writing {}/{name}: {error}", directory.display()))
}

fn round_name(host_id: HostId, plane_id: &str) -> String {
    format!("{}.{plane_id}.json", host_id.hyphenated())
}

impl FenceStore for FileFences {
    fn hold_for_write(&self, fence: WriteFence) -> Result<FenceHold<'_>, CatalogError> {
        let shared = self
            .lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let record = self
            .get(fence.tenant)
            .map_err(|detail| CatalogError::Unavailable { detail })?
            .unwrap_or_else(|| FenceRecord::open(fence.tenant));
        if record.state.serves(fence.call) {
            Ok(FenceHold::shared(shared))
        } else {
            Err(CatalogError::Fenced(record.fenced()))
        }
    }

    fn get(&self, tenant: Tenant) -> Result<Option<FenceRecord>, String> {
        read(&self.tenants().join(format!("{tenant}.json")))
    }

    fn list(&self) -> Result<Vec<FenceRecord>, String> {
        let entries = match std::fs::read_dir(self.tenants()) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(format!("listing the fences: {error}")),
        };
        let mut records = Vec::new();
        for entry in entries {
            let path = entry
                .map_err(|error| format!("listing the fences: {error}"))?
                .path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
                && let Some(record) = read::<FenceRecord>(&path)?
            {
                records.push(record);
            }
        }
        records.sort_by_key(|record| record.tenant);
        Ok(records)
    }

    fn update(
        &self,
        tenant: Tenant,
        change: &mut dyn FnMut(&mut FenceRecord) -> Result<bool, super::Refused>,
    ) -> Result<Updated, super::Failed> {
        let _held = self.held();
        let mut record = self
            .get(tenant)
            .map_err(super::Failed::Store)?
            .unwrap_or_else(|| FenceRecord::open(tenant));
        let changed = change(&mut record).map_err(super::Failed::Refused)?;
        if changed {
            write(&self.tenants(), &format!("{tenant}.json"), &record)
                .map_err(super::Failed::Store)?;
        }
        Ok(Updated { record, changed })
    }

    fn round(&self, host_id: HostId, plane_id: &str) -> Result<Option<Round>, String> {
        read(&self.rounds().join(round_name(host_id, plane_id)))
    }

    fn record_round(&self, round: &Round) -> Result<(), String> {
        let _held = self.held();
        write(
            &self.rounds(),
            &round_name(round.host_id, &round.plane_id),
            round,
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use crate::catalog::{CatalogError, WriteFence};
    use permguard_core::fence::{FenceState, Fenced, FencedCall};
    use permguard_core::identifier::Tenant;

    use super::super::FenceStore as _;

    /// SEC-038, Tenants, on a volume as on `postgresql-s3`: a write of a tenant's data, a catalog
    /// write or a push's ref update, reads the fence where it commits, so a fence that commits
    /// between a call's check and its write refuses the write `tenant_fenced`; `deleting` still
    /// serves the deletion sequence; and a change of the fence waits for a write that holds it,
    /// so no write served under one state commits after a change of it.
    #[test]
    fn sec_038_a_write_holds_its_fence_on_a_volume_from_its_read_to_its_commit() {
        let root = std::env::temp_dir().join(format!(
            "permguard-fences-held-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let fences = std::sync::Arc::new(super::FileFences::new(&root));
        let write = |tenant, call| WriteFence { tenant, call };
        let fence = |tenant, state| {
            fences
                .update(tenant, &mut |record| {
                    record.state = state;
                    record.generation += 1;
                    Ok(true)
                })
                .map(|updated| updated.record.generation)
                .map_err(|failed| format!("{failed:?}"))
                .expect("the fence changed")
        };

        drop(
            fences
                .hold_for_write(write(Tenant::Platform, FencedCall::Other))
                .expect("open: served"),
        );
        // The call's check read `open`; the fence commits `suspended` before its write.
        let generation = fence(Tenant::Platform, FenceState::Suspended);
        let refused = fences
            .hold_for_write(write(Tenant::Platform, FencedCall::Other))
            .err()
            .expect("the fence read where the write commits refuses it");
        assert!(
            matches!(
                refused,
                CatalogError::Fenced(Fenced {
                    tenant: Tenant::Platform,
                    state: FenceState::Suspended,
                    generation: held_at,
                }) if held_at == generation
            ),
            "{refused:?}"
        );
        fence(Tenant::Platform, FenceState::Deleting);
        assert!(
            fences
                .hold_for_write(write(Tenant::Platform, FencedCall::Other))
                .is_err()
        );
        drop(
            fences
                .hold_for_write(write(Tenant::Platform, FencedCall::Deletion))
                .expect("a deletion is served under `deleting`"),
        );

        // A write holding the fence keeps a change of it waiting until the write ends.
        let other = Tenant::parse("2000000000000170").expect("a tenant");
        let (holding, held_now) = std::sync::mpsc::channel();
        let writer = {
            let fences = std::sync::Arc::clone(&fences);
            std::thread::spawn(move || {
                let held = fences
                    .hold_for_write(write(other, FencedCall::Other))
                    .expect("open: served");
                let _ = holding.send(());
                std::thread::sleep(std::time::Duration::from_millis(400));
                let committed = std::time::Instant::now();
                drop(held);
                committed
            })
        };
        held_now.recv().expect("the writer holds the fence");
        fence(other, FenceState::Suspended);
        let updated = std::time::Instant::now();
        let committed = writer.join().expect("the writer ended");
        assert!(
            updated >= committed,
            "the fence's change committed only after the write that held it"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// D-056: a backup's verification tells a round as refreshed when it is the one its name says, run
    /// since the prepare, which only postpones an `expired` barrier; an earlier one would bring it
    /// nearer. The tenant's fence is under no rule.
    #[test]
    fn sec_042_a_round_run_since_a_backup_was_prepared_is_told_as_refreshed() {
        use permguard_core::identifier::HostId;
        use permguard_host::spaces::rules::{Told, Written};

        let root = std::env::temp_dir().join(format!(
            "permguard-fences-meanwhile-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let store = super::FileFences::new(&root);
        let host = HostId::from_bytes([7; 16]);
        store
            .record_round(&super::Round {
                host_id: host,
                plane_id: "p1".to_owned(),
                data_plane: "dp-01".to_owned(),
                at: 100,
                expire_after: Some(60),
            })
            .expect("kept");
        let name = super::round_name(host, "p1");
        let kept = root.join("rounds").join(&name);
        let told = |path: &str, since| {
            (super::ROUNDS.told)(&Written {
                path,
                at: &kept,
                since,
            })
        };
        assert_eq!(told(&name, 99), Some(Told::Refreshed));
        assert_eq!(told(&name, 100), Some(Told::Refreshed));
        assert_eq!(told(&name, 101), None, "run before the prepare");
        for other in [
            super::round_name(HostId::from_bytes([8; 16]), "p1"),
            super::round_name(host, "p2"),
            format!("{name}.json"),
            "round.json".to_owned(),
        ] {
            assert_eq!(told(&other, 99), None, "{other}");
        }
        std::fs::write(&kept, b"{}").expect("written");
        assert_eq!(told(&name, 99), None, "it does not read");
        assert!(
            !"data/fences/tenants/platform.json".starts_with(super::ROUNDS.below),
            "a tenant's fence says whether it is in force"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A round kept under a `host_id` that is none is refused as a record that does not read.
    #[test]
    fn a_round_of_no_host_does_not_read() {
        let root = std::env::temp_dir().join(format!(
            "permguard-fences-no-host-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let store = super::FileFences::new(&root);
        let host = permguard_core::identifier::HostId::from_bytes([1; 16]);
        let round = super::Round {
            host_id: host,
            plane_id: "p1".to_owned(),
            data_plane: "dp-1".to_owned(),
            at: 10,
            expire_after: None,
        };
        store.record_round(&round).expect("kept");
        assert_eq!(store.round(host, "p1").expect("read"), Some(round));
        let kept = store.rounds().join(super::round_name(host, "p1"));
        let text = std::fs::read_to_string(&kept).expect("the record");
        std::fs::write(&kept, text.replace(&host.hyphenated(), "h1")).expect("written");
        let refused = store.round(host, "p1").expect_err("no Host's id");
        assert!(refused.contains("`h1` is not a Host's id"), "{refused}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_file_store_keeps_what_the_contract_asks() {
        let root = std::env::temp_dir().join(format!(
            "permguard-fences-files-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        super::super::suite::run(&|| {
            let at = root.join(format!(
                "{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("after the epoch")
                    .as_nanos()
            ));
            std::sync::Arc::new(super::FileFences::new(at))
        });
        let _ = std::fs::remove_dir_all(&root);
    }
}
