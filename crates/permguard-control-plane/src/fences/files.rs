// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The fences of a Control Plane on its volume: one file a tenant under `tenants/`, one a replica
//! under `rounds/`, each replaced whole and flushed, under one lock of this process, which is the
//! volume's one writer.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use permguard_core::identifier::Tenant;

use super::{FenceRecord, FenceStore, Round, Updated};

/// The fences under one directory, `data/fences` beside the zones.
pub struct FileFences {
    directory: PathBuf,
    lock: Mutex<()>,
}

impl FileFences {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
            lock: Mutex::new(()),
        }
    }

    fn tenants(&self) -> PathBuf {
        self.directory.join("tenants")
    }

    fn rounds(&self) -> PathBuf {
        self.directory.join("rounds")
    }

    fn held(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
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
    permguard_host::storage::Dir::open(directory)
        .and_then(|dir| permguard_host::storage::write::replace_bytes(&dir, name, &bytes))
        .map_err(|error| format!("writing {}/{name}: {error}", directory.display()))
}

fn round_name(host_id: &str, plane_id: &str) -> String {
    format!("{host_id}.{plane_id}.json")
}

impl FenceStore for FileFences {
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

    fn round(&self, host_id: &str, plane_id: &str) -> Result<Option<Round>, String> {
        read(&self.rounds().join(round_name(host_id, plane_id)))
    }

    fn record_round(&self, round: &Round) -> Result<(), String> {
        let _held = self.held();
        write(
            &self.rounds(),
            &round_name(&round.host_id, &round.plane_id),
            round,
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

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
