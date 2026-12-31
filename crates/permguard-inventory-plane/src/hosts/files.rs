// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Hosts on a volume: `spaces/<plane_id>/data/hosts/<host_id>/report`, one view a Host,
//! replaced atomically through the storage library; the volume has one writer, its claim, and a
//! change of one Host one at a time in it.

use permguard_core::Refusal;
use permguard_core::identifier::HostId;
use std::sync::{Mutex, PoisonError};

use permguard_host::inventory::Ack;
use permguard_host::listed::Listed;
use permguard_host_core::storage::{Dir, format, write};

use super::{Change, HostStore, Kept, StoreError};

/// The directory of the Hosts, below the space's data.
pub const DIRECTORY: &str = "hosts";
/// The view of one Host's last report, its contact and its history.
const REPORT: &str = "report";

/// The Hosts below a space's `data/`.
pub struct FileHosts {
    hosts: Dir,
    writer: Mutex<()>,
}

fn failed(error: impl std::fmt::Display) -> StoreError {
    StoreError(format!("the Hosts on the volume: {error}"))
}

impl FileHosts {
    /// The Hosts below `data`, the space's directory of its own state, made when absent.
    pub fn new(data: &Dir) -> Result<Self, StoreError> {
        Ok(Self {
            hosts: data.subdir(DIRECTORY, true).map_err(failed)?,
            writer: Mutex::new(()),
        })
    }

    fn read(&self, host_id: HostId) -> Result<Option<Kept>, StoreError> {
        if !self
            .hosts
            .subdirs()
            .map_err(failed)?
            .iter()
            .any(|held| *held == host_id.hyphenated())
        {
            return Ok(None);
        }
        self.held(host_id)
    }

    /// What the directory `host_id`, which exists, holds.
    fn held(&self, host_id: HostId) -> Result<Option<Kept>, StoreError> {
        let host = self
            .hosts
            .subdir(&host_id.hyphenated(), false)
            .map_err(failed)?;
        write::read_view(&host, REPORT, format::VIEW)
            .map_err(failed)?
            .map(|body| Kept::read(&body).map_err(StoreError))
            .transpose()
    }
}

impl HostStore for FileHosts {
    fn change(
        &self,
        host_id: HostId,
        change: Change<'_>,
    ) -> Result<Result<Ack, Refusal>, StoreError> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let step = match change(self.read(host_id)?) {
            Ok(step) => step,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Some(kept) = &step.keep {
            let host = self
                .hosts
                .subdir(&host_id.hyphenated(), true)
                .map_err(failed)?;
            let body = kept.encode().map_err(StoreError)?;
            write::replace_view(&host, REPORT, format::VIEW, &body).map_err(failed)?;
        }
        Ok(Ok(step.ack))
    }

    fn get(&self, host_id: HostId) -> Result<Option<Kept>, StoreError> {
        self.read(host_id)
    }

    fn all(&self) -> Result<Listed<Kept>, StoreError> {
        let mut hosts = self.hosts.subdirs().map_err(failed)?;
        hosts.sort();
        let mut kept = Listed::default();
        for host_id in kept.absorb(Listed::read(DIRECTORY, hosts, HostId::parse_hyphenated)) {
            if let Some(held) = self.held(host_id)? {
                kept.push(held);
            }
        }
        Ok(kept)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn the_hosts_keep_their_contract_on_a_volume() {
        let path = std::env::temp_dir().join(format!("pg-inventory-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let data = Dir::create_root(&path).expect("a directory");
        crate::hosts::suite::contract(&FileHosts::new(&data).expect("the Hosts"), &|name, kept| {
            let host = data
                .subdir(DIRECTORY, false)
                .and_then(|hosts| hosts.subdir(name, true))
                .expect("a directory");
            let body = kept.encode().expect("encoded");
            write::replace_view(&host, REPORT, format::VIEW, &body).expect("kept");
        });
        // What is kept is below `hosts/<host_id>/`, read again by a new store.
        let again = FileHosts::new(&data).expect("the Hosts");
        assert_eq!(again.all().expect("read").warn_and_go_on("a test").len(), 2);
        let _ = std::fs::remove_dir_all(&path);
    }
}
