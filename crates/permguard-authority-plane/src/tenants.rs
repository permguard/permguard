// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's data by tenant, on its volume (`req1-iam-community.md` Files on the
//! volume, Tenants on the volume): each tenant's service accounts and tokens in a journal of its
//! own, below the tenant's directory, so a tenant's data is a directory a deletion removes whole.
//!
//! ```text
//! spaces/<plane_id>/data/tenants/<tenant>/accounts/journal/
//! spaces/<plane_id>/data/tenants/<tenant>/tokens/journal/
//! ```
//!
//! The directory names the tenant: a record is filed under the tenant it is of, and a frame
//! found under another tenant's directory is corruption, never read as that tenant's.

use std::collections::BTreeMap;

use permguard_core::identifier::Tenant;
use permguard_host::spaces::tenants::TENANTS;
use permguard_host::storage::StorageError;
use permguard_host::storage::dir::Dir;
use permguard_host::storage::journal::{Frame, Journal, Options, Recovery};

/// One store's journals, a journal for each tenant it holds.
pub struct TenantJournals {
    tenants: Dir,
    store: &'static str,
    options: Options,
    open: BTreeMap<Tenant, Journal>,
}

impl std::fmt::Debug for TenantJournals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantJournals")
            .field("store", &self.store)
            .field("tenants", &self.open.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

const JOURNAL: &str = "journal";

impl TenantJournals {
    /// The journals of `store` below `dir`, the plane's directory: every tenant directory that
    /// holds one is opened, and what each had to repair is answered together. A directory below
    /// `tenants/` whose name is not a tenant is corruption.
    pub fn open(
        dir: &Dir,
        store: &'static str,
        options: Options,
    ) -> Result<(Self, Recovery), StorageError> {
        let tenants = dir.subdir(TENANTS, true)?;
        let mut open = BTreeMap::new();
        let mut recovery = Recovery::default();
        for name in tenants.subdirs()? {
            let tenant = Tenant::parse(&name).ok_or_else(|| {
                StorageError::Corruption(format!(
                    "`{TENANTS}/{name}` below the Authority Plane's data is not a tenant"
                ))
            })?;
            let tenant_dir = tenants.subdir(&name, false)?;
            if !tenant_dir.subdirs()?.iter().any(|held| held == store) {
                continue;
            }
            let (journal, repaired) = Journal::open(
                tenant_dir.subdir(store, false)?.subdir(JOURNAL, true)?,
                options,
            )?;
            merge(&mut recovery, repaired);
            open.insert(tenant, journal);
        }
        Ok((
            Self {
                tenants,
                store,
                options,
                open,
            },
            recovery,
        ))
    }

    /// The tenants holding a journal of the store.
    pub fn tenants(&self) -> Vec<Tenant> {
        self.open.keys().copied().collect()
    }

    /// Every frame of every tenant's journal, each with the tenant whose directory holds it,
    /// tenant by tenant, oldest first within each.
    pub fn frames(&self) -> Result<Vec<(Tenant, Frame)>, StorageError> {
        let mut frames = Vec::new();
        for (tenant, journal) in &self.open {
            frames.extend(journal.frames()?.into_iter().map(|frame| (*tenant, frame)));
        }
        Ok(frames)
    }

    /// Removes `tenant`'s journal of the store, its directory whole, and the tenant's directory
    /// once it holds nothing else (`req1-iam-community.md` Tenants on the volume, deleting a
    /// tenant): answers whether there was one. Its frames are gone: nothing replays them again.
    pub fn remove(&mut self, tenant: Tenant) -> Result<bool, StorageError> {
        let held = self.open.remove(&tenant).is_some();
        let name = tenant.to_string();
        if !self.tenants.subdirs()?.contains(&name) {
            return Ok(held);
        }
        let tenant_dir = self.tenants.subdir(&name, false)?;
        let present = tenant_dir.remove_tree(self.store)?;
        if tenant_dir.subdirs()?.is_empty() && tenant_dir.names()?.is_empty() {
            self.tenants.remove_subdir(&name)?;
        }
        Ok(held || present)
    }

    /// Appends one frame to `tenant`'s journal, its directory and journal made on first use.
    pub fn append(
        &mut self,
        tenant: Tenant,
        kind: u16,
        payload: &[u8],
    ) -> Result<u64, StorageError> {
        if !self.open.contains_key(&tenant) {
            let dir = self
                .tenants
                .subdir(&tenant.to_string(), true)?
                .subdir(self.store, true)?
                .subdir(JOURNAL, true)?;
            let (journal, _) = Journal::open(dir, self.options)?;
            self.open.insert(tenant, journal);
        }
        self.open
            .get_mut(&tenant)
            .ok_or_else(|| StorageError::Corruption("the tenant's journal vanished".to_owned()))?
            .append(kind, payload)
    }
}

/// Adds what opening one more journal repaired to `into`.
pub fn merge(into: &mut Recovery, other: Recovery) {
    into.truncated_bytes += other.truncated_bytes;
    if into.removed_segment.is_none() {
        into.removed_segment = other.removed_segment;
    }
    into.swept_temporaries += other.swept_temporaries;
    if into.cut_from.is_none() {
        into.cut_from = other.cut_from;
    }
    into.dropped_segments.extend(other.dropped_segments);
}
