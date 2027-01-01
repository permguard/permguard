// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The local backend of [`IdentitySourceRegistry`] (`req1-iam-community.md` An Authority Plane of
//! another product, Three ports): the Identity Sources in the Authority Plane's own state, one
//! table of [`crate::state`], on a volume or on `postgresql-s3`.
//!
//! | Port                     | The table                                                   |
//! | ------------------------ | ----------------------------------------------------------- |
//! | `revision`               | its revision                                                |
//! | `tenant_revision`        | the revision of the tenant                                  |
//! | `all`, `of_tenant`, `get` | its items, by `<tenant>/<name>`                            |
//! | `change`                 | one change of it, inside the operation `applying` names     |
//! | `past_one_change`        | what it takes at once: on a volume, one frame of a journal  |
//! | `operation`              | the revision an operation produced, for recovery            |

use std::sync::Arc;

use permguard_core::identifier::Tenant;
use permguard_host::operations::mutation::Applying;
use permguard_host_core::ids::OperationId;

use super::{IdentitySource, SourceRef};
use crate::ports::{BackendError, Heavy, IdentitySourceRegistry, IdentitySourcesChange};
use crate::state::{Table, Written};

/// The sources in a table of the Authority Plane's state.
#[derive(Debug, Clone)]
pub struct LocalSources {
    table: Arc<dyn Table<IdentitySource>>,
}

impl LocalSources {
    pub fn new(table: Arc<dyn Table<IdentitySource>>) -> Self {
        Self { table }
    }
}

/// What `change` writes of the table.
fn items(change: IdentitySourcesChange) -> Vec<Written<IdentitySource>> {
    let removed = change
        .removed
        .into_iter()
        .map(|source| Written::removed(source.key(), Some(source.tenant)));
    change
        .written
        .into_iter()
        .map(Written::put)
        .chain(removed)
        .collect()
}

impl IdentitySourceRegistry for LocalSources {
    fn revision(&self) -> Result<u64, BackendError> {
        self.table.revision().map_err(BackendError::from)
    }

    fn tenant_revision(&self, tenant: Tenant) -> Result<u64, BackendError> {
        self.table
            .tenant_revision(tenant)
            .map_err(BackendError::from)
    }

    fn all(&self) -> Result<Vec<IdentitySource>, BackendError> {
        self.table.all().map_err(BackendError::from)
    }

    fn of_tenant(&self, tenant: Tenant) -> Result<Vec<IdentitySource>, BackendError> {
        self.table.of_tenant(tenant).map_err(BackendError::from)
    }

    fn get(&self, source: &SourceRef) -> Result<Option<IdentitySource>, BackendError> {
        self.table.get(&source.key()).map_err(BackendError::from)
    }

    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        change: IdentitySourcesChange,
        by: &str,
        now: u64,
    ) -> Result<u64, BackendError> {
        self.table
            .change(applying, items(change), by, now)
            .map(|revised| revised.revision)
            .map_err(BackendError::from)
    }

    fn past_one_change(
        &self,
        change: &IdentitySourcesChange,
    ) -> Result<Option<Heavy>, BackendError> {
        self.table
            .past_one_change(&items(change.clone()))
            .map_err(BackendError::from)
    }

    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, BackendError> {
        self.table
            .operation(operation_id)
            .map_err(BackendError::from)
    }

    fn remove_tenant(&self, tenant: Tenant) -> Result<(), BackendError> {
        self.table
            .remove_tenant(tenant)
            .map(|_| ())
            .map_err(BackendError::from)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::identity_sources::{SPIFFE, SourceState, X509};
    use crate::state::files::FileTable;

    /// A source of `tenant` named `name`, of `kind`, `active`.
    fn source(tenant: Tenant, name: &str, kind: &str) -> IdentitySource {
        IdentitySource {
            tenant,
            name: name.to_owned(),
            r#type: crate::identity_sources::test_type(tenant),
            kind: kind.to_owned(),
            state: SourceState::Active,
            settings: crate::identity_sources::Settings::new(),
            material: None,
        }
    }

    /// The port keeps the state layer's contract: a change raises the revision and its tenant's,
    /// a read answers what the change left, a removal takes the source away and only it.
    #[test]
    fn the_local_backend_keeps_the_ports_contract() {
        let root =
            std::env::temp_dir().join(format!("pg-identity-sources-local-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = permguard_host_core::storage::Dir::open(&root).expect("a directory");
        let (table, _) = FileTable::<IdentitySource>::of_tenants(
            &dir,
            crate::identity_sources::STORE,
            permguard_host_core::storage::journal::Options::default(),
        )
        .expect("a table");
        let sources = LocalSources::new(table);
        assert_eq!(sources.revision().expect("read"), 0);
        let mut disabled = source(crate::test_account(), "corporate-ca", X509);
        disabled.state = SourceState::Disabled;
        let revision = sources
            .change(
                None,
                IdentitySourcesChange {
                    written: vec![
                        source(Tenant::Platform, "acme-spire", SPIFFE),
                        disabled.clone(),
                    ],
                    removed: Vec::new(),
                },
                "test",
                1,
            )
            .expect("written");
        assert_eq!(revision, 1);
        assert_eq!(
            sources
                .tenant_revision(crate::test_account())
                .expect("read"),
            1
        );
        assert_eq!(
            sources
                .get(&disabled.reference())
                .expect("read")
                .map(|source| source.state),
            Some(SourceState::Disabled)
        );
        assert_eq!(
            sources
                .of_tenant(crate::test_account())
                .expect("read")
                .len(),
            1
        );
        sources
            .change(
                None,
                IdentitySourcesChange {
                    written: Vec::new(),
                    removed: vec![disabled.reference()],
                },
                "test",
                2,
            )
            .expect("removed");
        assert_eq!(sources.revision().expect("read"), 2);
        assert_eq!(sources.tenant_revision(Tenant::Platform).expect("read"), 1);
        let held = sources.all().expect("read");
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].kind, SPIFFE);
        let _ = std::fs::remove_dir_all(&root);
    }
}
