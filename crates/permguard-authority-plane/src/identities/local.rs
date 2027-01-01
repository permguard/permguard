// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The local backend of [`IdentityDirectory`] (`req1-iam-community.md` An Authority Plane of
//! another product, Three ports): the identities in one table of the Authority Plane's state, on a
//! volume or on `postgresql-s3`, each item an identity whole, its assignments with it, so one change
//! of an identity is one change of the table.
//!
//! | Read                | How                                                                            |
//! | ------------------- | ------------------------------------------------------------------------------ |
//! | `covering`          | by the terms of every key that could cover the identifier, [`subject::candidates`] |
//! | `of_tenant`         | the items filed under the tenant                                               |
//! | a tenant's revision | the table's revision of the tenant                                             |
//! | `past_one_change`   | what the table takes at once: on a volume, one frame of a journal              |

use std::sync::Arc;

use permguard_core::identifier::{PermguardId, Tenant};
use permguard_host::operations::mutation::Applying;
use permguard_host_core::ids::OperationId;

use super::{Identity, IdentityRef};
use crate::ports::{BackendError, Heavy, IdentitiesChange, IdentityDirectory};
use crate::state::{Table, Written};
use crate::subject;

/// The identities in the Authority Plane's own table.
#[derive(Debug, Clone)]
pub struct LocalDirectory {
    table: Arc<dyn Table<Identity>>,
}

impl LocalDirectory {
    pub fn new(table: Arc<dyn Table<Identity>>) -> Self {
        Self { table }
    }
}

/// What `change` writes of the table.
fn items(change: IdentitiesChange) -> Vec<Written<Identity>> {
    let removed = change
        .removed
        .into_iter()
        .map(|removed| Written::removed(removed.to_string(), Some(removed.tenant)));
    change
        .written
        .into_iter()
        .map(Written::put)
        .chain(removed)
        .collect()
}

impl IdentityDirectory for LocalDirectory {
    fn revision(&self) -> Result<u64, BackendError> {
        self.table.revision().map_err(BackendError::from)
    }

    fn tenant_revision(&self, tenant: Tenant) -> Result<u64, BackendError> {
        self.table
            .tenant_revision(tenant)
            .map_err(BackendError::from)
    }

    fn all(&self) -> Result<Vec<Identity>, BackendError> {
        self.table.all().map_err(BackendError::from)
    }

    fn of_tenant(&self, tenant: Tenant) -> Result<Vec<Identity>, BackendError> {
        self.table.of_tenant(tenant).map_err(BackendError::from)
    }

    fn get(&self, identity: &IdentityRef) -> Result<Option<Identity>, BackendError> {
        self.table
            .get(&identity.to_string())
            .map_err(BackendError::from)
    }

    fn covering(&self, identifier: &PermguardId) -> Result<Vec<Identity>, BackendError> {
        Ok(self
            .table
            .matching(&subject::candidates(identifier))?
            .into_iter()
            .filter(|identity| identity.identifier.covers(identifier))
            .collect())
    }

    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        change: IdentitiesChange,
        by: &str,
        now: u64,
    ) -> Result<u64, BackendError> {
        let items = items(change);
        if items.is_empty() {
            return self.revision();
        }
        Ok(self.table.change(applying, items, by, now)?.revision)
    }

    fn past_one_change(&self, change: &IdentitiesChange) -> Result<Option<Heavy>, BackendError> {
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

    use permguard_host_core::storage::Dir;
    use permguard_host_core::storage::journal::Options;

    use super::*;
    use crate::identities::{Assignment, IdentityState};
    use crate::identity_sources::SourceRef;
    use crate::state::files::FileTable;
    use crate::subject::Subject;

    fn directory(tag: &str) -> LocalDirectory {
        let root = std::env::temp_dir().join(format!(
            "pg-authority-directory-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = Dir::open(&root).expect("a directory");
        let (table, _) = FileTable::of_tenants(&dir, crate::identities::STORE, Options::default())
            .expect("opens");
        LocalDirectory::new(table)
    }

    fn identity(tenant: Tenant, name: &str, identifier: &str, source: &str) -> Identity {
        Identity {
            tenant,
            name: name.to_owned(),
            r#type: crate::identities::test_type(&Subject::parse(identifier).expect("a key")),
            identifier: Subject::parse(identifier).expect("a key"),
            subject: None,
            sources: vec![SourceRef {
                tenant,
                name: source.to_owned(),
            }],
            state: IdentityState::Active,
            description: String::new(),
            assignments: vec![Assignment {
                id: "0198f2b1-0000-7000-8000-000000000021".to_owned(),
                resource: Subject::parse(
                    "permguard://acme.com/global/eu-west-1/platform/audit-plane/default",
                )
                .expect("a destination"),
                permission: "audit-member".to_owned(),
                selector: "plane/audit/*".to_owned(),
            }],
            created_at: 1,
            updated_at: 1,
        }
    }

    /// A change writes and removes identities whole, raises the revision and each tenant's it
    /// touches; the identities are found by name and by what covers an identifier.
    #[test]
    fn the_local_directory_keeps_the_contract_of_its_port() {
        let directory = directory("contract");
        assert_eq!(directory.revision().expect("read"), 0);
        let hosts = identity(
            Tenant::Platform,
            "hosts",
            "permguard://acme.com/global/eu-west-1/platform/host/",
            "acme-ca",
        );
        let billing = identity(
            crate::test_account(),
            "billing",
            "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/workload/billing",
            "corp-ca",
        );
        let revision = directory
            .change(
                None,
                IdentitiesChange {
                    written: vec![hosts.clone(), billing.clone()],
                    removed: Vec::new(),
                },
                "test",
                1,
            )
            .expect("written");
        assert_eq!(revision, 1);
        assert_eq!(
            directory.tenant_revision(Tenant::Platform).expect("read"),
            1
        );
        assert_eq!(
            directory
                .tenant_revision(crate::test_account())
                .expect("read"),
            1
        );
        let host = PermguardId::parse(
            "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
        )
        .expect("an identifier");
        assert_eq!(
            directory.covering(&host).expect("read"),
            vec![hosts.clone()]
        );
        let workload = PermguardId::parse(
            "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/workload/billing",
        )
        .expect("an identifier");
        assert_eq!(
            directory.covering(&workload).expect("read"),
            vec![billing.clone()]
        );
        assert_eq!(
            directory.of_tenant(crate::test_account()).expect("read"),
            vec![billing.clone()]
        );
        let revision = directory
            .change(
                None,
                IdentitiesChange {
                    written: Vec::new(),
                    removed: vec![billing.reference()],
                },
                "test",
                2,
            )
            .expect("removed");
        assert_eq!(revision, 2);
        assert_eq!(directory.get(&billing.reference()).expect("read"), None);
        assert_eq!(
            directory.tenant_revision(Tenant::Platform).expect("read"),
            1,
            "a change raises only the revisions of the tenants it touches"
        );
        assert_eq!(
            directory
                .tenant_revision(crate::test_account())
                .expect("read"),
            2
        );
    }
}
