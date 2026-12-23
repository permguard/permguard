// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The local backend of [`IdentityDirectory`] (`req1-iam-community.md` An Authority Plane of
//! another product, Three ports): the identities in one table of the Authority Plane's state, on a
//! volume or on `postgresql-s3`, each item an identity whole, its credentials and its assignments
//! with it, so one change of an identity is one change of the table.
//!
//! | Read                | How                                                                            |
//! | ------------------- | ------------------------------------------------------------------------------ |
//! | `covering`          | by the terms of every key that could cover the identifier, [`key::candidates`] |
//! | `holding`           | by the term of the access key, [`super::access_key_term`]                      |
//! | `of_tenant`         | the items filed under the tenant                                               |
//! | a tenant's revision | the table's revision of the tenant                                             |

use std::sync::Arc;

use permguard_core::identifier::{Identifier, Tenant};
use permguard_host::operations::journal::OperationId;
use permguard_host::operations::mutation::Applying;

use super::{Identity, IdentityRef, access_key_term};
use crate::key;
use crate::ports::{BackendError, IdentitiesChange, IdentityDirectory};
use crate::state::{StateError, Table, Written};

/// The identities in the Authority Plane's own table.
#[derive(Debug, Clone)]
pub struct LocalDirectory {
    table: Arc<dyn Table<Identity>>,
}

impl LocalDirectory {
    pub fn new(table: Arc<dyn Table<Identity>>) -> Self {
        Self { table }
    }

    /// The table the identities are held in.
    pub fn table(&self) -> &Arc<dyn Table<Identity>> {
        &self.table
    }
}

fn backend(error: StateError) -> BackendError {
    match error {
        StateError::Invalid(detail) => BackendError::Invalid(detail),
        StateError::Unavailable(detail) => BackendError::Unavailable(detail),
    }
}

impl IdentityDirectory for LocalDirectory {
    fn revision(&self) -> Result<u64, BackendError> {
        self.table.revision().map_err(backend)
    }

    fn tenant_revision(&self, tenant: Tenant) -> Result<u64, BackendError> {
        self.table.tenant_revision(tenant).map_err(backend)
    }

    fn all(&self) -> Result<Vec<Identity>, BackendError> {
        self.table.all().map_err(backend)
    }

    fn of_tenant(&self, tenant: Tenant) -> Result<Vec<Identity>, BackendError> {
        self.table.of_tenant(tenant).map_err(backend)
    }

    fn get(&self, identity: &IdentityRef) -> Result<Option<Identity>, BackendError> {
        self.table.get(&identity.to_string()).map_err(backend)
    }

    fn covering(&self, identifier: &Identifier) -> Result<Vec<Identity>, BackendError> {
        Ok(self
            .table
            .matching(&key::candidates(identifier))
            .map_err(backend)?
            .into_iter()
            .filter(|identity| identity.identifier.covers(identifier))
            .collect())
    }

    fn holding(&self, access_key: &str) -> Result<Option<Identity>, BackendError> {
        Ok(self
            .table
            .matching(&[access_key_term(access_key)])
            .map_err(backend)?
            .into_iter()
            .find(|identity| identity.credential(access_key).is_some()))
    }

    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        change: IdentitiesChange,
        by: &str,
        now: u64,
    ) -> Result<u64, BackendError> {
        let mut items: Vec<Written<Identity>> =
            change.written.into_iter().map(Written::put).collect();
        items.extend(
            change
                .removed
                .into_iter()
                .map(|removed| Written::removed(removed.to_string(), Some(removed.tenant))),
        );
        if items.is_empty() {
            return self.revision();
        }
        Ok(self
            .table
            .change(applying, items, by, now)
            .map_err(backend)?
            .revision)
    }

    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, BackendError> {
        self.table.operation(operation_id).map_err(backend)
    }

    fn remove_tenant(&self, tenant: Tenant) -> Result<(), BackendError> {
        self.table
            .remove_tenant(tenant)
            .map(|_| ())
            .map_err(backend)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_host::storage::Dir;
    use permguard_host::storage::journal::Options;

    use super::*;
    use crate::identities::{Assignment, Credential, IdentityState};
    use crate::identity_sources::SourceRef;
    use crate::key::Key;
    use crate::state::files::FileTable;

    fn directory(tag: &str) -> LocalDirectory {
        let root = std::env::temp_dir().join(format!(
            "pg-authority-directory-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = Dir::open(&root).expect("a directory");
        let (table, _) =
            FileTable::of_tenants(&dir, crate::identities::DIRECTORY, Options::default())
                .expect("opens");
        LocalDirectory::new(table)
    }

    fn identity(tenant: Tenant, name: &str, identifier: &str, source: &str) -> Identity {
        Identity {
            tenant,
            name: name.to_owned(),
            identifier: Key::parse(identifier).expect("a key"),
            subject: None,
            sources: vec![SourceRef {
                tenant,
                name: source.to_owned(),
            }],
            state: IdentityState::Active,
            description: String::new(),
            credentials: Vec::new(),
            assignments: vec![Assignment {
                id: "0198f2b1-0000-7000-8000-000000000021".to_owned(),
                resource: Key::parse("permguard://acme.com/global/eu-west-1/audit-plane")
                    .expect("a destination"),
                permission: "audit-member".to_owned(),
                selector: "plane/audit/*".to_owned(),
            }],
            created_at: 1,
            updated_at: 1,
        }
    }

    /// A change writes and removes identities whole, raises the revision and each tenant's it
    /// touches; the identities are found by name, by what covers an identifier and by access key.
    #[test]
    fn the_local_directory_keeps_the_contract_of_its_port() {
        let directory = directory("contract");
        assert_eq!(directory.revision().expect("read"), 0);
        let hosts = identity(
            Tenant::Administration,
            "hosts",
            "permguard://acme.com/global/eu-west-1/host/",
            "acme-ca",
        );
        let mut billing = identity(
            Tenant::Application,
            "billing",
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing",
            crate::identity_sources::BUILT_IN,
        );
        billing.credentials.push(Credential {
            access_key: "pgak_AAAAAAAAAAAAAAAAAAAA".to_owned(),
            secret_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_owned(),
            created_at: 1,
            expires_at: None,
        });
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
            directory
                .tenant_revision(Tenant::Administration)
                .expect("read"),
            1
        );
        assert_eq!(
            directory
                .tenant_revision(Tenant::Application)
                .expect("read"),
            1
        );
        let host = Identifier::parse(
            "permguard://acme.com/global/eu-west-1/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
        )
        .expect("an identifier");
        assert_eq!(
            directory.covering(&host).expect("read"),
            vec![hosts.clone()]
        );
        assert_eq!(
            directory
                .holding("pgak_AAAAAAAAAAAAAAAAAAAA")
                .expect("read"),
            Some(billing.clone())
        );
        assert_eq!(
            directory
                .holding("pgak_BBBBBBBBBBBBBBBBBBBB")
                .expect("read"),
            None
        );
        assert_eq!(
            directory.of_tenant(Tenant::Application).expect("read"),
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
            directory
                .tenant_revision(Tenant::Administration)
                .expect("read"),
            1,
            "a change raises only the revisions of the tenants it touches"
        );
        assert_eq!(
            directory
                .tenant_revision(Tenant::Application)
                .expect("read"),
            2
        );
    }
}
