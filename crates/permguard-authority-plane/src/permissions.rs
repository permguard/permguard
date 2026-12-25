// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The permission catalogue (`req1-iam-community.md` Permissions, The contract of an Authority
//! Plane): Permguard's own, the contract's versioned document `contracts/permissions.json`,
//! embedded in `permguard-authority-contract`, read-only. [`LocalCatalog`] is the local backend of
//! [`PermissionCatalog`]: what it serves is the embedded document, and nothing writes it.

use permguard_authority_contract::permissions::{Permission, catalog};

use crate::ports::{BackendError, PermissionCatalog};

/// The contract's embedded catalogue.
#[derive(Debug, Clone, Copy, Default)]
pub struct LocalCatalog;

impl PermissionCatalog for LocalCatalog {
    fn version(&self) -> Result<String, BackendError> {
        Ok(catalog().version.clone())
    }

    fn permissions(&self) -> Result<Vec<Permission>, BackendError> {
        Ok(catalog().permissions.clone())
    }

    fn permission(&self, name: &str) -> Result<Option<Permission>, BackendError> {
        Ok(catalog().find(name).cloned())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// The local catalogue serves the contract's document whole, in its order, and no permission
    /// it does not hold.
    #[test]
    fn the_local_catalogue_is_the_contracts_document() {
        let served = LocalCatalog;
        assert_eq!(served.version().expect("read"), catalog().version);
        let names: Vec<String> = served
            .permissions()
            .expect("read")
            .into_iter()
            .map(|permission| permission.name)
            .collect();
        let document: Vec<String> = catalog()
            .permissions
            .iter()
            .map(|permission| permission.name.clone())
            .collect();
        assert_eq!(names, document);
        let evaluator = served.permission("evaluator").expect("read").expect("held");
        assert_eq!(evaluator.operations, vec!["decision.evaluate".to_owned()]);
        assert_eq!(served.permission("ledger-writer").expect("read"), None);
    }
}
