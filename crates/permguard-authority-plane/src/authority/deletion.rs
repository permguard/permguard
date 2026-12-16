// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A deleted tenant's credentials at the Authority Plane (`req1-iam-community.md` Tenants on the
//! volume, deleting a tenant; D-885): once the tenant's grants and memberships are revoked, and
//! under the deletion's right, every token of the tenant is revoked, every service account of it
//! deleted, and its `data/tenants/<tenant>/{accounts, tokens}/` removed, on a volume and on
//! `postgresql-s3` alike. A credential never outlives its tenant.
//!
//! | Step                                   | How                                                       |
//! | -------------------------------------- | --------------------------------------------------------- |
//! | no entry left that names the tenant    | else `deletion_incomplete`: steps 1 and 5 come first; the deletion's own `gc.manage` aside |
//! | each account's deletion recorded       | a security mutation, `authority.account.recorded`, so `restore reconcile` deletes it again |
//! | every token of the tenant revoked      | `INVALID` in its status list, in the same operation       |
//! | the tenant's accounts gone             | their rows, or their directory, whole                     |
//! | the tenant's tokens gone               | once every one has expired: a revoked token's list entry is read from it; the lists stay the space's |
//!
//! The fixed tenants, `administration` and `application`, are never deleted. Run again, it finds
//! nothing more to record or revoke, removes what a crash left, and forgets the tokens expired
//! since: a run past the tenant's longest token removes everything.

use permguard_core::authz::{Selector, operations};
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::Tenant;
use permguard_host::operations::mutation::Applied;
use serde::{Deserialize, Serialize};

use super::{Authority, Refusal, failure, refusal_of, unavailable};
use crate::accounts::recorded::AccountMutation;
use crate::accounts::{self, AccountsError};
use crate::tokens::{self, status};

/// The operation that deletes a tenant's credentials, and the phased action it records.
const DELETE: (&str, &str) = ("authority.tenant.delete", super::actions::DELETED);

/// What deleting a tenant's credentials did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRemoved {
    /// The service accounts deleted.
    pub accounts: usize,
    /// The tokens revoked by this run.
    pub tokens_revoked: u64,
    /// The tokens forgotten, each revoked or expired.
    pub tokens_forgotten: usize,
}

/// The tenant `selector` names, when it names one.
fn named(selector: &Selector) -> Option<Tenant> {
    match selector {
        Selector::Exactly(resource) | Selector::Under(resource) => resource.tenant(),
        Selector::Native { tenant, .. } => Some(*tenant),
        Selector::EveryTenant { .. } => None,
    }
}

impl Authority {
    /// Why `tenant`'s credentials cannot be deleted now: an entry of the rights table still names
    /// it, by its key under the tenant's branches or by a selector inside it that gives more than
    /// the deletion's own right, `gc.manage`; `None` when they can.
    pub fn tenant_deletion_blocked(&self, tenant: Tenant) -> Result<Option<String>, Refusal> {
        let entries = self.rights().entries().map_err(unavailable)?;
        let naming: Vec<String> = entries
            .iter()
            .filter(|entry| {
                entry.owner() == Some(tenant)
                    || entry.grants.iter().any(|grant| {
                        grant.scopes.iter().any(|scope| {
                            named(scope.0.selector()) == Some(tenant)
                                && scope
                                    .0
                                    .operations()
                                    .iter()
                                    .any(|operation| *operation != operations::GC_MANAGE)
                        })
                    })
            })
            .map(|entry| entry.identifier.to_string())
            .collect();
        Ok((!naming.is_empty()).then(|| {
            format!(
                "rights entries still name the tenant: {}; remove them, and the member scopes \
                 of the Data Planes' entries, first",
                naming.join(", ")
            )
        }))
    }

    /// What `tenant` holds here: its service accounts, and its tokens not yet expired.
    pub fn tenant_holds(&self, tenant: Tenant) -> Result<(usize, usize), Refusal> {
        let accounts = self.accounts.list(tenant).map_err(refusal_of)?.len();
        let tokens = self
            .registry
            .live_tokens(self.now())
            .map_err(|error| unavailable(error.to_string()))?
            .iter()
            .filter(|token| tokens::tenant_of(&token.subject) == tenant)
            .count();
        Ok((accounts, tokens))
    }

    /// Deletes `tenant`'s credentials, as `by` asks: each account's deletion recorded and every
    /// token of the tenant revoked in one operation, then the tenant's accounts and tokens removed.
    /// The caller checked [`Self::tenant_deletion_blocked`] under the deletion's right.
    pub fn delete_tenant(&self, tenant: Tenant, by: &str) -> Result<TenantRemoved, Refusal> {
        accounts::removable(tenant).map_err(refusal_of)?;
        let now = self.now();
        let held = self.accounts.list(tenant).map_err(refusal_of)?;
        let target = format!("tenant/{tenant}");
        let (tokens_revoked, _) = self.transact(
            by,
            accounts::DOMAIN,
            DELETE.0,
            DELETE.1,
            &Idempotency::none(),
            &tenant.to_string(),
            &target,
            || Ok::<(), AccountsError>(()),
            |applying| {
                for account in &held {
                    self.account_recorded(
                        applying,
                        by,
                        tenant,
                        &AccountMutation::Deleted {
                            tenant: tenant.to_string(),
                            account: account.name.clone(),
                        },
                    )?;
                }
                let revoked = self.revoke(
                    None,
                    &|token| tokens::tenant_of(&token.subject) == tenant,
                    status::INVALID,
                    by,
                    now,
                )?;
                let revision = self.accounts.revision().map_err(failure)?;
                Ok(Applied {
                    revision,
                    target: Some(target.clone()),
                    value: revoked.count,
                })
            },
            |_| Ok(0),
        )?;
        let accounts = self.accounts.remove_tenant(tenant).map_err(refusal_of)?;
        let tokens_forgotten =
            self.registry
                .remove_tenant(tenant, now)
                .map_err(|error| match error {
                    tokens::TokenError::Invalid(detail) => super::invalid(detail),
                    other => unavailable(other.to_string()),
                })?;
        Ok(TenantRemoved {
            accounts,
            tokens_revoked,
            tokens_forgotten,
        })
    }
}
