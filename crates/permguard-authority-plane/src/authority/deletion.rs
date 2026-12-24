// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A deleted tenant's identities at the Authority Plane (`req1-iam-community.md` Tenants on the
//! volume, deleting a tenant; D-089): once nothing names the tenant any more, and under the
//! deletion's right, every token of the tenant is revoked, every identity of it deleted with its
//! assignments, and its tokens forgotten, on a volume and on `postgresql-s3` alike. A token never
//! outlives its tenant.
//!
//! | Step                                      | How                                                       |
//! | ----------------------------------------- | --------------------------------------------------------- |
//! | no assignment names the tenant, no source of it unretired | else `deletion_incomplete`: steps 1 and 5 come first; the deletion's own `gc.manage` aside |
//! | each identity's deletion recorded         | a security mutation, `authority.identities.recorded`, so `restore reconcile` deletes it again |
//! | every token of the tenant revoked         | `INVALID` in its status list, in the same operation       |
//! | the tenant's identities gone              | with their assignments, whole                             |
//! | the tenant's data at rest gone            | its identities' and its retired Identity Sources', on a volume its directories |
//! | the tenant's tokens gone                  | once every one has expired: a revoked token's list entry is read from it; the lists stay the space's |
//!
//! The fixed tenants, `administration` and `application`, are never deleted. Run again, it finds
//! nothing more to record or revoke, and forgets the tokens expired since: a run past the tenant's
//! longest token removes everything.

use permguard_core::authz::{Selector, operations};
use permguard_core::codes;
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::Tenant;
use permguard_core::{ApiError, ErrorClass};
use permguard_host::operations::mutation::Applied;
use serde::{Deserialize, Serialize};

use super::{Authority, ChangeError, Refusal, unavailable};
use crate::identities::{self, actions};
use crate::identity_sources::SourceState;
use crate::tokens::{self, status};

/// The operation that deletes a tenant's identities.
const DELETE: &str = "authority.tenant.delete";

/// What deleting a tenant's identities did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRemoved {
    /// The identities deleted.
    pub identities: usize,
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
    /// Why `tenant`'s identities cannot be deleted now (D-089): an assignment still names it, by
    /// an identity of the tenant or by a selector inside it that gives more than the deletion's
    /// own right, `gc.manage`; or an Identity Source of it is not retired. `None` when they can.
    pub fn tenant_deletion_blocked(&self, tenant: Tenant) -> Result<Option<String>, Refusal> {
        let held = self.identities.all().map_err(unavailable)?;
        let permissions = self.permissions.permissions().map_err(unavailable)?;
        let naming: Vec<String> = held
            .iter()
            .filter(|identity| {
                identity.assignments.iter().any(|assignment| {
                    let Ok(read) = assignment.read(&permissions) else {
                        return true;
                    };
                    (identity.tenant == tenant || named(read.selector()) == Some(tenant))
                        && read
                            .operations()
                            .iter()
                            .any(|operation| *operation != operations::GC_MANAGE)
                })
            })
            .map(|identity| identity.reference().to_string())
            .collect();
        let sources: Vec<String> = self
            .identity_sources
            .of_tenant(tenant)
            .map_err(unavailable)?
            .into_iter()
            .filter(|source| source.state != SourceState::Retired)
            .map(|source| source.name)
            .collect();
        let mut why = Vec::new();
        if !naming.is_empty() {
            why.push(format!(
                "assignments still name the tenant: {}; detach them, and the member assignments \
                 of the Data Planes' identities, first",
                naming.join(", ")
            ));
        }
        if !sources.is_empty() {
            why.push(format!(
                "Identity Sources of the tenant are not retired: {}; retire them first",
                sources.join(", ")
            ));
        }
        Ok((!why.is_empty()).then(|| why.join("; ")))
    }

    /// What `tenant` holds here: its identities, and its tokens not yet expired.
    pub fn tenant_holds(&self, tenant: Tenant) -> Result<(usize, usize), Refusal> {
        let identities = self
            .identities
            .of_tenant(tenant)
            .map_err(unavailable)?
            .len();
        let tokens = self
            .registry
            .live_tokens(self.now())
            .map_err(|error| unavailable(error.to_string()))?
            .iter()
            .filter(|token| tokens::tenant_of(&token.subject) == tenant)
            .count();
        Ok((identities, tokens))
    }

    /// Deletes `tenant`'s identities, as `by` asks: each identity's deletion recorded and every
    /// token of the tenant revoked in one operation, then the tenant's tokens forgotten. The caller
    /// checked [`Self::tenant_deletion_blocked`] under the deletion's right.
    pub fn delete_tenant(&self, tenant: Tenant, by: &str) -> Result<TenantRemoved, Refusal> {
        if matches!(tenant, Tenant::Administration | Tenant::Application) {
            return Err(Refusal::Api(ApiError::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                format!("`{tenant}` is a fixed tenant: it is never deleted"),
            )));
        }
        let now = self.now();
        let target = format!("tenant/{tenant}");
        let removed = self
            .identities
            .of_tenant(tenant)
            .map_err(unavailable)?
            .len();
        let (tokens_revoked, _) = self.transact(
            by,
            identities::DOMAIN,
            DELETE,
            actions::DELETED,
            &Idempotency::none(),
            &tenant.to_string(),
            &target,
            || Ok::<(), ChangeError>(()),
            |applying| {
                let (_, mut revoked) = self.remove_identities_of(applying, by, tenant, now)?;
                let rest = self.revoke(
                    None,
                    &|token| tokens::tenant_of(&token.subject) == tenant,
                    status::INVALID,
                    by,
                    now,
                )?;
                revoked.count += rest.count;
                let revision = self
                    .identities
                    .revision()
                    .map_err(|error| super::failure(ChangeError::from(error)))?;
                Ok(Applied {
                    revision,
                    target: Some(target.clone()),
                    value: revoked.count,
                })
            },
            |_| Ok(0),
        )?;
        // Nothing of the tenant is left to record: its identities and its retired sources go
        // whole, its directories with them.
        self.identities.remove_tenant(tenant).map_err(unavailable)?;
        self.identity_sources
            .remove_tenant(tenant)
            .map_err(unavailable)?;
        let tokens_forgotten =
            self.registry
                .remove_tenant(tenant, now)
                .map_err(|error| match error {
                    tokens::TokenError::Invalid(detail) => super::invalid(detail),
                    other => unavailable(other.to_string()),
                })?;
        Ok(TenantRemoved {
            identities: removed,
            tokens_revoked,
            tokens_forgotten,
        })
    }
}
