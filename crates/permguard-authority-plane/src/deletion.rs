// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Deleting a tenant at the Authority Plane (`req1-iam-community.md` Tenants on the volume,
//! deleting a tenant; D-885): `permguard gc tenant plan` and `run` toward the Authority Plane's
//! space, the Host API's garbage-collection job `tenant` on `plane/authority/tenant/<tenant>`,
//! under `gc.manage`, the deletion's right, as on a Control Plane.
//!
//! | The run                        | Refused unless                                                  |
//! | ------------------------------ | --------------------------------------------------------------- |
//! | revokes and deletes            | `invalid_argument`: the tenant is not a fixed one               |
//! | the tenant's credentials       | `deletion_incomplete`: no rights entry names the tenant any more, its grants and memberships revoked before |
//!
//! It runs after the Control Planes' `gc tenant`: the administrator removes every entry that names
//! the tenant (steps 1 and 5) once its grants and memberships are revoked, last; this job then
//! revokes the tenant's tokens, deletes its service accounts and removes their data.

use std::sync::Arc;

use permguard_core::authz::Resource;
use permguard_core::codes;
use permguard_core::identifier::Tenant;
use permguard_host::gc::{Entry, GcError, GcJob, Report};

use crate::authority::Authority;

/// The job `tenant` of the Authority Plane.
pub struct TenantJob {
    pub authority: Arc<Authority>,
}

/// The tenant `scope` names: `plane/authority/tenant/<tenant>`, never a fixed one.
fn tenant_of(scope: &Resource) -> Result<Tenant, GcError> {
    let tenant = match scope {
        Resource::Tenant { plane, tenant } if plane == crate::PLANE => *tenant,
        other => {
            return Err(GcError::Refused {
                code: codes::common::INVALID_ARGUMENT,
                why: format!(
                    "the job deletes a tenant of the Authority Plane, `plane/{}/tenant/<tenant>`, \
                     not `{other}`",
                    crate::PLANE
                ),
            });
        }
    };
    if matches!(tenant, Tenant::Administration | Tenant::Application) {
        return Err(GcError::Refused {
            code: codes::common::INVALID_ARGUMENT,
            why: format!("`{tenant}` is a fixed tenant: it is never deleted"),
        });
    }
    Ok(tenant)
}

fn failed(refusal: crate::authority::Refusal) -> GcError {
    GcError::Failed(format!("{refusal:?}"))
}

impl TenantJob {
    /// The tenant, once no entry of the rights table names it.
    fn deletable(&self, scope: &Resource) -> Result<Tenant, GcError> {
        let tenant = tenant_of(scope)?;
        if let Some(why) = self
            .authority
            .tenant_deletion_blocked(tenant)
            .map_err(failed)?
        {
            return Err(GcError::Refused {
                code: codes::iam::DELETION_INCOMPLETE,
                why,
            });
        }
        Ok(tenant)
    }
}

impl GcJob for TenantJob {
    fn plan(&self, scope: &Resource) -> Result<Report, GcError> {
        let tenant = self.deletable(scope)?;
        let (accounts, tokens) = self.authority.tenant_holds(tenant).map_err(failed)?;
        Ok(Report {
            entries: vec![Entry {
                resource: scope.to_string(),
                candidates: (accounts + tokens) as u64,
                ..Entry::default()
            }],
            ..Report::default()
        })
    }

    fn run(&self, scope: &Resource, plan_id: &str) -> Result<Report, GcError> {
        let tenant = self.deletable(scope)?;
        let removed = self
            .authority
            .delete_tenant(tenant, &format!("gc.tenant {plan_id}"))
            .map_err(failed)?;
        let gone = removed.accounts + removed.tokens_forgotten;
        Ok(Report {
            entries: vec![Entry {
                resource: scope.to_string(),
                candidates: gone as u64,
                removed: gone as u64,
                ..Entry::default()
            }],
            ..Report::default()
        })
    }
}
