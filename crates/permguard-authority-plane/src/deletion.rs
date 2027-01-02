// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Deleting a tenant at the Authority Plane (`req1-iam-community.md` Tenants on the volume,
//! deleting a tenant; D-885): `permguard gc tenant plan` and `run` toward the Authority Plane's
//! space, the Operations API's garbage-collection job `tenant` on
//! `plane/authority/tenant/<tenant>`, under `gc.manage`, the deletion's right, as on a Control
//! Plane.
//!
//! | The run                        | Refused unless                                                  |
//! | ------------------------------ | --------------------------------------------------------------- |
//! | revokes and deletes            | `invalid_argument`: the tenant is not a fixed one               |
//! | the tenant's identities        | `deletion_incomplete`: no assignment names the tenant any more, its grants and memberships revoked before, and every Identity Source of it retired |
//!
//! It runs after the Control Planes' `gc tenant`: the administrator detaches every assignment that
//! names the tenant and retires its Identity Sources (steps 1 and 5) once its grants and
//! memberships are revoked, last; this job then revokes the tenant's tokens and deletes its
//! identities with their assignments (D-089).

use std::sync::Arc;

use permguard_core::Refusal;
use permguard_core::authz::Resource;
use permguard_core::codes;
use permguard_core::identifier::Tenant;
use permguard_host::gc::{GcError, GcJob};
use permguard_host_core::operations::host::{Entry, Report};

use crate::authority::Authority;

/// The job `tenant` of the Authority Plane.
pub struct TenantJob {
    pub authority: Arc<Authority>,
}

/// The tenant `scope` names on this Plane, never a fixed one.
fn tenant_of(scope: &Resource) -> Result<Tenant, GcError> {
    permguard_host::gc::deleted_tenant(scope, crate::PLANE, "the Authority Plane")
}

fn incomplete(why: String) -> GcError {
    GcError::Refused {
        code: codes::iam::DELETION_INCOMPLETE,
        why,
    }
}

fn failed(refusal: Refusal) -> GcError {
    match refusal {
        // Blocked since the run asked: judged again in the deletion's turn.
        Refusal::Api(error) if error.code() == codes::iam::DELETION_INCOMPLETE => {
            incomplete(error.message().to_owned())
        }
        refusal => GcError::Failed(format!("{refusal:?}")),
    }
}

impl TenantJob {
    /// The tenant, once nothing names it any more.
    fn deletable(&self, scope: &Resource) -> Result<Tenant, GcError> {
        let tenant = tenant_of(scope)?;
        if let Some(why) = self
            .authority
            .tenant_deletion_blocked(tenant)
            .map_err(failed)?
        {
            return Err(incomplete(why));
        }
        Ok(tenant)
    }
}

impl GcJob for TenantJob {
    fn plan(&self, scope: &Resource) -> Result<Report, GcError> {
        let tenant = self.deletable(scope)?;
        let (identities, tokens) = self.authority.tenant_holds(tenant).map_err(failed)?;
        Ok(Report {
            entries: vec![Entry {
                resource: scope.to_string(),
                candidates: (identities + tokens) as u64,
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
        let gone = removed.identities + removed.tokens_forgotten;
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
