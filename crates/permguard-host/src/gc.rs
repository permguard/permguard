// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The garbage-collection jobs a Plane provides to the Operations API (WP-7.11b,
//! `7-contracts/8-contract-operations-peer-apis.md` lifecycle, configuration and operations).
//!
//! The Host owns the plan receipt, its consumption and the audit of `POST /host/v1/gc/{job}/plan`
//! and `…/run`; the Plane that declared a job only answers what its sweep would remove and what
//! it removed. A job is one of a closed set, provided by one Plane.
//!
//! | Job       | Plane         | Receipt operation | Sweeps                                             |
//! | --------- | ------------- | ----------------- | -------------------------------------------------- |
//! | `objects` | Control Plane | `gc.objects`      | the objects no ref, pin, hold or grace keeps       |
//! | `tenant`  | Control Plane | `gc.tenant`       | a deleted tenant's data, leaving its tombstone     |

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use permguard_core::authz::Resource;
use permguard_core::identifier::Identifier;

use crate::operations::plan;

/// The Control Plane's object sweep.
pub const OBJECTS: &str = "objects";

/// The Control Plane's deletion of a tenant's data (`req1-iam-community.md`, Tenants on the
/// volume, step 6), on `plane/control/tenant/<tenant>`.
pub const TENANT: &str = "tenant";
/// Every job the Operations API plans and runs.
pub const JOBS: &[&str] = &[OBJECTS, TENANT];

/// The most resources a report lists one by one: the rest are counted in
/// [`Report::omitted`], so an answer stays one journal entry a retry is answered from.
pub const MAX_ENTRIES: usize = 256;

/// The operation a receipt of `job` names, for a job the Host knows.
pub fn plan_operation(job: &str) -> Option<&'static str> {
    match job {
        OBJECTS => Some(plan::GC_OBJECTS),
        TENANT => Some(plan::GC_TENANT),
        _ => None,
    }
}

/// Objects a sweep kept for one reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    /// `reachable`, `pinned`, `grace`, `held` or `bound`.
    pub reason: String,
    pub count: u64,
}

/// What a sweep would remove, or removed, in one resource, and what it kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// The resource, as a grant names it.
    pub resource: String,
    /// What the sweep found removable.
    pub candidates: u64,
    pub candidate_bytes: u64,
    /// What it removed: zero for a plan.
    pub removed: u64,
    pub removed_bytes: u64,
    pub kept: Vec<Kept>,
}

/// What a job's plan or run answers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub entries: Vec<Entry>,
    /// The resource a run stopped in at its bound: what a later run removes.
    #[serde(default)]
    pub resumes_at: Option<String>,
    /// The resources the job could not read, and why: nothing of them was removed.
    #[serde(default)]
    pub skipped: Vec<String>,
    /// Resources past [`MAX_ENTRIES`] the report does not list, their counts still in the
    /// Plane's own record.
    #[serde(default)]
    pub omitted: u64,
}

/// Why a job did not plan or run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GcError {
    /// The scope names nothing the Plane holds: no zone or ledger of it.
    NotFound(String),
    /// The job could not read what it sweeps.
    Failed(String),
    /// The job refuses the scope now, with a stable code: `deletion_incomplete` for a tenant whose
    /// deletion is not complete, `invalid_argument` for one that is never deleted.
    Refused { code: &'static str, why: String },
}

impl std::fmt::Display for GcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(why) | Self::Failed(why) | Self::Refused { why, .. } => f.write_str(why),
        }
    }
}

/// The tenant a `tenant` job's `scope` names on the Plane `plane`, `plane/<plane>/tenant/<tenant>`,
/// never a fixed one: `administration` and `application` are never deleted (Tenants on the
/// volume). `what` names the Plane in the refusal.
pub fn deleted_tenant(
    scope: &Resource,
    plane: &str,
    what: &str,
) -> Result<permguard_core::identifier::Tenant, GcError> {
    use permguard_core::identifier::Tenant;
    let tenant = match scope {
        Resource::Tenant {
            plane: named,
            tenant,
        } if named == plane => *tenant,
        other => {
            return Err(GcError::Refused {
                code: permguard_core::codes::common::INVALID_ARGUMENT,
                why: format!(
                    "the job deletes a tenant of {what}, `plane/{plane}/tenant/<tenant>`, not \
                     `{other}`"
                ),
            });
        }
    };
    if matches!(tenant, Tenant::Administration | Tenant::Application) {
        return Err(GcError::Refused {
            code: permguard_core::codes::common::INVALID_ARGUMENT,
            why: format!("`{tenant}` is a fixed tenant: it is never deleted"),
        });
    }
    Ok(tenant)
}

/// A job a Plane provides. `scope` is the Plane, or a zone or ledger of it, as the plan named it.
pub trait GcJob: Send + Sync {
    /// What a run would remove now, and what it would keep and why. Changes nothing.
    fn plan(&self, scope: &Resource) -> Result<Report, GcError>;

    /// Sweeps `scope` now, under every recheck the background pass makes and within its bound,
    /// serialized with it; `plan_id` names the plan it runs in the Plane's own record. Called
    /// off the async workers, and outside any Host operation.
    fn run(&self, scope: &Resource, plan_id: &str) -> Result<Report, GcError>;
}

/// The jobs the Planes provide: filled at registration, read by the Operations API. Each Plane of a
/// kind provides the jobs it declared in its own space, so a Host running several of one kind holds
/// a job once per space (`req1-iam-community.md` Host Space Capabilities, Mutations and jobs).
#[derive(Default)]
pub struct Jobs(Mutex<BTreeMap<&'static str, Vec<Provider>>>);

/// The Plane that provides a job, the space it runs in, and its handler.
#[derive(Clone)]
struct Provider {
    plane: String,
    space: Option<Identifier>,
    handler: Arc<dyn GcJob>,
}

/// Why no Plane answers for a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unprovided {
    /// No Plane provides it, or none in the space named.
    Missing,
    /// Several spaces provide it, and the call named none of them.
    Ambiguous(Vec<Identifier>),
}

impl std::fmt::Debug for Jobs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let jobs = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_tuple("Jobs")
            .field(&jobs.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Jobs {
    /// `plane`, in the space `space` when it runs in one, provides `job` with `handler`; a job is
    /// provided once in each space, and by a Plane of no space once for its kind.
    pub fn provide(
        &self,
        job: &'static str,
        plane: &str,
        space: Option<&Identifier>,
        handler: Arc<dyn GcJob>,
    ) -> Result<(), String> {
        let mut jobs = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let providers = jobs.entry(job).or_default();
        if let Some(first) = providers.iter().find(|provider| {
            provider.plane == plane
                && (provider.space.is_none() || space.is_none() || provider.space.as_ref() == space)
        }) {
            return Err(format!(
                "the gc job `{job}` is provided by `{}` already",
                first.plane
            ));
        }
        providers.push(Provider {
            plane: plane.to_owned(),
            space: space.cloned(),
            handler,
        });
        Ok(())
    }

    /// The Plane that provides `job`, and its handler: the one of the space `space` when the call
    /// names one; else the one of the Plane `plane` names, the scope's, when the call names one and
    /// that Plane provides it; the only one otherwise. A Control Plane and the Authority Plane each provide `tenant`, each for
    /// its own Plane's tenants.
    pub fn get(
        &self,
        job: &str,
        space: Option<&Identifier>,
        plane: Option<&str>,
    ) -> Result<(String, Arc<dyn GcJob>), Unprovided> {
        let jobs = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let providers = jobs.get(job).map_or(&[][..], Vec::as_slice);
        let chosen: Vec<&Provider> = match (space, plane) {
            (Some(space), _) => providers
                .iter()
                .filter(|provider| provider.space.as_ref() == Some(space))
                .collect(),
            (None, Some(plane)) if providers.iter().any(|provider| provider.plane == plane) => {
                providers
                    .iter()
                    .filter(|provider| provider.plane == plane)
                    .collect()
            }
            // No Plane of the scope provides it: the one that does is named, and refuses a scope
            // outside its own Plane.
            (None, _) => providers.iter().collect(),
        };
        match chosen.as_slice() {
            [] => Err(Unprovided::Missing),
            [one] => Ok((one.plane.clone(), Arc::clone(&one.handler))),
            several => Err(Unprovided::Ambiguous(
                several
                    .iter()
                    .filter_map(|provider| provider.space.clone())
                    .collect(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    struct Nothing;

    impl GcJob for Nothing {
        fn plan(&self, _scope: &Resource) -> Result<Report, GcError> {
            Err(GcError::NotFound("nothing".to_owned()))
        }

        fn run(&self, _scope: &Resource, _plan_id: &str) -> Result<Report, GcError> {
            Err(GcError::NotFound("nothing".to_owned()))
        }
    }

    fn identifier(name: &str) -> Identifier {
        Identifier::parse(&format!(
            "permguard://acme.com/global/eu-west-1/control-plane/{name}"
        ))
        .expect("an identifier")
    }

    /// Host Space Capabilities, Mutations and jobs: each Plane of a kind provides its jobs in its
    /// own space; a call reaches the one of the space it names, and one that names none reaches a
    /// job only one space provides, never a guess among several.
    #[test]
    fn sec_018_each_space_provides_its_own_jobs() {
        let jobs = Jobs::default();
        let (billing, payments) = (identifier("billing"), identifier("payments"));
        jobs.provide(TENANT, "control", Some(&billing), Arc::new(Nothing))
            .expect("billing's");
        assert_eq!(
            jobs.get(TENANT, None, None).map(|(plane, _)| plane),
            Ok("control".to_owned()),
            "one space provides it"
        );
        jobs.provide(TENANT, "control", Some(&payments), Arc::new(Nothing))
            .expect("payments' too, in its own space");
        jobs.provide(TENANT, "control", Some(&billing), Arc::new(Nothing))
            .expect_err("once in each space");
        jobs.provide(TENANT, "control", None, Arc::new(Nothing))
            .expect_err("never beside spaces, in none");
        assert!(
            jobs.get(TENANT, Some(&billing), None).is_ok(),
            "the space named"
        );
        assert!(matches!(
            jobs.get(TENANT, None, None),
            Err(Unprovided::Ambiguous(spaces)) if spaces == vec![billing.clone(), payments.clone()]
        ));
        assert!(matches!(
            jobs.get(TENANT, Some(&identifier("other")), None),
            Err(Unprovided::Missing)
        ));
        assert!(matches!(
            jobs.get(OBJECTS, None, None),
            Err(Unprovided::Missing)
        ));
    }

    /// Tenants on the volume, deleting a tenant (D-885): a Control Plane and the Authority Plane
    /// each provide `tenant`; a call that names no space reaches the one of the Plane its scope
    /// names, and a guess between them never.
    #[test]
    fn sec_039_a_call_naming_no_space_reaches_the_job_of_its_scopes_plane() {
        let jobs = Jobs::default();
        let authority = Identifier::parse("permguard://acme.com/global/eu-west-1/authority-plane")
            .expect("an identifier");
        jobs.provide(
            TENANT,
            "control",
            Some(&identifier("billing")),
            Arc::new(Nothing),
        )
        .expect("the Control Plane's");
        jobs.provide(TENANT, "authority", Some(&authority), Arc::new(Nothing))
            .expect("the Authority Plane's");
        assert!(matches!(
            jobs.get(TENANT, None, None),
            Err(Unprovided::Ambiguous(_))
        ));
        for plane in ["control", "authority"] {
            assert_eq!(
                jobs.get(TENANT, None, Some(plane)).map(|(held, _)| held),
                Ok(plane.to_owned())
            );
        }
        assert!(matches!(
            jobs.get(TENANT, None, Some("data")),
            Err(Unprovided::Ambiguous(_))
        ));
    }
}
