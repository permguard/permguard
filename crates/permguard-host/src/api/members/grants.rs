// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The grants of a coordinating space on the Operations API (`req1-iam-community.md` Grants and
//! delegation; `GrantService`), each call under a token whose `aud` is that space (`--space`).
//! They keep the contract of every management API (Management APIs): a list is paginated, a
//! change takes an idempotency key and, on a grant that exists, the revision it read, and answers
//! how far it went.
//!
//! | Route                                         | Operation         | Answer                              |
//! | --------------------------------------------- | ----------------- | ----------------------------------- |
//! | `POST /host/v1/members/grants`                | `members.grant`   | the grant                           |
//! | `GET /host/v1/members/grants`                 | `membership.read` | the grants, a page                  |
//! | `GET /host/v1/members/grants/{id}`            | `membership.read` | the grant                           |
//! | `POST …/grants/{id}/suspend`, `resume`, `revoke` | `members.revoke` | the grant, what the change reached |

use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::Uuid;
use serde::{Deserialize, Serialize};

use permguard_core::authz::{Actor, operations};
use permguard_core::{ErrorClass, codes};

use super::{HostApi, MembershipService, Mutation, Refusal, TaskView, failure, invalid, profile};
use super::{id_of, rfc3339, selector, tasks, time};
use crate::membership::grants::{GrantChange, HeldGrant, NewGrant};
use crate::membership::record::{Admits, Approval, Role, TaskType};
use crate::membership::{
    AUDIT_GRANT_RESUMED, AUDIT_GRANT_REVOKED, AUDIT_GRANT_SUSPENDED, AUDIT_GRANTED, AUDIT_REVOKED,
    DOMAIN, GRANT, GRANT_RESUME, GRANT_REVOKE, GRANT_SUSPEND, REVOKE_RUN,
};
use crate::operations::mutation::Applied;

/// A page of a list: 100 when unset, at most 1 000.
const PAGE_DEFAULT: usize = 100;
const PAGE_MAX: usize = 1_000;

/// The size of a page `page_size` asks (Management APIs, List): 100 when absent or zero, refused
/// above 1 000.
pub(super) fn page_size(page_size: Option<usize>) -> Result<usize, Refusal> {
    match page_size {
        None | Some(0) => Ok(PAGE_DEFAULT),
        Some(size) if size <= PAGE_MAX => Ok(size),
        Some(_) => Err(invalid(format!("`page_size` is at most {PAGE_MAX}"))),
    }
}

/// `POST /host/v1/members/grants`: `host members grants create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGrant {
    /// The request's idempotency key: `Idempotency-Key` over REST, `idempotency_key` over gRPC.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The grant it is made under; none for a grant made inside the maker's own right.
    #[serde(default)]
    pub parent: Option<String>,
    /// An identifier prefix ending with `/`, or one identifier.
    pub prefix: String,
    pub selector: String,
    pub tasks: Vec<TaskView>,
    /// `automatic` or `manual`.
    pub approval: String,
    #[serde(default)]
    pub auto_approve_limit: Option<u64>,
    #[serde(default)]
    pub max_instances: Option<u64>,
    /// 1 when absent: no grant of a grant.
    #[serde(default)]
    pub max_depth: Option<u64>,
    /// RFC 3339; required with `automatic`.
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default)]
    pub min_assurance: Option<String>,
}

/// `POST /host/v1/members/grants/{id}/suspend`, `resume` or `revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeGrant {
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The grant's revision the caller read.
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

/// One grant, as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantView {
    pub grant_id: String,
    pub parent: Option<String>,
    pub prefix: String,
    pub selector: String,
    pub tasks: Vec<TaskView>,
    pub approval: String,
    pub auto_approve_limit: Option<u64>,
    pub max_instances: Option<u64>,
    pub max_depth: u64,
    pub expires: Option<String>,
    pub min_assurance: Option<String>,
    /// `active`, `suspended`, `revoked` or `expired`.
    pub status: String,
    pub revision: u64,
    pub created_at: String,
    /// Who made it: its identifier, and the Authority Plane that vouched for it.
    pub created_by: String,
    pub issuer: Option<String>,
}

impl GrantView {
    fn of(held: &HeldGrant, now: u64) -> Self {
        let grant = &held.grant;
        Self {
            grant_id: Uuid::from_bytes(grant.grant_id).to_string(),
            parent: grant
                .parent
                .as_ref()
                .map(|id| Uuid::from_bytes(*id).to_string()),
            prefix: grant.admits.to_string(),
            selector: grant.selector.to_string(),
            tasks: grant.tasks.iter().map(TaskView::from).collect(),
            approval: grant.approval.as_str().to_owned(),
            auto_approve_limit: grant.auto_approve_limit,
            max_instances: grant.max_instances,
            max_depth: grant.max_depth,
            expires: grant.expires.map(rfc3339),
            min_assurance: grant.min_assurance.map(|min| min.as_str().to_owned()),
            status: held.shown(now).to_owned(),
            revision: held.revision,
            created_at: rfc3339(grant.created_at),
            created_by: grant.created_by.clone(),
            issuer: grant.issuer.clone(),
        }
    }
}

/// `GET /host/v1/members/grants`: a page of the space's grants, by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grants {
    pub grants: Vec<GrantView>,
    /// Where the next page starts; empty on the last.
    pub next_page_token: String,
}

/// What every change of a management API answers (Management APIs): how far it went. A grant and
/// a membership take effect where they are committed, at their coordinator, so their propagation
/// is `complete` at commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAnswer {
    pub operation_id: String,
    pub state: String,
    pub revision: u64,
    pub tokens_revoked: u64,
    pub propagation: String,
    /// RFC 3339, with a `bounded` propagation only: none for a grant.
    pub bounded_at: Option<String>,
    pub witnessed: bool,
}

impl ManagementAnswer {
    pub(super) fn committed(operation_id: String, revision: u64) -> Self {
        Self {
            operation_id,
            state: "committed".to_owned(),
            revision,
            tokens_revoked: 0,
            propagation: "complete".to_owned(),
            bounded_at: None,
            witnessed: false,
        }
    }
}

/// What a grant's creation or change answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantChanged {
    pub answer: ManagementAnswer,
    pub grant: GrantView,
    /// The grants and memberships under it the change reached, this one excluded; none for a
    /// create.
    pub grants_affected: u64,
    pub memberships_affected: u64,
}

fn approval_of(text: &str) -> Result<Approval, Refusal> {
    text.parse()
        .map_err(|error: permguard_host_core::records::RecordError| invalid(error.0))
}

impl HostApi {
    /// Refuses, before anything of the request is read, a caller that holds `operation` nowhere on
    /// a Plane's tree a grant may lie in: nobody is answered `401`, a stranger `403`.
    pub(super) fn holds_anywhere(&self, actor: &Actor, operation: &str) -> Result<(), Refusal> {
        let denied = match self.authorization.may_act_under(
            actor,
            operation,
            &permguard_core::authz::Resource::plane("control"),
        ) {
            Ok(()) => return Ok(()),
            Err(denial) => denial,
        };
        self.authorization
            .may_act_under(
                actor,
                operation,
                &permguard_core::authz::Resource::plane("data"),
            )
            .map_err(|_| Refusal::from(denied))
    }

    /// The grant `id` of `side`, or `grant_unknown`.
    fn held_grant(side: &MembershipService, id: &[u8; 16]) -> Result<HeldGrant, Refusal> {
        side.store.grant(id).ok_or_else(|| {
            Refusal::new(
                ErrorClass::NotFound,
                codes::host::GRANT_UNKNOWN,
                format!("no grant `{}`", Uuid::from_bytes(*id)),
            )
        })
    }

    /// `POST /host/v1/members/grants`: a grant made under `members.grant` on its whole selector,
    /// with no parent inside the selector of that right, under a parent inside the parent on
    /// every dimension (Grants and delegation).
    pub async fn create_grant(
        &self,
        actor: &Actor,
        create: CreateGrant,
    ) -> Result<GrantChanged, Refusal> {
        self.holds_anywhere(actor, operations::MEMBERS_GRANT)?;
        let side = self.memberships_now_of(actor)?;
        let selector = selector(&create.selector)?;
        let admitted = self.admit_selector(actor, operations::MEMBERS_GRANT, &selector)?;
        let principal = admitted.principal.clone();
        let offered = tasks(&create.tasks)?;
        // `zone.secrets` is offered only by a Host that serves it (BUG-0096): an approval would
        // refuse it `task_unserved` otherwise.
        for task in offered
            .iter()
            .filter(|task| task.task_type == TaskType::ZoneSecrets)
        {
            if !side
                .capabilities
                .acts(task.task_type, task.version, Role::Coordinator)
            {
                return Err(Refusal::new(
                    ErrorClass::Validation,
                    codes::host::TASK_UNSERVED,
                    format!(
                        "this Host serves no `{}` version {} as a coordinator: it cannot grant it",
                        task.task_type.as_str(),
                        task.version
                    ),
                ));
            }
        }
        offered.iter().try_for_each(super::check_ship_floor)?;
        let new = NewGrant {
            parent: create.parent.as_deref().map(id_of).transpose()?,
            admits: Admits::parse(&create.prefix).map_err(|error| {
                Refusal::new(ErrorClass::Validation, error.code(), error.to_string())
            })?,
            selector,
            tasks: offered,
            approval: approval_of(&create.approval)?,
            auto_approve_limit: create.auto_approve_limit,
            max_instances: create.max_instances,
            max_depth: create.max_depth,
            expires: create
                .expires
                .as_deref()
                .map(|text| time(text, "expires"))
                .transpose()?,
            min_assurance: create.min_assurance.as_deref().map(profile).transpose()?,
        };
        let mutation = Mutation {
            idempotency: create.idempotency.clone(),
            expected_revision: None,
        };
        let now = self.time.now_secs();
        self.transact(
            DOMAIN,
            &principal,
            GRANT,
            AUDIT_GRANTED,
            &mutation,
            &create,
            None,
            || Ok(()),
            |applying| {
                let grant = side
                    .store
                    .check_grant(&side.space, new.clone(), &principal, now)
                    .map_err(failure)?;
                side.store
                    .record_grant(applying, &grant, now)
                    .map_err(failure)?;
                let held = HeldGrant {
                    grant,
                    status: crate::membership::grants::GrantStatus::Active,
                    revision: 1,
                    updated_at: now,
                };
                Ok(Applied {
                    revision: 1,
                    target: Some(Uuid::from_bytes(held.grant.grant_id).to_string()),
                    value: GrantChanged {
                        answer: ManagementAnswer::committed(applying.operation_id().to_string(), 1),
                        grant: GrantView::of(&held, now),
                        grants_affected: 0,
                        memberships_affected: 0,
                    },
                })
            },
            |operation_id, revision, target| {
                let id = target
                    .as_deref()
                    .map(id_of)
                    .transpose()?
                    .ok_or_else(|| invalid("the grant made is not named"))?;
                Ok(GrantChanged {
                    answer: ManagementAnswer::committed(operation_id.to_string(), revision),
                    grant: GrantView::of(&Self::held_grant(side, &id)?, now),
                    grants_affected: 0,
                    memberships_affected: 0,
                })
            },
        )
    }

    /// `GET /host/v1/members/grants?status=&page_size=&page_token=`: the space's grants by id,
    /// a page at a time.
    pub fn grants(
        &self,
        actor: &Actor,
        status: Option<&str>,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<Grants, Refusal> {
        // `membership.read` on the space's selector (Grants and delegation): held somewhere in
        // its trees, and each grant listed only where its holder reads its whole selector.
        self.holds_anywhere(actor, operations::MEMBERSHIP_READ)?;
        let _permit = self.bounds.admit(&actor.principal()?)?;
        let side = self.memberships_now_of(actor)?;
        if let Some(status) = status
            && !["active", "suspended", "revoked", "expired"].contains(&status)
        {
            return Err(invalid(format!(
                "`{status}` is not a grant status: `active`, `suspended`, `revoked` or `expired`"
            )));
        }
        let size = self::page_size(page_size)?;
        let after = page_token
            .filter(|token| !token.is_empty())
            .map(id_of)
            .transpose()?;
        let now = self.time.now_secs();
        let mut listed: Vec<GrantView> = side
            .store
            .grants()
            .iter()
            .filter(|held| after.is_none_or(|after| held.grant.grant_id > after))
            .filter(|held| status.is_none_or(|status| held.shown(now) == status))
            .filter(|held| {
                self.authorization
                    .authorize_selector(actor, operations::MEMBERSHIP_READ, &held.grant.selector)
                    .is_ok()
            })
            .take(size + 1)
            .map(|held| GrantView::of(held, now))
            .collect();
        let next_page_token = if listed.len() > size {
            listed.truncate(size);
            listed
                .last()
                .map(|view| view.grant_id.clone())
                .unwrap_or_default()
        } else {
            String::new()
        };
        Ok(Grants {
            grants: listed,
            next_page_token,
        })
    }

    /// `GET /host/v1/members/grants/{id}`.
    pub fn grant(&self, actor: &Actor, id: &str) -> Result<GrantView, Refusal> {
        self.holds_anywhere(actor, operations::MEMBERSHIP_READ)?;
        let side = self.memberships_now_of(actor)?;
        let held = Self::held_grant(side, &id_of(id)?)?;
        let _admitted =
            self.admit_selector(actor, operations::MEMBERSHIP_READ, &held.grant.selector)?;
        Ok(GrantView::of(&held, self.time.now_secs()))
    }

    /// `POST /host/v1/members/grants/{id}/suspend`, `resume` or `revoke`, under `members.revoke` on
    /// the grant's selector. A suspension stops every grant and membership under it at its next
    /// check until resumed; a revocation is for good, every grant under it revoked and every
    /// membership under them revoked, its leases withdrawn and sessions closed.
    pub async fn change_grant(
        &self,
        actor: &Actor,
        id: &str,
        change: GrantChange,
        request: ChangeGrant,
    ) -> Result<GrantChanged, Refusal> {
        self.holds_anywhere(actor, operations::MEMBERS_REVOKE)?;
        let side = self.memberships_now_of(actor)?;
        let grant_id = id_of(id)?;
        let held = Self::held_grant(side, &grant_id)?;
        let admitted =
            self.admit_selector(actor, operations::MEMBERS_REVOKE, &held.grant.selector)?;
        let principal = admitted.principal.clone();
        let (operation, action) = match change {
            GrantChange::Suspend => (GRANT_SUSPEND, AUDIT_GRANT_SUSPENDED),
            GrantChange::Resume => (GRANT_RESUME, AUDIT_GRANT_RESUMED),
            GrantChange::Revoke => (GRANT_REVOKE, AUDIT_GRANT_REVOKED),
        };
        let now = self.time.now_secs();
        let mutation = Mutation {
            idempotency: request.idempotency.clone(),
            expected_revision: request.expected_revision,
        };
        let changed = self.transact(
            DOMAIN,
            &principal,
            operation,
            action,
            &mutation,
            &(id, &request),
            Some(id.to_owned()),
            || Ok(()),
            |applying| {
                let (grants, memberships) = side
                    .store
                    .check_grant_change(&grant_id, change, request.expected_revision, now)
                    .map_err(failure)?;
                side.store
                    .change_grant(applying, &grant_id, change, now)
                    .map_err(failure)?;
                let revision = held.revision + 1;
                let mut view = GrantView::of(&held, now);
                view.revision = revision;
                view.status = match change {
                    GrantChange::Suspend => "suspended",
                    GrantChange::Resume => "active",
                    GrantChange::Revoke => "revoked",
                }
                .to_owned();
                Ok(Applied {
                    revision,
                    target: Some(id.to_owned()),
                    value: GrantChanged {
                        answer: ManagementAnswer::committed(
                            applying.operation_id().to_string(),
                            revision,
                        ),
                        grant: view,
                        grants_affected: grants,
                        memberships_affected: memberships,
                    },
                })
            },
            |operation_id, revision, _| {
                Ok(GrantChanged {
                    answer: ManagementAnswer::committed(operation_id.to_string(), revision),
                    grant: GrantView::of(&Self::held_grant(side, &grant_id)?, now),
                    grants_affected: 0,
                    memberships_affected: 0,
                })
            },
        )?;
        if change == GrantChange::Revoke {
            self.revoke_under(side, &principal, &grant_id).await;
        }
        Ok(changed)
    }

    /// Revokes every membership made under the revoked grant `id` and the grants below it, each
    /// its own revocation, its leases withdrawn and sessions closed. One that does not revoke now
    /// already serves nothing: its grant's lineage refuses it at every check.
    async fn revoke_under(
        &self,
        side: &MembershipService,
        principal: &permguard_core::authz::Principal,
        id: &[u8; 16],
    ) {
        let coordinator = match self.coordinator() {
            Ok(coordinator) => coordinator,
            Err(_) => return,
        };
        let now = self.time.now_secs();
        for membership in side.store.memberships_under(id) {
            let Some(held) = side.store.membership(&membership) else {
                continue;
            };
            let to = if held.status == crate::membership::record::Status::Pending {
                crate::membership::record::Status::Rejected
            } else {
                crate::membership::record::Status::Revoked
            };
            let revoked = self.mutations().and_then(|mutations| {
                mutations
                    .run(
                        crate::operations::mutation::Begin {
                            domain: DOMAIN,
                            operation: REVOKE_RUN,
                            action: AUDIT_REVOKED,
                            initiator: crate::operations::journal::Initiator::of(principal),
                            request: None,
                            target: Some(Uuid::from_bytes(membership).to_string()),
                        },
                        |applying| {
                            let next = side
                                .store
                                .check_successor(&coordinator, &membership, to, None, now)
                                .map_err(failure)?;
                            if next.epoch == 1 {
                                side.store.approve(applying, &coordinator, &next, now)
                            } else {
                                side.store.transition(applying, &coordinator, &next, now)
                            }
                            .map_err(failure)?;
                            Ok(Applied {
                                revision: 0,
                                target: Some(Uuid::from_bytes(membership).to_string()),
                                value: (),
                            })
                        },
                    )
                    .map_err(|error| crate::api::refusal_of_mutation(REVOKE_RUN, error))
            });
            if let Err(refusal) = revoked {
                tracing::warn!(
                    event.name = "host.membership.grant_revocation_unended",
                    component = "host",
                    membership = %Uuid::from_bytes(membership),
                    reason = ?refusal,
                    "a membership under a revoked grant was not revoked now; its grant's lineage \
                     refuses it at every check"
                );
            }
        }
    }
}
