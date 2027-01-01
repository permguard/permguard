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

use crate::membership::contracts::ZONE_SECRETS;
use permguard_core::identifier::Uuid;
use permguard_host_core::operations::membership::{
    ChangeGrant, CreateGrant, GrantChanged, GrantView, Grants, ManagementAnswer,
};

use permguard_core::authz::{Actor, operations};
use permguard_core::{ErrorClass, codes};

use super::{MembershipService, MembershipsApi, Mutation, Refusal, failure, invalid, profile};
use super::{id_of, rfc3339, selector, tasks, time};
use crate::membership::grants::{GrantChange, HeldGrant, NewGrant};
use crate::membership::record::{Admits, Approval};
use crate::membership::{
    AUDIT_GRANT_RESUMED, AUDIT_GRANT_REVOKED, AUDIT_GRANT_SUSPENDED, AUDIT_GRANTED, AUDIT_REVOKED,
    DOMAIN, GRANT, GRANT_RESUME, GRANT_REVOKE, GRANT_SUSPEND, REVOKE_RUN,
};
use crate::operations::mutation::Applied;
use permguard_host_core::manifest::{Role, Status};
use permguard_host_core::operations::membership::TaskView;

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

fn grant_view(held: &HeldGrant, now: u64) -> GrantView {
    let grant = &held.grant;
    GrantView {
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

pub(super) fn committed(operation_id: String, revision: u64) -> ManagementAnswer {
    ManagementAnswer {
        operation_id,
        state: "committed".to_owned(),
        revision,
        tokens_revoked: 0,
        propagation: "complete".to_owned(),
        bounded_at: None,
        witnessed: false,
    }
}

fn approval_of(text: &str) -> Result<Approval, Refusal> {
    text.parse()
        .map_err(|error: permguard_host_core::records::RecordError| invalid(error.0))
}

impl MembershipsApi {
    /// Refuses, before anything of the request is read, a caller that holds `operation` nowhere on
    /// a Plane's tree a grant may lie in: nobody is answered `401`, a stranger `403`.
    pub(super) fn holds_anywhere(&self, actor: &Actor, operation: &str) -> Result<(), Refusal> {
        let denied = match self.host.authorization().may_act_under(
            actor,
            operation,
            &permguard_core::authz::Resource::plane("control"),
        ) {
            Ok(()) => return Ok(()),
            Err(denial) => denial,
        };
        self.host
            .authorization()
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
        let admitted = self
            .host
            .admit_selector(actor, operations::MEMBERS_GRANT, &selector)?;
        let principal = admitted.principal.clone();
        let offered = tasks(&create.tasks, &side.contracts)?;
        // `zone.secrets` is offered only by a Host that serves it (BUG-0096): an approval would
        // refuse it `task_unserved` otherwise.
        for task in offered
            .iter()
            .filter(|task| task.task_type == ZONE_SECRETS.task_type)
        {
            if !side.contracts.acts(task, Role::Coordinator) {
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
        let now = self.host.time().now_secs();
        self.host.transact(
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
                        answer: committed(applying.operation_id().to_string(), 1),
                        grant: grant_view(&held, now),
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
                    answer: committed(operation_id.to_string(), revision),
                    grant: grant_view(&Self::held_grant(side, &id)?, now),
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
        let _permit = self.host.bounds().admit(&actor.principal()?)?;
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
        let now = self.host.time().now_secs();
        let mut listed: Vec<GrantView> = side
            .store
            .grants()
            .iter()
            .filter(|held| after.is_none_or(|after| held.grant.grant_id > after))
            .filter(|held| status.is_none_or(|status| held.shown(now) == status))
            .filter(|held| {
                self.host
                    .authorization()
                    .authorize_selector(actor, operations::MEMBERSHIP_READ, &held.grant.selector)
                    .is_ok()
            })
            .take(size + 1)
            .map(|held| grant_view(held, now))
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
            self.host
                .admit_selector(actor, operations::MEMBERSHIP_READ, &held.grant.selector)?;
        Ok(grant_view(&held, self.host.time().now_secs()))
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
            self.host
                .admit_selector(actor, operations::MEMBERS_REVOKE, &held.grant.selector)?;
        let principal = admitted.principal.clone();
        let (operation, action) = match change {
            GrantChange::Suspend => (GRANT_SUSPEND, AUDIT_GRANT_SUSPENDED),
            GrantChange::Resume => (GRANT_RESUME, AUDIT_GRANT_RESUMED),
            GrantChange::Revoke => (GRANT_REVOKE, AUDIT_GRANT_REVOKED),
        };
        let now = self.host.time().now_secs();
        let mutation = Mutation {
            idempotency: request.idempotency.clone(),
            expected_revision: request.expected_revision,
        };
        let changed = self.host.transact(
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
                let mut view = grant_view(&held, now);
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
                        answer: committed(applying.operation_id().to_string(), revision),
                        grant: view,
                        grants_affected: grants,
                        memberships_affected: memberships,
                    },
                })
            },
            |operation_id, revision, _| {
                Ok(GrantChanged {
                    answer: committed(operation_id.to_string(), revision),
                    grant: grant_view(&Self::held_grant(side, &grant_id)?, now),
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
        let now = self.host.time().now_secs();
        for membership in side.store.memberships_under(id) {
            let Some(held) = side.store.membership(&membership) else {
                continue;
            };
            let to = if held.status == Status::Pending {
                Status::Rejected
            } else {
                Status::Revoked
            };
            let revoked = self.host.mutations().and_then(|mutations| {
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
