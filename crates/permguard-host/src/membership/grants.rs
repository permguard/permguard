// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The grants of a coordinating space (`req1-iam-community.md` Grants and delegation): who may
//! join it, inside what, and how a join is approved. A grant with no parent is made inside its
//! maker's own `members.grant`; a grant under another keeps within it on every dimension. A
//! membership records the one grant it was made under, and what it allows is the intersection of
//! that grant's whole lineage, read again at every join, lease and session.
//!
//! | Dimension  | A grant under a parent                                                      |
//! | ---------- | --------------------------------------------------------------------------- |
//! | Operations | Its tasks are tasks of the parent's, each a narrowing of it                 |
//! | Selector   | Inside the parent's                                                         |
//! | Prefix     | Inside the parent's                                                         |
//! | Expiry     | Not after the parent's                                                      |
//! | Approval   | Never weaker: under `manual`, `manual`                                      |
//! | Assurance  | Never lower                                                                 |
//! | Limits     | Never higher; counted against every grant of the lineage, shared, not added |
//! | Depth      | Within every ancestor's `max_depth`, 1 by default: no grant of a grant      |

use std::collections::BTreeSet;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::Principal;
use permguard_core::identifier::Uuid;

use super::record::{Approval, EnrollRequest, Grant, Joined, Kind, Pending};
use super::{Coordinator, Enrolling, MembershipError, State, Store, check_tasks, fresh_id, rank};
use crate::operations::mutation::Applying;
use permguard_host_core::manifest::{Role, SpaceRef, Status, Task};

/// A grant's own status: what its suspension, resumption or revocation left. An expiry is read at
/// `now`, never written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantStatus {
    Active,
    Suspended,
    Revoked,
}

impl GrantStatus {
    /// The status shown at `now`: `expired` once the grant's expiry passed and it was not
    /// revoked.
    pub fn as_str(self, expired: bool) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            _ if expired => "expired",
            Self::Active => "active",
            Self::Suspended => "suspended",
        }
    }
}

/// One grant as the store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldGrant {
    pub grant: Grant,
    pub status: GrantStatus,
    /// One more at every entry about the grant: what `expected_revision` names.
    pub revision: u64,
    pub updated_at: u64,
}

impl HeldGrant {
    pub fn expired(&self, now: u64) -> bool {
        self.grant.expires.is_some_and(|expires| now >= expires)
    }

    /// Whether it serves at `now` on its own, its lineage aside.
    fn serves(&self, now: u64) -> bool {
        self.status == GrantStatus::Active && !self.expired(now)
    }

    /// The status shown at `now`.
    pub fn shown(&self, now: u64) -> &'static str {
        self.status.as_str(self.expired(now))
    }
}

/// What a grant's lineage allows at a check: the earliest expiry and the highest assurance floor
/// of every grant from it up to the one with no parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    pub expires: Option<u64>,
    pub min_assurance: Option<AssuranceProfile>,
}

/// A grant asked for, before the store checks it.
#[derive(Debug, Clone)]
pub struct NewGrant {
    pub parent: Option<[u8; 16]>,
    pub admits: super::record::Admits,
    pub selector: permguard_core::authz::Selector,
    pub tasks: Vec<Task>,
    pub approval: Approval,
    pub auto_approve_limit: Option<u64>,
    pub max_instances: Option<u64>,
    pub max_depth: Option<u64>,
    pub expires: Option<u64>,
    pub min_assurance: Option<AssuranceProfile>,
}

/// A change of a grant: suspended, resumed or revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantChange {
    Suspend,
    Resume,
    Revoke,
}

impl GrantChange {
    fn kind(self) -> Kind {
        match self {
            Self::Suspend => Kind::GrantSuspended,
            Self::Resume => Kind::GrantResumed,
            Self::Revoke => Kind::GrantRevoked,
        }
    }
}

/// What a join makes: the memberships held before under the grants that admit the member, and
/// the new ones, each with whether its grant's lineage approves it at once.
#[derive(Debug, Clone, Default)]
pub struct JoinPlan {
    pub held: Vec<Joined>,
    pub new: Vec<(Pending, bool)>,
}

fn outside(detail: impl Into<String>) -> MembershipError {
    MembershipError::OutsideLineage(detail.into())
}

/// The grant `id` and every grant above it, nearest first.
fn lineage<'a>(state: &'a State, id: &[u8; 16]) -> Result<Vec<&'a HeldGrant>, MembershipError> {
    let mut chain = Vec::new();
    let mut next = Some(*id);
    while let Some(at) = next {
        let held = state.grants.get(&at).ok_or_else(|| {
            MembershipError::GrantUnknown(format!("no grant `{}`", Uuid::from_bytes(at)))
        })?;
        if chain.len() > super::record::MAX_DEPTH as usize {
            return Err(MembershipError::Storage(
                "a grant's lineage is deeper than any grant allows".to_owned(),
            ));
        }
        chain.push(held);
        next = held.grant.parent;
    }
    Ok(chain)
}

/// The grants under `id`, itself included.
fn subtree(state: &State, id: &[u8; 16]) -> BTreeSet<[u8; 16]> {
    let mut under = BTreeSet::from([*id]);
    loop {
        let more: Vec<[u8; 16]> = state
            .grants
            .iter()
            .filter(|(child, held)| {
                !under.contains(*child)
                    && held
                        .grant
                        .parent
                        .is_some_and(|parent| under.contains(&parent))
            })
            .map(|(child, _)| *child)
            .collect();
        if more.is_empty() {
            return under;
        }
        under.extend(more);
    }
}

/// The coordinated memberships, not ended, made under a grant of `grants`.
fn made_under<'a>(
    state: &'a State,
    grants: &'a BTreeSet<[u8; 16]>,
) -> impl Iterator<Item = (&'a [u8; 16], &'a super::Held)> {
    state.memberships.iter().filter(move |(_, held)| {
        held.role == Role::Coordinator
            && !held.status.is_terminal()
            && grants.contains(&held.request.grant_id)
    })
}

/// Refused unless every grant of `id`'s lineage serves at `now`; what it allows when it does.
fn standing(state: &State, id: &[u8; 16], now: u64) -> Result<Standing, MembershipError> {
    let mut allowed = Standing {
        expires: None,
        min_assurance: None,
    };
    for held in lineage(state, id)? {
        if !held.serves(now) {
            return Err(MembershipError::GrantUnstanding(format!(
                "the grant `{}` above the membership is {}",
                Uuid::from_bytes(held.grant.grant_id),
                held.shown(now)
            )));
        }
        if let Some(expires) = held.grant.expires {
            allowed.expires = Some(allowed.expires.map_or(expires, |at| at.min(expires)));
        }
        if let Some(min) = held.grant.min_assurance
            && allowed.min_assurance.is_none_or(|at| rank(min) > rank(at))
        {
            allowed.min_assurance = Some(min);
        }
    }
    Ok(allowed)
}

/// Refused when one more instance under `id` would pass the `max_instances` of a grant of its
/// lineage, the instances under it counted once each, whichever grant below admitted them.
fn check_instances(state: &State, id: &[u8; 16], member: &SpaceRef) -> Result<(), MembershipError> {
    for held in lineage(state, id)? {
        let Some(limit) = held.grant.max_instances else {
            continue;
        };
        let under = subtree(state, &held.grant.grant_id);
        let instances: BTreeSet<_> = made_under(state, &under)
            .map(|(_, membership)| {
                (
                    membership.request.member.identifier.to_string(),
                    membership.request.member.plane_id,
                )
            })
            .collect();
        let known = instances.contains(&(member.identifier.to_string(), member.plane_id));
        if !known && instances.len() as u64 >= limit {
            return Err(outside(format!(
                "the grant `{}` admits at most {limit} instances",
                Uuid::from_bytes(held.grant.grant_id)
            )));
        }
    }
    Ok(())
}

/// Whether a join under `id` is approved at once: every grant of its lineage `automatic`, and
/// each with room left under its `auto_approve_limit`, the memberships admitted under it counted
/// whichever grant below made them.
fn approves_at_once(state: &State, id: &[u8; 16]) -> Result<bool, MembershipError> {
    for held in lineage(state, id)? {
        if held.grant.approval != Approval::Automatic {
            return Ok(false);
        }
        let Some(limit) = held.grant.auto_approve_limit else {
            continue;
        };
        let under = subtree(state, &held.grant.grant_id);
        let admitted = made_under(state, &under)
            .filter(|(_, membership)| membership.status != Status::Pending)
            .count() as u64;
        if admitted >= limit {
            return Ok(false);
        }
    }
    Ok(true)
}

impl Store {
    /// Every grant, by id.
    pub fn grants(&self) -> Vec<HeldGrant> {
        self.read().grants.values().cloned().collect()
    }

    pub fn grant(&self, id: &[u8; 16]) -> Option<HeldGrant> {
        let found = self.read().grants.get(id).cloned();
        if found.is_some() {
            return found;
        }
        // One another instance made a moment ago is read at once (WP-28.6).
        self.catch_up_missing(id);
        self.read().grants.get(id).cloned()
    }

    /// What the lineage of the grant `id` allows at `now`; refused when a grant of it does not
    /// serve: suspended, revoked or expired.
    pub fn grant_standing(&self, id: &[u8; 16], now: u64) -> Result<Standing, MembershipError> {
        standing(&self.read(), id, now)
    }

    /// What the lineage of the membership `held` allows at `now`, by the grant it was made under:
    /// what a lease and a session of it are held to (Grants and delegation, Lease bound,
    /// Assurance).
    pub fn lineage_of(&self, held: &super::Held, now: u64) -> Result<Standing, MembershipError> {
        let standing = self.grant_standing(&held.request.grant_id, now)?;
        if let Some(min) = standing.min_assurance
            && rank(held.request.member_assurance) < rank(min)
        {
            return Err(MembershipError::GrantUnstanding(format!(
                "the member's Host declares `{}`, below the grant's `{}`",
                held.request.member_assurance.as_str(),
                min.as_str()
            )));
        }
        Ok(standing)
    }

    /// Checks a new grant without writing: inside its parent on every dimension, made by the
    /// parent's own maker; with no parent, inside the coordinating space's org and partition.
    /// Answers the grant to record.
    pub fn check_grant(
        &self,
        space: &crate::spaces::Space,
        new: NewGrant,
        maker: &Principal,
        now: u64,
    ) -> Result<Grant, MembershipError> {
        self.unfenced()?;
        check_tasks(&new.selector, &new.tasks, None)?;
        self.tenants_take(&new.selector, &new.tasks, "new grant")?;
        if new.expires.is_some_and(|expires| expires <= now) {
            return Err(MembershipError::Invalid(
                "a grant expires after it is made".to_owned(),
            ));
        }
        let ours = space.identifier();
        let (org, partition) = match &new.admits {
            super::record::Admits::Prefix(prefix) => (prefix.org(), prefix.partition()),
            super::record::Admits::One(one) => (one.org(), one.partition()),
        };
        if org != ours.org() || partition != ours.partition() {
            return Err(MembershipError::Invalid(format!(
                "a grant admits identifiers of {}'s own org and partition",
                ours
            )));
        }
        let grant = Grant {
            grant_id: fresh_id(now)?,
            parent: new.parent,
            admits: new.admits,
            selector: new.selector,
            tasks: new.tasks,
            approval: new.approval,
            auto_approve_limit: new.auto_approve_limit,
            max_instances: new.max_instances,
            max_depth: new.max_depth.unwrap_or(1),
            expires: new.expires,
            min_assurance: new.min_assurance,
            created_at: now,
            created_by: maker.to_string(),
            issuer: maker.issuer().map(str::to_owned),
        };
        grant
            .check()
            .map_err(|error| MembershipError::Invalid(error.0))?;
        let Some(parent) = grant.parent else {
            return Ok(grant);
        };
        let state = self.read();
        let chain = lineage(&state, &parent)?;
        standing(&state, &parent, now)?;
        let above = &chain[0].grant;
        if above.created_by != grant.created_by || above.issuer != grant.issuer {
            return Err(outside(
                "a grant is made under one's own: the parent is another principal's",
            ));
        }
        // Depth: the new grant lies `d + 1` levels from the ancestor `d` above its parent.
        for (distance, held) in chain.iter().enumerate() {
            if distance as u64 + 2 > held.grant.max_depth {
                return Err(outside(format!(
                    "the grant `{}` allows {} level(s) of grants from it",
                    Uuid::from_bytes(held.grant.grant_id),
                    held.grant.max_depth
                )));
            }
        }
        if grant.max_depth >= above.max_depth {
            return Err(outside("the depth is above the parent's"));
        }
        if !grant.admits.within(&above.admits) {
            return Err(outside("the prefix reaches outside the parent's"));
        }
        check_tasks(
            &grant.selector,
            &grant.tasks,
            Some((&above.selector, &above.tasks)),
        )
        .map_err(|error| outside(error.to_string()))?;
        if let Some(limit) = above.expires
            && grant.expires.is_none_or(|expires| expires > limit)
        {
            return Err(outside("the expiry is after the parent's"));
        }
        if above.approval == Approval::Manual && grant.approval != Approval::Manual {
            return Err(outside(
                "the approval is weaker than the parent's: manual stays manual",
            ));
        }
        if let Some(floor) = above.min_assurance
            && grant
                .min_assurance
                .is_none_or(|min| rank(min) < rank(floor))
        {
            return Err(outside("the assurance is below the parent's"));
        }
        let above_limit = |child: Option<u64>, parent: Option<u64>| {
            parent.is_some_and(|parent| child.is_none_or(|child| child > parent))
        };
        if above_limit(grant.auto_approve_limit, above.auto_approve_limit)
            || above_limit(grant.max_instances, above.max_instances)
        {
            return Err(outside("a limit is above the parent's"));
        }
        Ok(grant)
    }

    /// Records a grant checked by [`Self::check_grant`].
    pub fn record_grant(
        &self,
        applying: &Applying<'_>,
        grant: &Grant,
        now: u64,
    ) -> Result<(), MembershipError> {
        let writing = self.begin();
        self.unfenced()?;
        if let Some(parent) = grant.parent {
            standing(&self.read(), &parent, now)?;
        }
        self.recorded(applying, || {
            self.commit(
                &writing,
                applying,
                Kind::Granted,
                grant.grant_id,
                None,
                now,
                Some(grant.encode()?),
            )
        })?;
        Ok(())
    }

    /// Checks a change of the grant `id` without writing: answers the grants and the memberships
    /// under it the change reaches, the grant itself excluded.
    pub fn check_grant_change(
        &self,
        id: &[u8; 16],
        change: GrantChange,
        expected_revision: Option<u64>,
        now: u64,
    ) -> Result<(u64, u64), MembershipError> {
        let state = self.read();
        let held = state.grants.get(id).ok_or_else(|| {
            MembershipError::GrantUnknown(format!("no grant `{}`", Uuid::from_bytes(*id)))
        })?;
        if let Some(expected) = expected_revision
            && expected != held.revision
        {
            return Err(MembershipError::Conflict {
                expected,
                current: held.revision,
            });
        }
        if held.status == GrantStatus::Revoked || held.expired(now) {
            return Err(MembershipError::GrantTerminal(format!(
                "the grant `{}` is {}",
                Uuid::from_bytes(*id),
                held.shown(now)
            )));
        }
        let allowed = match change {
            GrantChange::Suspend => held.status == GrantStatus::Active,
            GrantChange::Resume => held.status == GrantStatus::Suspended,
            GrantChange::Revoke => true,
        };
        if !allowed {
            return Err(MembershipError::Invalid(format!(
                "the grant `{}` is {}",
                Uuid::from_bytes(*id),
                held.shown(now)
            )));
        }
        let under = subtree(&state, id);
        let memberships = made_under(&state, &under).count() as u64;
        Ok((under.len() as u64 - 1, memberships))
    }

    /// Records a change of the grant `id` checked by [`Self::check_grant_change`]. A revocation
    /// revokes every grant under it too; every membership under them stops serving at its next
    /// check, its leases not renewed beyond it.
    pub fn change_grant(
        &self,
        applying: &Applying<'_>,
        id: &[u8; 16],
        change: GrantChange,
        now: u64,
    ) -> Result<(), MembershipError> {
        let writing = self.begin();
        let targets: Vec<[u8; 16]> = match change {
            GrantChange::Revoke => {
                let state = self.read();
                subtree(&state, id)
                    .into_iter()
                    .filter(|grant| {
                        state
                            .grants
                            .get(grant)
                            .is_some_and(|held| held.status != GrantStatus::Revoked)
                    })
                    .collect()
            }
            GrantChange::Suspend | GrantChange::Resume => vec![*id],
        };
        self.recorded(applying, || {
            for target in targets {
                self.commit(&writing, applying, change.kind(), target, None, now, None)?;
            }
            Ok(())
        })
    }

    /// The memberships under the grant `id` and every grant below it, not ended: what a revocation
    /// of the grant ends.
    pub fn memberships_under(&self, id: &[u8; 16]) -> Vec<[u8; 16]> {
        let state = self.read();
        let under = subtree(&state, id);
        made_under(&state, &under).map(|(id, _)| *id).collect()
    }

    /// Checks a join without writing (Memberships, steps 1 and 2): every grant serving now that
    /// admits the session's identifier gives the member one membership, the one it holds under
    /// that grant already, else a new pending one, approved at once when its lineage is automatic
    /// and within its limit. A grant whose floor, limit or Authority Plane the member does not
    /// meet makes nothing; a join that no grant admits makes nothing and is refused with the
    /// reason of the first grant that refused it.
    pub fn check_join(
        &self,
        coordinator: &Coordinator<'_>,
        enrolling: &Enrolling<'_>,
        request: &EnrollRequest,
        now: u64,
    ) -> Result<JoinPlan, MembershipError> {
        let refused = |detail: &str| MembershipError::Enrollment(detail.to_owned());
        self.unfenced()?;
        let peer = enrolling.peer;
        self.revocations_stand(now)?;
        if self.host_revoked(&peer.host_id) {
            return Err(refused("the Authority Plane revoked this Host"));
        }
        if !enrolling.member.is_party(&request.member)
            || request.member.epoch != peer.epoch
            || request.member.fingerprint != peer.first_fingerprint()
        {
            return Err(refused(
                "the request names another space or Host than the session's registration",
            ));
        }
        let identity = Some(super::presented(enrolling)?);
        let state = self.read();
        let mut plan = JoinPlan::default();
        let mut first_refusal = None;
        for (grant_id, held_grant) in &state.grants {
            let grant = &held_grant.grant;
            if !grant.admits.admits(&enrolling.member.identifier) {
                continue;
            }
            let Ok(allowed) = standing(&state, grant_id, now) else {
                continue;
            };
            // The membership this space holds under the grant already, whatever made it.
            if let Some((id, held)) = state.memberships.iter().find(|(_, held)| {
                held.role == Role::Coordinator
                    && !held.status.is_terminal()
                    && held.request.grant_id == *grant_id
                    && enrolling.member.is_party(&held.request.member)
            }) {
                plan.held.push(Joined {
                    membership_id: *id,
                    grant_id: *grant_id,
                    status: held.status,
                    selector: held.request.selector.clone(),
                    tasks: held.granted().to_vec(),
                });
                continue;
            }
            let outcome = (|| {
                // One Authority Plane per `control` relationship (iteration 05, decision C7): the
                // pair the member shows is compared; a membership of no kind is not.
                if self.contracts.kind_of(&grant.tasks)
                    == Some(crate::tasks::contracts::MembershipKind::Control)
                    && let Some(why) = request
                        .authority
                        .as_ref()
                        .and_then(|theirs| self.authority_mismatch(theirs))
                {
                    return Err(MembershipError::AuthorityMismatch(why));
                }
                if let Some(min) = allowed.min_assurance
                    && rank(enrolling.declared_assurance) < rank(min)
                {
                    return Err(refused(&format!(
                        "the declared profile is below the grant's floor, `{}`",
                        min.as_str()
                    )));
                }
                check_instances(&state, grant_id, &request.member)?;
                self.tenants_take(&grant.selector, &grant.tasks, "membership")?;
                let pending = Pending {
                    membership_id: fresh_id(now)?,
                    grant_id: *grant_id,
                    coordinator: coordinator.party(
                        enrolling.space.identifier(),
                        *enrolling.space.plane_id().as_bytes(),
                    ),
                    member: request.member.clone(),
                    selector: grant.selector.clone(),
                    tasks: grant.tasks.clone(),
                    member_assurance: enrolling.declared_assurance,
                    requested_at: now,
                    coordinator_address: None,
                    identity: identity.clone(),
                    capabilities: request.capabilities.clone(),
                    name: None,
                    groups: None,
                    authority: request.authority.clone(),
                };
                if pending.encode()?.len() > super::record::MAX_RECORD_BYTES - 4096 {
                    return Err(refused(
                        "the request and its presentation are too large to keep",
                    ));
                }
                Ok((pending, approves_at_once(&state, grant_id)?))
            })();
            match outcome {
                Ok(new) => plan.new.push(new),
                Err(error) => {
                    tracing::warn!(
                        event.name = "host.membership.grant_not_taken",
                        component = "host",
                        grant = %Uuid::from_bytes(*grant_id),
                        member = %enrolling.member.identifier,
                        reason = %error,
                        "a grant admits the joining space and makes no membership of it"
                    );
                    first_refusal.get_or_insert(error);
                }
            }
        }
        match first_refusal {
            Some(error) if plan.held.is_empty() && plan.new.is_empty() => Err(error),
            _ => Ok(plan),
        }
    }

    /// Records the memberships a join made, each `pending` under its grant, one entry each; the
    /// grant still serving and its limits still met as they are written.
    pub fn enroll(
        &self,
        applying: &Applying<'_>,
        made: &[Pending],
        now: u64,
    ) -> Result<(), MembershipError> {
        let writing = self.begin();
        self.unfenced()?;
        self.recorded(applying, || {
            for pending in made {
                {
                    let state = self.read();
                    standing(&state, &pending.grant_id, now)?;
                    check_instances(&state, &pending.grant_id, &pending.member)?;
                    // Two joins of one space racing under one grant: the first is kept.
                    if state.memberships.values().any(|held| {
                        held.role == Role::Coordinator
                            && !held.status.is_terminal()
                            && held.request.grant_id == pending.grant_id
                            && held.request.member == pending.member
                    }) {
                        return Err(MembershipError::Enrollment(
                            "the space holds a membership under the grant already".to_owned(),
                        ));
                    }
                }
                self.commit(
                    &writing,
                    applying,
                    Kind::Enrolled,
                    pending.membership_id,
                    None,
                    now,
                    Some(pending.encode()?),
                )?;
            }
            Ok(())
        })
    }

    /// The assurance floor of the grant `id`'s lineage, as an approval signs it into the manifest.
    pub(super) fn floor_of(&self, id: &[u8; 16], now: u64) -> Option<AssuranceProfile> {
        standing(&self.read(), id, now)
            .ok()
            .and_then(|standing| standing.min_assurance)
    }
}

/// Applies a grant's entry to the state, refusing one the history does not allow.
pub(super) fn apply(
    state: &mut State,
    kind: Kind,
    subject: [u8; 16],
    detail: Option<&[u8]>,
    at: u64,
) -> Result<u64, String> {
    match kind {
        Kind::Granted => {
            let grant = Grant::decode(detail.ok_or("a grant entry carries the grant")?)
                .map_err(|error| error.to_string())?;
            if grant.grant_id != subject || state.grants.contains_key(&subject) {
                return Err("a grant made twice".to_owned());
            }
            if grant
                .parent
                .is_some_and(|parent| !state.grants.contains_key(&parent))
            {
                return Err("a grant under no grant held".to_owned());
            }
            state.grants.insert(
                subject,
                HeldGrant {
                    grant,
                    status: GrantStatus::Active,
                    revision: 1,
                    updated_at: at,
                },
            );
            Ok(1)
        }
        Kind::GrantSuspended | Kind::GrantResumed | Kind::GrantRevoked => {
            let held = state
                .grants
                .get_mut(&subject)
                .ok_or("a change of no grant")?;
            let (from, to) = match kind {
                Kind::GrantSuspended => (Some(GrantStatus::Active), GrantStatus::Suspended),
                Kind::GrantResumed => (Some(GrantStatus::Suspended), GrantStatus::Active),
                _ => (None, GrantStatus::Revoked),
            };
            if held.status == GrantStatus::Revoked || from.is_some_and(|from| from != held.status) {
                return Err("a grant change its status does not allow".to_owned());
            }
            held.status = to;
            held.revision += 1;
            held.updated_at = at;
            Ok(held.revision)
        }
        _ => Err("not a grant entry".to_owned()),
    }
}

#[cfg(test)]
mod tests;
