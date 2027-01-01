// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Dormancy and expiry (WP-4.6; owner decisions of 2026-10-12).
//!
//! ```text
//! last successful session + dormant_after  ─▶ suspended  no task session; `host.membership.dormant`
//! last successful session + revoke_after   ─▶ revoked    terminal; `host.membership.revoked`
//! ```
//!
//! The clock is the coordinator's: a session is a lease it issued for any task of the membership
//! (`last_session_at`, WP-4.4), and the clock starts at the later of the last one and the
//! membership's last entry into `active`, its approval or a resume, so a resume restarts it. A
//! member's claim never moves it. Revocation is unconditional: a membership suspended by an
//! operator or a clone alarm, or held for review, is revoked too; a held one is not suspended, the
//! hold already refusing its sessions.
//!
//! Time is [`TimeGuard::now`](crate::time::TimeGuard::now): carried forward by monotonic time and
//! never earlier than the highest wall time the volume keeps, so a clock set back never shortens a
//! dormancy. A lease asked past the threshold is refused before the pass suspends, so the pass's
//! cadence opens no window.
//!
//! Silence is counted only while the coordinator runs: the outage that preceded its start
//! ([`TimeGuard::downtime`](crate::time::TimeGuard::downtime)) is not a member's silence, since a
//! member that dialed it throughout could not be heard (BUG-0438). A coordinator back from an
//! outage longer than a membership's threshold therefore leaves the member that time again, from
//! the start, to open a session; one that never does is suspended a threshold after the start.

use super::service::Coordinating;
use super::{
    AUDIT_DORMANT, AUDIT_HOST_REVOKED, AUDIT_REVOKED, AUDIT_SUSPENDED, DORMANT, MembershipError,
    RECORD_REVOKED_HOST, REVOKE_DORMANT, SUSPEND_REVOKED_HOST, Store,
};
use crate::operations::journal::Initiator;
use permguard_core::identifier::{HostId, Uuid};
use permguard_host_core::manifest::{Role, Status};

/// The initiator of dormancy's transitions, naming their reason.
pub const INITIATOR: &str = "dormancy";
/// The initiator of the suspensions a Host's revocation makes, naming their reason.
pub const REVOCATION: &str = "revocation";

/// What a membership's dormancy calls for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Silent past `dormant_after`, active and not held: suspended.
    Suspend,
    /// Silent past `revoke_after`, active, suspended or held: revoked.
    Revoke,
}

impl Due {
    /// The status it moves the membership to.
    pub fn status(self) -> Status {
        match self {
            Self::Suspend => Status::Suspended,
            Self::Revoke => Status::Revoked,
        }
    }
}

impl Store {
    /// Where the dormancy clock of `id` starts: the later of the last lease this coordinator
    /// issued for any of its tasks and its last entry into `active`. None for a membership this
    /// Host does not coordinate or that was never active.
    pub fn dormant_since(&self, id: &[u8; 16]) -> Result<Option<u64>, MembershipError> {
        let Some(held) = self.membership(id) else {
            return Ok(None);
        };
        let (Role::Coordinator, Some((manifest, ..))) = (held.role, &held.manifest) else {
            return Ok(None);
        };
        let Some(mut since) = self.active_since(id) else {
            return Ok(None);
        };
        for task in &manifest.tasks {
            if let Some(last) = self.last_session(id, &task.task_id)? {
                since = since.max(last.at);
            }
        }
        Ok(Some(since))
    }

    /// What the dormancy of `id` calls for at `now`, under the thresholds its manifest signs, the
    /// coordinator's `downtime` not counted as silence.
    pub fn dormancy(
        &self,
        id: &[u8; 16],
        now: u64,
        downtime: Option<crate::time::Downtime>,
    ) -> Result<Option<Due>, MembershipError> {
        let Some(held) = self.membership(id) else {
            return Ok(None);
        };
        let Some((manifest, ..)) = &held.manifest else {
            return Ok(None);
        };
        if held.role != Role::Coordinator
            || !matches!(held.status, Status::Active | Status::Suspended)
        {
            return Ok(None);
        }
        let Some(since) = self.dormant_since(id)? else {
            return Ok(None);
        };
        let down = downtime.map_or(0, |downtime| downtime.within(since, now));
        let silent = now.saturating_sub(since).saturating_sub(down);
        let policy = &manifest.lease_policy;
        Ok(if silent >= policy.revoke_after_seconds {
            Some(Due::Revoke)
        } else if silent >= policy.dormant_after_seconds
            && held.status == Status::Active
            && held.held_epoch.is_none()
        {
            Some(Due::Suspend)
        } else {
            None
        })
    }
}

impl Coordinating {
    /// Suspends every membership this Host coordinates silent past its `dormant_after` and revokes
    /// every one silent past its `revoke_after`, each its own mutation: the server's periodic
    /// pass. Answers how many it moved; one that fails is logged and tried again at the next pass.
    pub fn dormancy_due(&self) -> usize {
        let mut moved = 0;
        for (id, _) in self.store.memberships() {
            match self.dormancy_of(&id) {
                Ok(true) => moved += 1,
                Ok(false) => {}
                Err(error) => tracing::warn!(
                    event.name = "host.membership.dormancy_failed",
                    component = "host",
                    membership = %Uuid::from_bytes(id),
                    error = %error,
                    "a dormant membership could not be moved; the next pass tries again"
                ),
            }
        }
        moved
    }

    /// Applies what the dormancy of `id` calls for now; answers whether it moved it.
    pub fn dormancy_of(&self, id: &[u8; 16]) -> Result<bool, MembershipError> {
        let now = self.time.now_secs();
        let Some(due) = self.store.dormancy(id, now, self.time.downtime())? else {
            return Ok(false);
        };
        let coordinator = self.coordinator();
        let next = self
            .store
            .check_successor(&coordinator, id, due.status(), None, now)?;
        let (operation, action) = match due {
            Due::Suspend => (DORMANT, AUDIT_DORMANT),
            Due::Revoke => (REVOKE_DORMANT, AUDIT_REVOKED),
        };
        self.change(
            operation,
            action,
            Initiator::System(INITIATOR.to_owned()),
            id,
            |applying| {
                self.store
                    .transition(applying, &coordinator, &next, now)
                    .map(|_| ())
            },
        )?;
        Ok(true)
    }
}

impl Coordinating {
    /// Suspends every active membership this Host coordinates whose member is one of `hosts`,
    /// Hosts the Authority Plane revoked, each its own mutation, and refuses their enrollments,
    /// leases and resumptions from now on (`req1-iam-community.md` Revocation, Host compromised:
    /// "Control, Audit and Inventory Planes suspend every membership of that `host_id` and refuse
    /// every enrollment of it"). Each Host is held at once, then recorded in the journal, so it
    /// stays revoked across a restart, on either backend. A suspended membership gets no lease, so
    /// its task sessions end at their lease. The revocations count as read now. Answers how many
    /// Hosts it learnt are revoked and how many memberships it suspended; a record or a suspension
    /// that fails is logged and tried again at the next reading.
    pub fn revoked_hosts(
        &self,
        hosts: &std::collections::BTreeSet<HostId>,
    ) -> crate::composition::HostsRevoked {
        let learnt = self.store.hold_revoked_hosts(hosts, self.time.now_secs());
        for host_id in hosts {
            if self.store.host_recorded_revoked(host_id) {
                continue;
            }
            if let Err(error) = self.record_revoked(host_id) {
                tracing::warn!(
                    event.name = "host.membership.revoked_host_unrecorded",
                    component = "host",
                    host_id = %host_id.hyphenated(),
                    error = %error,
                    "a revoked Host could not be recorded, only held until the process stops; the \
                     next reading tries again"
                );
            }
        }
        let mut suspended = 0;
        for (id, held) in self.store.memberships() {
            if held.role != Role::Coordinator
                || held.status != Status::Active
                || !hosts.contains(&held.request.member.host_id)
            {
                continue;
            }
            match self.suspend_revoked(&id) {
                Ok(()) => suspended += 1,
                Err(error) => tracing::warn!(
                    event.name = "host.membership.revoked_host_unsuspended",
                    component = "host",
                    membership = %Uuid::from_bytes(id),
                    error = %error,
                    "a membership of a revoked Host could not be suspended; the next reading \
                     tries again"
                ),
            }
        }
        crate::composition::HostsRevoked {
            hosts: learnt,
            memberships: suspended,
        }
    }

    fn record_revoked(&self, host_id: &HostId) -> Result<(), MembershipError> {
        let now = self.time.now_secs();
        self.change(
            RECORD_REVOKED_HOST,
            AUDIT_HOST_REVOKED,
            Initiator::System(REVOCATION.to_owned()),
            host_id.as_bytes(),
            |applying| {
                self.store
                    .record_revoked_host(applying, host_id, now)
                    .map(|_| ())
            },
        )
    }

    fn suspend_revoked(&self, id: &[u8; 16]) -> Result<(), MembershipError> {
        let now = self.time.now_secs();
        let coordinator = self.coordinator();
        let next = self
            .store
            .check_successor(&coordinator, id, Status::Suspended, None, now)?;
        self.change(
            SUSPEND_REVOKED_HOST,
            AUDIT_SUSPENDED,
            Initiator::System(REVOCATION.to_owned()),
            id,
            |applying| {
                self.store
                    .transition(applying, &coordinator, &next, now)
                    .map(|_| ())
            },
        )
    }
}

impl crate::composition::RevokedHosts for Coordinating {
    fn revoked(
        &self,
        hosts: &std::collections::BTreeSet<HostId>,
    ) -> crate::composition::HostsRevoked {
        self.revoked_hosts(hosts)
    }

    fn degraded(&self) -> bool {
        self.store.revocations_degraded(self.time.now_secs())
    }
}

#[cfg(test)]
mod tests;
