// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a coordinator learns of the Authority Plane's revocations, and how long it may go without
//! learning it (`req1-iam-community.md` Revocation: Host compromised, Key of a replica revoked;
//! the bounds `revocation.refresh` and `revocation.max_staleness`).
//!
//! ```text
//! every revocation.refresh: GET /authority/v1/revocations, every page
//!   a Host revoked there, enrolled here      ─▶ revoked here: enrollments, registrations, calls refused
//!   a key revoked there, a registration's here ─▶ that registration revoked: its calls refused
//!   read                                      ─▶ fresh until revocation.max_staleness from now
//! not read yet since start                    ─▶ degraded until the first read: a revocation made
//!                                                while it was stopped is not known yet
//! no read for longer than max_staleness       ─▶ degraded: every write it cannot prove is not a
//!                                                revoked Host's or key's is refused, `unavailable`
//! ```
//!
//! The rule is one, here, for every coordinator that reads the list: the Audit Plane, the Inventory
//! Plane, and a Control Plane. A coordinator's start is not a read: until its first successful
//! read it admits nothing a revocation would refuse (D-WP84-1, revising D-586), and the first read
//! comes at once, then within one `revocation.refresh`. A degraded coordinator refuses
//! retryably: the write is sent again, and goes through once a read succeeds.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use permguard_core::authz::Principal;
use permguard_core::codes;
use permguard_core::identifier::{Kind, PermguardId};

use super::registrar::Registrar;
use crate::identity::record::uuid_text;
use crate::session::Refusal;

/// What the Authority Plane lists as revoked: the Hosts, by their identifier, and the keys, by
/// their RFC 7638 thumbprint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Revoked {
    pub hosts: Vec<PermguardId>,
    pub keys: Vec<String>,
}

/// What a read changed here: the Hosts and the keys revoked now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Learnt {
    pub hosts: usize,
    pub keys: usize,
}

/// When the revocations were last read, against `revocation.max_staleness`: `None` until the
/// coordinator's first read since its start.
#[derive(Debug)]
pub struct Freshness {
    max_staleness: u64,
    read_at: Mutex<Option<u64>>,
}

impl Freshness {
    /// A coordinator that has not read the revocations yet: degraded until its first read, then
    /// past `max_staleness` from its last one.
    pub fn new(max_staleness: Duration) -> Self {
        Self {
            max_staleness: max_staleness.as_secs(),
            read_at: Mutex::new(None),
        }
    }

    /// The revocations were read whole, and applied, at `at`.
    pub fn read(&self, at: u64) {
        let mut read_at = self.read_at.lock().unwrap_or_else(PoisonError::into_inner);
        *read_at = Some(read_at.map_or(at, |held| held.max(at)));
    }

    /// When they were last read; `None` before the first read since start.
    pub fn read_at(&self) -> Option<u64> {
        *self.read_at.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the coordinator runs degraded at `now`: no read since its start, or none for longer
    /// than `revocation.max_staleness`.
    pub fn degraded(&self, now: u64) -> bool {
        self.read_at()
            .is_none_or(|read_at| now.saturating_sub(read_at) > self.max_staleness)
    }

    /// Refuses a write while degraded, `unavailable`: a revocation may be unknown here, so nothing
    /// is accepted that a revoked Host or key could have sent; the write is sent again.
    pub fn stands(&self, now: u64) -> Result<(), Refusal> {
        if !self.degraded(now) {
            return Ok(());
        }
        let reason = match self.read_at() {
            None => "degraded: the Authority Plane's revocations have not been read since this \
                     coordinator started, so it cannot prove the caller is not revoked: send it \
                     again"
                .to_owned(),
            Some(_) => format!(
                "degraded: the Authority Plane's revocations have not been read within \
                 revocation.max_staleness ({}s), so this coordinator cannot prove the caller is \
                 not revoked: send it again",
                self.max_staleness
            ),
        };
        Err(Refusal {
            code: codes::common::UNAVAILABLE,
            reason,
        })
    }
}

/// Applies `revoked` at `registrar`, a coordinator `own` of its org and partition: each Host of
/// its partition enrolled here under that identifier, not revoked yet, is revoked; each key a
/// registration here proved, not revoked yet, is revoked. Anything else changes nothing.
pub fn learn(
    registrar: &Registrar,
    own: &PermguardId,
    revoked: &Revoked,
    initiator: &Principal,
    now: u64,
) -> Result<Learnt, Refusal> {
    let registry = registrar.registry()?;
    let mut learnt = Learnt::default();
    for host in &revoked.hosts {
        if host.kind() != Kind::Host
            || host.org() != own.org()
            || host.partition() != own.partition()
        {
            continue;
        }
        let Some(host_id) = host
            .name()
            .and_then(|name| crate::secrets::parse_uuid(name.as_str()))
        else {
            continue;
        };
        let enrolled = registry.hosts.get(&uuid_text(&host_id));
        if enrolled.is_none_or(|enrolled| {
            enrolled.revoked_at.is_some() || enrolled.identifier != host.to_string()
        }) {
            continue;
        }
        registrar.revoke_host(initiator, &host_id, now)?;
        learnt.hosts += 1;
    }
    for key in &revoked.keys {
        if !registry.credentials.contains_key(key) || registry.revoked_keys.contains_key(key) {
            continue;
        }
        registrar.revoke_key(initiator, key, now)?;
        learnt.keys += 1;
    }
    Ok(learnt)
}
