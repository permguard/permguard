// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How many peer sessions a coordinator holds open (`req1-iam-community.md` Release gate, SEC-009
//! and SEC-014; Extension points, Limits: "Per principal: the `jti` cache and sessions"). Each
//! principal, the token's (`iss`, `sub`), holds at most its share; every principal together at
//! most the coordinator's capacity. A session past its principal's share is refused
//! `principal_bound_exceeded`, whoever else is open; one the full capacity refuses is answered
//! `unavailable` and counted, never silent. A session holds its place for as long as its channel
//! is open, and gives it back when the channel ends.
//!
//! The bounds are fixed in this release, as the Operations API's per-principal bounds are; a
//! setting arrives when a deployment needs one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::metrics::Metric;

/// Peer sessions one principal may hold open at once: every replica of one identifier, each in
/// its memberships, each task with its own sessions.
pub const PER_PRINCIPAL: u32 = 256;
/// Peer sessions a coordinator holds open at once, every principal together.
pub const CAPACITY: u32 = 4096;

/// The sessions refused because the coordinator held its whole capacity (SEC-014).
pub const SATURATION: Metric = Metric::counter(
    "permguard_host_peer_sessions_saturation_total",
    "Peer sessions refused `unavailable` because this Host held its whole capacity of open \
     sessions, every principal together.",
);

/// Why a session was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The principal already holds its share.
    Share,
    /// Every principal together holds the whole capacity.
    Saturated,
}

#[derive(Debug, Default)]
struct Held {
    total: u32,
    by_principal: HashMap<String, u32>,
}

/// The open sessions of one coordinator, by principal.
#[derive(Debug)]
pub struct SessionBounds {
    held: Mutex<Held>,
    per_principal: u32,
    capacity: u32,
}

impl Default for SessionBounds {
    fn default() -> Self {
        Self::new(PER_PRINCIPAL, CAPACITY)
    }
}

impl SessionBounds {
    /// At most `per_principal` sessions a principal and `capacity` in all.
    pub fn new(per_principal: u32, capacity: u32) -> Self {
        Self {
            held: Mutex::default(),
            per_principal,
            capacity,
        }
    }

    /// Admits one session of `principal`, its place held until the [`Admitted`] is dropped.
    pub fn admit(self: &Arc<Self>, principal: &str) -> Result<Admitted, Refused> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let open = held.by_principal.get(principal).copied().unwrap_or(0);
        if open >= self.per_principal {
            return Err(Refused::Share);
        }
        if held.total >= self.capacity {
            return Err(Refused::Saturated);
        }
        held.total += 1;
        held.by_principal.insert(principal.to_owned(), open + 1);
        Ok(Admitted {
            bounds: Arc::clone(self),
            principal: principal.to_owned(),
        })
    }

    /// The sessions `principal` holds open.
    pub fn held_by(&self, principal: &str) -> u32 {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_principal
            .get(principal)
            .copied()
            .unwrap_or(0)
    }

    fn release(&self, principal: &str) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.total = held.total.saturating_sub(1);
        if let Some(open) = held.by_principal.get_mut(principal) {
            *open = open.saturating_sub(1);
            if *open == 0 {
                held.by_principal.remove(principal);
            }
        }
    }
}

/// One admitted session's place; dropping it, when the channel ends, gives the place back.
#[derive(Debug)]
pub struct Admitted {
    bounds: Arc<SessionBounds>,
    principal: String,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        self.bounds.release(&self.principal);
    }
}
