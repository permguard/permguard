// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Data Plane keeps once per space (`req1-iam-community.md` Host: several Planes of one
//! kind, each in its own space; Host Space Capabilities): its decider, its decision log, its
//! decision audit and its temporal path. A Host running two Data Planes, `billing-dp-01` and
//! `payments-dp-01`, gives each its own, so each decides from its own mirrors and records in its
//! own space; the three surfaces of one Data Plane, HTTP, gRPC and its synchronization, share its
//! one.
//!
//! A Data Plane is told by the key the Host registers it under, [`PlaneContext::plane`]: its
//! kind's id when it runs alone of its kind, `data/<plane_id>` beside others.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use permguard_core::PlaneContext;

/// One `T` per Data Plane of the process, built on its first use and kept for the process's life.
pub(crate) struct PerSpace<T>(Mutex<BTreeMap<&'static str, T>>);

impl<T: Clone> PerSpace<T> {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(BTreeMap::new()))
    }

    /// The `T` of the Data Plane of `context`, built by `init` on its first use: built once, under
    /// the lock, so no second one starts beside it.
    pub(crate) fn get_or_init(&self, context: &PlaneContext<'_>, init: impl FnOnce() -> T) -> T {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.entry(context.plane()).or_insert_with(init).clone()
    }

    /// The `T` of the Data Plane of `context`, when it was built.
    pub(crate) fn get(&self, context: &PlaneContext<'_>) -> Option<T> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(context.plane())
            .cloned()
    }

    /// Whether none was built yet, for any Data Plane of the process.
    pub(crate) fn is_empty(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }
}
