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
        self.of_or_init(context.plane(), init)
    }

    /// The `T` of the Data Plane of `context`, when it was built.
    pub(crate) fn get(&self, context: &PlaneContext<'_>) -> Option<T> {
        self.of(context.plane())
    }

    /// The `T` of the Data Plane registered under `plane`, built by `init` on its first use.
    fn of_or_init(&self, plane: &'static str, init: impl FnOnce() -> T) -> T {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.entry(plane).or_insert_with(init).clone()
    }

    /// The `T` of the Data Plane registered under `plane`, when it was built.
    fn of(&self, plane: &'static str) -> Option<T> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(plane)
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::PerSpace;

    /// SEC-018, D-604: two Data Planes of one Host, registered under their own keys, are given two
    /// deciders, logs, audits and temporal paths, each built once and shared by that Data Plane's
    /// surfaces; one Data Plane's is never another's.
    #[test]
    fn sec_018_each_data_plane_of_a_host_has_its_own_and_builds_it_once() {
        const BILLING: &str = "data/0198f2aa-0000-7000-8000-000000000002";
        const PAYMENTS: &str = "data/0198f2aa-0000-7000-8000-000000000005";
        let per_space: PerSpace<Arc<&'static str>> = PerSpace::new();
        let built = AtomicUsize::new(0);
        let of = |plane: &'static str| {
            per_space.of_or_init(plane, || {
                built.fetch_add(1, Ordering::SeqCst);
                Arc::new(plane)
            })
        };
        assert!(per_space.is_empty());
        assert!(per_space.of(BILLING).is_none());
        let (billing, payments) = (of(BILLING), of(PAYMENTS));
        assert!(!Arc::ptr_eq(&billing, &payments), "one each");
        assert_eq!((*billing, *payments), (BILLING, PAYMENTS));
        // HTTP, gRPC and the synchronization of one Data Plane share its one.
        assert!(Arc::ptr_eq(&of(BILLING), &billing));
        assert!(Arc::ptr_eq(
            &per_space.of(PAYMENTS).expect("built"),
            &payments
        ));
        assert_eq!(built.load(Ordering::SeqCst), 2, "each built once");
    }
}
