// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The conformance suite of [`FenceStore`]: what every backend of the fences does the same way.
//!
//! | Case                               | Rule of the store                                         |
//! | ---------------------------------- | --------------------------------------------------------- |
//! | `a_tenant_never_fenced_is_open`    | nothing kept, an update starts from `open` at 0           |
//! | `an_update_is_kept_and_listed`     | what an update changes reads back, listed by tenant       |
//! | `a_refusal_writes_nothing`         | an update refused, or that changed nothing, keeps nothing |
//! | `a_round_is_kept_per_replica`      | the last round of each replica, never another's           |
//! | `updates_together_apply_one_after` | updates of one tenant at once each see the one before     |

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Barrier};

use permguard_core::fence::FenceState;
use permguard_core::identifier::{HostId, Tenant};

use super::{FenceRecord, FenceStore, Refused, Round};

/// Runs every case, each on a store `make` made empty for it.
pub fn run(make: &dyn Fn() -> Arc<dyn FenceStore>) {
    a_tenant_never_fenced_is_open(make().as_ref());
    an_update_is_kept_and_listed(make().as_ref());
    a_refusal_writes_nothing(make().as_ref());
    a_round_is_kept_per_replica(make().as_ref());
    updates_together_apply_one_after(&make());
}

fn other() -> Tenant {
    Tenant::parse("2000000000000170").expect("a tenant")
}

fn suspend(record: &mut FenceRecord) -> Result<bool, Refused> {
    record.state = FenceState::Suspended;
    record.generation += 1;
    Ok(true)
}

fn a_tenant_never_fenced_is_open(store: &dyn FenceStore) {
    assert_eq!(store.get(Tenant::Platform).expect("read"), None);
    assert!(store.list().expect("listed").is_empty());
    let updated = store
        .update(Tenant::Platform, &mut |record| {
            assert_eq!(record, &FenceRecord::open(Tenant::Platform));
            Ok(false)
        })
        .expect("updated");
    assert!(!updated.changed);
    assert_eq!(store.get(Tenant::Platform).expect("read"), None);
}

fn an_update_is_kept_and_listed(store: &dyn FenceStore) {
    store.update(other(), &mut suspend).expect("updated");
    let kept = store
        .update(Tenant::Platform, &mut suspend)
        .expect("updated");
    assert!(kept.changed);
    assert_eq!(kept.record.generation, 1);
    let read = store.get(Tenant::Platform).expect("read").expect("kept");
    assert_eq!(read, kept.record);
    let tenants: Vec<Tenant> = store
        .list()
        .expect("listed")
        .into_iter()
        .map(|record| record.tenant)
        .collect();
    assert_eq!(tenants.len(), 2);
    assert!(tenants.contains(&Tenant::Platform) && tenants.contains(&other()));
}

fn a_refusal_writes_nothing(store: &dyn FenceStore) {
    store
        .update(Tenant::Platform, &mut suspend)
        .expect("updated");
    let refused = store.update(Tenant::Platform, &mut |record| {
        record.generation = 99;
        Err(Refused::Revision { current: 1 })
    });
    assert!(matches!(
        refused,
        Err(super::Failed::Refused(Refused::Revision { current: 1 }))
    ));
    assert_eq!(
        store
            .get(Tenant::Platform)
            .expect("read")
            .expect("kept")
            .generation,
        1
    );
}

/// The Host `n`.
fn host(n: u8) -> HostId {
    HostId::from_bytes([n; 16])
}

fn a_round_is_kept_per_replica(store: &dyn FenceStore) {
    assert_eq!(store.round(host(1), "p1").expect("read"), None);
    let round = |host_id: HostId, at: u64| Round {
        host_id,
        plane_id: "p1".to_owned(),
        data_plane: "permguard://cluster.local/global/local-region/platform/data-plane/dp-01"
            .to_owned(),
        at,
        expire_after: Some(60),
    };
    store.record_round(&round(host(1), 10)).expect("kept");
    store.record_round(&round(host(2), 20)).expect("kept");
    store.record_round(&round(host(1), 30)).expect("kept");
    assert_eq!(
        store.round(host(1), "p1").expect("read"),
        Some(round(host(1), 30))
    );
    assert_eq!(
        store.round(host(2), "p1").expect("read"),
        Some(round(host(2), 20))
    );
}

fn updates_together_apply_one_after(store: &Arc<dyn FenceStore>) {
    const TOGETHER: usize = 8;
    let barrier = Arc::new(Barrier::new(TOGETHER));
    let handles: Vec<_> = (0..TOGETHER)
        .map(|_| {
            let (store, barrier) = (Arc::clone(store), Arc::clone(&barrier));
            std::thread::spawn(move || {
                barrier.wait();
                store
                    .update(Tenant::Platform, &mut |record| {
                        record.generation += 1;
                        Ok(true)
                    })
                    .expect("updated");
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("joined");
    }
    assert_eq!(
        store
            .get(Tenant::Platform)
            .expect("read")
            .expect("kept")
            .generation,
        TOGETHER as u64,
        "no update lost"
    );
}
