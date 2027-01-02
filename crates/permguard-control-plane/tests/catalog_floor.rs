// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! BUG-0345: a catalog write the storage refuses below its floor wrote nothing. It is answered as
//! not made, closed as failed rather than left for the next start, and the next change is served
//! once the space returns, with no restart.

#![allow(clippy::expect_used)]

use permguard_core::idempotency::Idempotency;
use std::path::PathBuf;
use std::sync::Arc;

use permguard_control_plane::catalog::Catalog;
use permguard_control_plane::catalog::files::FileCatalog;
use permguard_control_plane::catalog::{self, CatalogFacade, ledgers, zones};
use permguard_core::authz::{Actor, ActorContext, Authentication, Principal};
use permguard_core::catalog::Selector;
use permguard_core::fault::{self, Fault};
use permguard_core::volume::{Floors, Limit};
use permguard_core::{Disclosure, ErrorClass, Refusal, codes};
use permguard_host::composition::{Authorization, MutationHandle};
use permguard_host::operations::mutation::Mutations;
use permguard_host_core::storage::Dir;
use permguard_host_core::storage::gate;
use permguard_host_core::storage::quota::Quota;

fn actor() -> Actor {
    Actor::Authenticated(ActorContext::new(
        Principal::of_subject(
            "https://authority.test",
            "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/operator",
        )
        .expect("a principal"),
        Authentication::Certificate,
        None,
    ))
}

fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-catalog-floor-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("created");
    path
}

#[tokio::test]
async fn a_write_refused_at_the_floor_changes_nothing_and_stops_no_later_change() {
    let root = scratch("delete");
    let volume = permguard_host_core::storage::volume::Volume::claim(
        &root.join("volume"),
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("the volume is claimed");
    let engine = Arc::new(
        Mutations::open_offline(&volume, permguard_host::audit::REGISTRY, "floor")
            .expect("it opens"),
    );
    let zones_root = root.join("zones");
    let catalog: Arc<dyn Catalog> = Arc::new(FileCatalog::new(zones_root.clone()));
    let mutations = catalog::recovered(
        MutationHandle::new(Arc::clone(&engine), catalog::CATALOG_DOMAIN),
        &catalog,
    )
    .expect("nothing is left open");
    let facade = CatalogFacade {
        pool: permguard_host::blocking::for_tests(permguard_host::blocking::Store::ControlPlane),
        fences: open_fences(),
        catalog: Arc::clone(&catalog),
        recorder: None,
        disclosure: Disclosure::Full,
        audit_refusals: false,
        metrics: permguard_core::metrics::Metrics::none(),
        authorization: Arc::new(Authorization::permissive()),
        host: None,
        mutations: Some(mutations),
        exports: None,
        ledgers: None,
        witness: None,
    };
    let actor = actor();

    // A zone whose ledger index is much larger than one tombstone, so the deletion below writes
    // its tombstone and is refused at the index.
    let zone = zones::create(
        &facade,
        &actor,
        "delivery",
        permguard_core::identifier::Tenant::Platform,
        &Idempotency::keyed("request-zone"),
    )
    .await
    .expect("created")
    .zone;
    let mut held = Vec::new();
    for n in 0..24 {
        held.push(
            ledgers::create(
                &facade,
                &actor,
                &zone.id.to_string(),
                &format!("ledger-{n:02}"),
                &Idempotency::keyed(format!("request-ledger-{n}")),
            )
            .await
            .expect("created"),
        );
    }
    let first = &held[0];

    std::fs::create_dir_all(&zones_root).expect("the zones root");
    let quota = Quota::open(
        Dir::open(&zones_root).expect("opens"),
        Floors {
            free_bytes: 1024,
            free_inodes: 0,
            maintenance_bytes: 0,
            maintenance_inodes: 0,
        },
        Limit::default(),
    )
    .expect("the quota");
    let installed = gate::install(&zones_root, quota);
    let full = fault::inject(
        &zones_root,
        Fault::DiskFull {
            remaining_bytes: 3000,
        },
    );

    let refused = ledgers::delete(
        &facade,
        &actor,
        &zone.id.to_string(),
        &first.id.to_string(),
        first.revision,
        &Idempotency::keyed("request-delete"),
    )
    .await
    .expect_err("below the floor");
    let Refusal::Api(error) = refused else {
        panic!("a domain refusal, not {refused:?}");
    };
    assert_eq!(error.class(), ErrorClass::Unavailable, "{error}");
    assert_eq!(error.code(), codes::common::UNAVAILABLE, "{error}");
    assert!(error.to_string().contains("nothing was changed"), "{error}");
    // Nothing of it was made: the ledger is held, and no tombstone says it is gone.
    catalog
        .get_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
            &Selector::Id(first.id),
        )
        .expect("still held");
    assert!(
        catalog
            .ledger_tombstone(
                permguard_core::identifier::Tenant::Platform,
                zone.id,
                first.id
            )
            .expect("read")
            .is_none(),
        "its tombstone was taken back"
    );

    drop(full);
    // The space returned: the same change and the next are served, with no restart.
    ledgers::delete(
        &facade,
        &actor,
        &zone.id.to_string(),
        &first.id.to_string(),
        first.revision,
        &Idempotency::keyed("request-delete-again"),
    )
    .await
    .expect("served once the space returned");
    zones::create(
        &facade,
        &actor,
        "billing",
        permguard_core::identifier::Tenant::Platform,
        &Idempotency::keyed("request-zone-2"),
    )
    .await
    .expect("and the next change too");
    drop(installed);
    drop(volume);
}

/// Every tenant open, on fences of a fresh directory of their own: this test is about something
/// else than fences.
fn open_fences() -> std::sync::Arc<permguard_control_plane::fences::Fences> {
    let directory = std::env::temp_dir().join(format!(
        "permguard-fences-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::sync::Arc::new(permguard_control_plane::fences::Fences {
        store: std::sync::Arc::new(permguard_control_plane::fences::FileFences::new(directory)),
        ack_timeout: std::time::Duration::from_secs(300),
        max_clock_skew: std::time::Duration::from_secs(30),
        restored: None,
        dual_control: false,
        metrics: permguard_core::metrics::Metrics::none(),
        recorder: None,
        mutations: None,
        authorization: std::sync::Arc::new(permguard_host::composition::Authorization::permissive()),
        catalog: None,
    })
}
