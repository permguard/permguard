// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An Inventory Plane for this package's tests: named by the platform record, active, and read by
//! a caller with no credential, `inventory.read` being public on it.

#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use permguard_core::authz::{Resource, Selector, operations};
use permguard_host::authz::{Authorization, PublicGrant};
use permguard_host::membership::registration::testing::registrar_on;
use permguard_host::platform::HeldPlatform;
use permguard_host::time::TimeGuard;
use permguard_host_core::ids::PlaneId;
use permguard_inventory_plane::hosts::HostStore;
use permguard_inventory_plane::{Inventory, Liveness, SELECTOR_PLANE};

/// `inventory.report_interval` of the Inventory Plane under test.
pub(crate) const REPORT_INTERVAL: Duration = Duration::from_secs(60);
/// `inventory.host_dead_after` of the Inventory Plane under test.
pub(crate) const HOST_DEAD_AFTER: Duration = Duration::from_secs(900);

/// Where one test keeps its registrations, removed with it.
pub(crate) struct Volume(PathBuf);

impl Volume {
    pub(crate) fn new(test: &str) -> Self {
        let path = std::env::temp_dir().join(format!("pg-inventory-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        Self(path)
    }

    /// The Inventory Plane that keeps its Hosts in `hosts`.
    pub(crate) fn inventory(&self, hosts: Arc<dyn HostStore>) -> Inventory {
        let record = permguard_host::platform::testing::record("https://localhost:8443")
            .expect("a platform record");
        let platform = HeldPlatform::in_memory(record.platform().clone());
        let own = record.inventory().identifier.clone();
        platform.offer(record);
        Inventory::new(
            own,
            hosts,
            Arc::new(Authorization::public_only(&[PublicGrant::new(
                &[operations::INVENTORY_READ],
                Selector::under(Resource::plane(SELECTOR_PLANE)),
            )])),
            Arc::new(platform),
            Arc::new(TimeGuard::system(Duration::from_secs(5))),
            Liveness {
                report_interval: REPORT_INTERVAL,
                host_dead_after: HOST_DEAD_AFTER,
            },
            registrar_on(&self.0, PlaneId::from_bytes([0x10; 16])),
            Duration::from_secs(300),
        )
    }
}

impl Drop for Volume {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
