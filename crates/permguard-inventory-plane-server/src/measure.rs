// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Hosts that report to the Inventory Plane, measured by their liveness every minute
//! (`req1-iam-community.md` Inventory Plane, Liveness): a Host gone stale or dead shows in
//! `permguard_inventory_hosts` without a read of the API.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_core::{BoxFuture, PlaneContext, PlaneTask};
use permguard_inventory_plane::COMPONENT;
use permguard_inventory_plane::plane::Composition;

/// How often the Hosts are measured.
const EVERY: Duration = Duration::from_secs(60);

/// The pass, over the Inventory Plane its composition gives.
pub struct Measure {
    composition: Arc<Composition>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Measure {
    pub fn new(composition: Arc<Composition>) -> Self {
        Self {
            composition,
            task: Mutex::new(None),
        }
    }
}

impl PlaneTask for Measure {
    fn name(&self) -> &'static str {
        "inventory-plane-measure"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let Some(inventory) = self.composition.inventory(context) else {
                return Ok(());
            };
            let metrics = context.metrics().clone();
            let task = tokio::spawn(async move {
                let mut ticks = tokio::time::interval(EVERY);
                loop {
                    ticks.tick().await;
                    let (inventory, metrics) = (Arc::clone(&inventory), metrics.clone());
                    let measured =
                        tokio::task::spawn_blocking(move || inventory.measure(&metrics)).await;
                    if let Ok(Err(error)) = measured {
                        tracing::warn!(
                            event.name = "inventory.measure_failed",
                            component = COMPONENT,
                            error = %error,
                            "the Hosts could not be measured: the next pass tries again"
                        );
                    }
                }
            });
            *self.task.lock().unwrap_or_else(PoisonError::into_inner) = Some(task);
            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            if let Some(task) = self
                .task
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                task.abort();
            }
            Ok(())
        })
    }
}
