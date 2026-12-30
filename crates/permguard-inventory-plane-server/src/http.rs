// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The REST binding of the Inventory Plane: `/inventory/v1/…`, each route one call into the
//! facade, under the caller's token.

use std::sync::Arc;

use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use permguard_core::{ApiError, Disclosure, ErrorClass, Refusal, codes};
use permguard_host::blocking::Blocking;
use permguard_inventory_plane::Inventory;
use permguard_transport::ActorOf;

use crate::WIRE;

/// The partition, by region, cluster, Host and space.
pub const PARTITION_PATH: &str = "/inventory/v1/partition";
/// The infrastructure serving one tenant.
pub const TENANTS_PATH: &str = "/inventory/v1/tenants";
/// One Host.
pub const HOSTS_PATH: &str = "/inventory/v1/hosts";

#[derive(Clone)]
pub(crate) struct Served {
    pub(crate) inventory: Arc<Inventory>,
    pub(crate) disclosure: Disclosure,
    /// The Inventory Plane's store pool, its reads run in (req5 P8).
    pub(crate) pool: Blocking,
}

/// The routes of the Inventory Plane's API.
pub(crate) fn routes(served: Served) -> Router {
    Router::new()
        .route(PARTITION_PATH, get(partition))
        .route(&format!("{TENANTS_PATH}/{{tenant}}"), get(tenant))
        .route(&format!("{HOSTS_PATH}/{{host_id}}"), get(host))
        .with_state(served)
}

fn answer<T: Serialize>(served: &Served, result: Result<T, Refusal>) -> Response {
    match result {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(refusal) => WIRE.http_refusal(&refusal, served.disclosure),
    }
}

/// Runs a read off the async workers, in the plane's store pool: the store is read from the
/// volume or the database. A full pool sheds it, `overloaded` (503).
async fn blocking<T: Send + 'static>(
    served: &Served,
    call: impl FnOnce(&Inventory) -> Result<T, Refusal> + Send + 'static,
) -> Result<T, Refusal> {
    served
        .pool
        .call(
            permguard_inventory_plane::COMPONENT,
            &served.inventory,
            call,
        )
        .await
}

/// `?region=…`, the one member the partition's query takes: a region is a segment of an
/// identifier, so it is never encoded; anything else is refused.
fn region(query: Option<&str>) -> Result<Option<String>, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(None);
    };
    match query.split_once('=') {
        Some(("region", region)) if !region.contains(['&', '%', '+']) => {
            Ok(Some(region.to_owned()))
        }
        _ => Err(Refusal::Api(ApiError::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            "the query names `region` at most, once",
        ))),
    }
}

/// `GET /inventory/v1/partition[?region=…]`.
async fn partition(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let region = match region(query.as_deref()) {
        Ok(region) => region,
        Err(refusal) => return WIRE.http_refusal(&refusal, served.disclosure),
    };
    let result = blocking(&served, move |inventory| {
        inventory.partition(&actor, region.as_deref())
    })
    .await;
    answer(&served, result)
}

/// `GET /inventory/v1/tenants/{tenant}`.
async fn tenant(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
) -> Response {
    let result = blocking(&served, move |inventory| inventory.tenant(&actor, &tenant)).await;
    answer(&served, result)
}

/// `GET /inventory/v1/hosts/{host_id}`.
async fn host(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(host_id): Path<String>,
) -> Response {
    let result = blocking(&served, move |inventory| inventory.host(&actor, &host_id)).await;
    answer(&served, result)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;
    use std::time::Duration;

    use http_body_util::BodyExt as _;
    use permguard_core::Refusal;
    use permguard_core::authz::{Resource, Selector};
    use permguard_core::identifier::HostId;
    use permguard_host::authz::{Authorization, PublicGrant};
    use permguard_host::blocking::{Blocking, Store};
    use permguard_host::inventory::Ack;
    use permguard_host::listed::Listed;
    use permguard_host::membership::registration::testing::registrar_on;
    use permguard_host::platform::HeldPlatform;
    use permguard_host::spaces::PlaneId;
    use permguard_host::time::TimeGuard;
    use permguard_inventory_plane::hosts::{Change, HostStore, Kept, StoreError};
    use permguard_inventory_plane::{Inventory, Liveness};
    use tower::ServiceExt as _;

    use super::{PARTITION_PATH, Served, routes};

    /// Hosts kept where every call answers after its delay, none kept.
    struct SlowHosts(Duration);

    impl HostStore for SlowHosts {
        fn change(
            &self,
            _host_id: HostId,
            _change: Change<'_>,
        ) -> Result<Result<Ack, Refusal>, StoreError> {
            std::thread::sleep(self.0);
            Err(StoreError("slow".to_owned()))
        }

        fn get(&self, _host_id: HostId) -> Result<Option<Kept>, StoreError> {
            std::thread::sleep(self.0);
            Ok(None)
        }

        fn all(&self) -> Result<Listed<Kept>, StoreError> {
            std::thread::sleep(self.0);
            Ok(Listed::default())
        }
    }

    /// req5 P8: behind Hosts that answer each read after a second and a half, partition reads,
    /// as many at once as the Inventory Plane's store pool holds and more than the runtime's
    /// workers, hold threads of the pool, never a worker; one more is refused at once,
    /// `overloaded` (503).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_hosts_hold_the_pool_and_never_the_workers() {
        const SLOW: Duration = Duration::from_millis(1500);
        let record = permguard_host::platform::testing::record("https://localhost:8443")
            .expect("a platform record");
        let platform = HeldPlatform::in_memory(record.platform().clone());
        let own = record.inventory().identifier.clone();
        platform.offer(record);
        let registrations =
            std::env::temp_dir().join(format!("pg-inventory-slow-hosts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&registrations);
        let inventory = Inventory::new(
            own,
            Arc::new(SlowHosts(SLOW)),
            // `inventory.read` public on the Inventory Plane: this test is about the pool.
            Arc::new(Authorization::public_only(&[PublicGrant::new(
                &[permguard_core::authz::operations::INVENTORY_READ],
                Selector::under(Resource::plane(permguard_inventory_plane::SELECTOR_PLANE)),
            )])),
            Arc::new(platform),
            Arc::new(TimeGuard::system(Duration::from_secs(5))),
            Liveness {
                report_interval: Duration::from_secs(60),
                host_dead_after: Duration::from_secs(900),
            },
            registrar_on(&registrations, PlaneId::from_bytes([0x10; 16])),
            Duration::from_secs(300),
        );
        let pool = Blocking::store(
            Store::InventoryPlane,
            3,
            permguard_core::metrics::Metrics::none(),
        );
        let router = routes(Served {
            inventory: Arc::new(inventory),
            disclosure: permguard_core::Disclosure::default(),
            pool: pool.clone(),
        })
        // A caller with no credential, the public grants alone: every one, here.
        .layer(axum::Extension(std::sync::Arc::new(
            permguard_core::authz::Actor::Anonymous,
        )));
        let ask = || {
            let router = router.clone();
            async move {
                let answer = router
                    .oneshot(
                        axum::http::Request::builder()
                            .uri(PARTITION_PATH)
                            .body(axum::body::Body::empty())
                            .expect("a request"),
                    )
                    .await
                    .expect("answered");
                let status = answer.status().as_u16();
                let body = answer
                    .into_body()
                    .collect()
                    .await
                    .expect("reads")
                    .to_bytes()
                    .to_vec();
                (status, body)
            }
        };
        // Answered, slowly, when the pool has room: what the slow store serves is a read.
        let (status, body) = ask().await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        permguard_host::blocking::testing::a_slow_store_holds_the_pool_and_never_the_workers(
            &pool,
            SLOW,
            permguard_core::limits::OVERLOADED,
            ask,
        )
        .await;
        let _ = std::fs::remove_dir_all(&registrations);
    }
}
