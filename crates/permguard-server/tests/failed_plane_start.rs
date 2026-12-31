// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Plane that fails halfway through its start leaves nothing of it running (ISO-014): the Host
//! stops the services that started, and a Plane whose second listener cannot bind did not.

#![allow(clippy::expect_used)]

use std::sync::{Arc, Weak};

use anyhow::Result;
use permguard_core::config::{SETTING_PUBLIC_GRPC_ADDR, SETTING_PUBLIC_HTTP_ADDR};
use permguard_core::lifecycle::{Kind, Phase};
use permguard_core::{
    BuildSettings, Config, Layers, PlaneContext, ProductIdentity, ServerContext, ServerHost as _,
    Service,
};
use permguard_server::DefaultServerHost;
use permguard_server::plane::routes::{Routes, get};
use permguard_server::plane::{PlaneAddresses, PlaneModule, PlaneService};
use permguard_std::audit::RecordingAuditSink;
use permguard_std::storage::MemoryStorage;

const PLANE: &str = "halfway";

/// A Plane whose HTTP routes hold the one strong reference to what `served` looks at: gone once
/// its listener is.
struct Halfway {
    /// Whether its contract states the route it serves.
    stated: bool,
    served: Weak<()>,
    routes: std::sync::Mutex<Option<Arc<()>>>,
}

impl PlaneModule for Halfway {
    fn id(&self) -> &'static str {
        PLANE
    }

    fn component(&self) -> &'static str {
        "halfway-plane"
    }

    fn description(&self) -> &'static str {
        "halfway plane"
    }

    fn http_routes(&self, _: &PlaneContext<'_>) -> Routes {
        assert!(self.served.upgrade().is_some(), "routed once");
        let held = self.routes.lock().expect("the routes").take();
        Routes::new()
            .route("/v1/anything", get(|| async { "served" }))
            .layer(axum::Extension(held.expect("routed once")))
    }

    fn contracts(&self) -> Vec<&'static str> {
        if !self.stated {
            return Vec::new();
        }
        vec![
            r#"{"paths": {"/v1/anything": {"get": {"x-permguard-endpoint": {
                "plane": "halfway", "credential": "no"
            }}}}}"#,
        ]
    }

    fn grpc_routes(&self, _: &PlaneContext<'_>) -> Routes {
        Routes::new()
    }
}

/// Runs the Plane, `required` or not, its route `stated` by its contract or not, with its gRPC port held by somebody else, until `stop`: what
/// the run answered, and whether its HTTP listener was still there at the end of its start.
async fn halfway(required: bool, stated: bool) -> (Result<()>, bool) {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let config = Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(vec![
            (
                SETTING_PUBLIC_HTTP_ADDR.to_owned(),
                "127.0.0.1:0".to_owned(),
            ),
            (
                SETTING_PUBLIC_GRPC_ADDR.to_owned(),
                taken.local_addr().expect("its address").to_string(),
            ),
        ]),
    )
    .expect("the config builds");
    let routes = Arc::new(());
    let served = Arc::downgrade(&routes);
    let services: Vec<Box<dyn Service>> = vec![Box::new(PlaneService::new(
        Box::new(Halfway {
            stated,
            served: Weak::clone(&served),
            routes: std::sync::Mutex::new(Some(routes)),
        }),
        PlaneAddresses::config_public(),
    ))];
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let context = ServerContext::new(
        ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>"),
        &config,
        &storage,
        &audit,
    )
    .with_services(&services);
    let lifecycle = context.health().lifecycle().clone();
    lifecycle.enter(PLANE, Kind::Plane, required, Phase::Bootstrap);

    // What a stop looks at the moment it is asked: before it, the start has ended.
    let still_served = Arc::new(std::sync::OnceLock::new());
    let seen = Arc::clone(&still_served);
    let looked = Weak::clone(&served);
    let outcome = DefaultServerHost::new()
        .run(
            &context,
            Box::pin(async move {
                let _ = seen.set(looked.upgrade().is_some());
            }),
        )
        .await;
    assert_eq!(lifecycle.phase(PLANE), Some(Phase::Failed));
    let still_served = still_served
        .get()
        .copied()
        .unwrap_or_else(|| served.upgrade().is_some());
    drop(taken);

    (outcome, still_served)
}

#[tokio::test]
async fn iso_014_a_required_plane_that_fails_halfway_leaves_no_listener() {
    let (outcome, still_served) = halfway(true, true).await;

    let refused = format!("{:#}", outcome.expect_err("the start fails"));
    assert!(refused.contains("halfway plane"), "{refused}");
    assert!(!still_served, "its HTTP listener outlived the start");
}

#[tokio::test]
async fn iso_014_an_optional_plane_that_fails_halfway_leaves_no_listener() {
    let (outcome, still_served) = halfway(false, true).await;

    outcome.expect("the rest of the Host serves and stops");
    assert!(!still_served, "its HTTP listener outlived the start");
}

#[tokio::test]
async fn iso_007_a_plane_that_serves_what_no_contract_states_does_not_start() {
    let (outcome, still_served) = halfway(true, false).await;

    let refused = format!("{:#}", outcome.expect_err("the start fails"));
    assert!(
        refused.contains(
            "the halfway plane serves what no contract states, so nothing says who may ask it: \
             GET /v1/anything"
        ),
        "{refused}"
    );
    assert!(!still_served, "it listened");
}
