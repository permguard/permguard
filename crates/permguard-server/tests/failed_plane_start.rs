// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Plane that fails halfway through its start leaves nothing of it running (ISO-014): the Host
//! stops the services that started, and a Plane whose second listener cannot bind did not. What
//! does not end when it is asked is named, and holds the start no longer than its ten seconds.

#![allow(clippy::expect_used)]

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use anyhow::Result;
use permguard_core::config::{SETTING_PUBLIC_GRPC_ADDR, SETTING_PUBLIC_HTTP_ADDR};
use permguard_core::lifecycle::{Kind, Phase};
use permguard_core::{
    BoxFuture, BuildSettings, Config, Layers, PlaneContext, PlaneInstance, PlaneTask,
    ProductIdentity, ServerContext, ServerHost as _, Service, ready,
};
use permguard_server::DefaultServerHost;
use permguard_server::HostSurface;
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
    routes: Mutex<Option<Arc<()>>>,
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

    fn host_surfaces(&self) -> Vec<Arc<dyn HostSurface>> {
        Vec::new()
    }

    fn http_routes(&self, _: &PlaneContext<'_>) -> Routes {
        assert!(self.served.upgrade().is_some(), "routed once");
        let held = self.routes.lock().expect("the routes").take();
        Routes::new()
            .route("/v1/anything", get(|| async { "served" }))
            .route_layer(axum::Extension(held.expect("routed once")))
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

/// Runs the Plane, `required` or not, its route `stated` by its contract or not, with its gRPC port
/// held by somebody else, until `stop`: what the run answered, and whether its HTTP listener was
/// still there at the end of its start.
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
            routes: Mutex::new(Some(routes)),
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

/// The tasks that stopped, in the order they did.
type Stops = Arc<Mutex<Vec<&'static str>>>;

/// A background task that ends when it is asked, or never.
struct Task {
    name: &'static str,
    ends: bool,
    stops: Stops,
}

impl PlaneTask for Task {
    fn name(&self) -> &'static str {
        self.name
    }

    fn start<'a>(&'a self, _: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        ready(Ok(()))
    }

    fn stop<'a>(&'a self, _: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        if !self.ends {
            return Box::pin(std::future::pending());
        }
        self.stops.lock().expect("the stops").push(self.name);
        ready(Ok(()))
    }
}

/// A Plane a Host runs twice, whose second fails to start once its background work runs.
struct Twice {
    first: bool,
    stops: Stops,
}

impl PlaneModule for Twice {
    fn id(&self) -> &'static str {
        PLANE
    }

    fn component(&self) -> &'static str {
        "halfway-plane"
    }

    fn description(&self) -> &'static str {
        "halfway plane"
    }

    fn host_surfaces(&self) -> Vec<Arc<dyn HostSurface>> {
        Vec::new()
    }

    fn http_routes(&self, _: &PlaneContext<'_>) -> Routes {
        if self.first {
            return Routes::new();
        }
        Routes::new().route("/v1/unstated", get(|| async { "served" }))
    }

    fn grpc_routes(&self, _: &PlaneContext<'_>) -> Routes {
        Routes::new()
    }

    fn services(&self) -> Vec<Box<dyn PlaneTask>> {
        [("stuck", false), ("stuck-too", false), ("willing", true)]
            .map(|(name, ends)| {
                let stops = Arc::clone(&self.stops);
                Box::new(Task { name, ends, stops }) as Box<dyn PlaneTask>
            })
            .into()
    }

    fn another(&self) -> Option<Box<dyn PlaneModule>> {
        Some(Box::new(Self {
            first: false,
            stops: Arc::clone(&self.stops),
        }))
    }
}

/// The lines logged while a test runs, on its own thread.
#[derive(Clone, Default)]
struct Logged(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logged {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("the log").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn iso_014_a_failed_plane_whose_work_never_ends_holds_its_start_ten_seconds_a_task() {
    let logged = Logged::default();
    let writer = logged.clone();
    let _logging = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let config = Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(vec![(
            SETTING_PUBLIC_HTTP_ADDR.to_owned(),
            "127.0.0.1:0".to_owned(),
        )]),
    )
    .expect("the config builds");
    let stops = Stops::default();
    let services: Vec<Box<dyn Service>> = vec![Box::new(PlaneService::new(
        Box::new(Twice {
            first: true,
            stops: Arc::clone(&stops),
        }),
        PlaneAddresses::config_public(),
    ))];
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let mut context = ServerContext::new(
        ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>"),
        &config,
        &storage,
        &audit,
    )
    .with_services(&services);
    for key in ["halfway-one", "halfway-two"] {
        context = context.with_plane_instance(
            PLANE,
            PlaneInstance {
                key,
                config: Arc::new(config.clone()),
                state: None,
            },
        );
        context
            .health()
            .lifecycle()
            .enter(key, Kind::Plane, true, Phase::Bootstrap);
    }

    let asked = tokio::time::Instant::now();
    let host = DefaultServerHost::new();
    let outcome = tokio::time::timeout(
        Duration::from_secs(3600),
        host.run(&context, Box::pin(std::future::pending())),
    )
    .await
    .expect("the start ends, whatever does not");
    let took = asked.elapsed();

    let refused = format!("{:#}", outcome.expect_err("the start fails"));
    assert!(refused.contains("GET /v1/unstated"), "{refused}");
    assert_eq!(*stops.lock().expect("the stops"), ["willing"]);
    assert!(
        took < Duration::from_secs(21),
        "two tasks that never end have ten seconds each: {took:?}"
    );
    let lines = String::from_utf8_lossy(&logged.0.lock().expect("the log")).into_owned();
    let withdrawn = lines
        .lines()
        .find(|line| line.contains("plane.withdraw_failed"))
        .unwrap_or_else(|| panic!("nothing says what did not stop: {lines}"));
    for task in ["stuck", "stuck-too"] {
        let named = format!("stopping {task} of halfway-two: it did not finish within 10s");
        assert!(withdrawn.contains(&named), "{withdrawn}");
    }
}
