// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The drain (WP-2.7): readiness goes false first, every intake stops before any drain waits,
//! in-flight requests finish within `drain_timeout`, service hooks run in reverse order, one
//! total budget bounds it all, and a drain that does not complete is never reported clean.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use axum::Router;
use axum::routing::get;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::Notify;

use permguard_core::config::{
    SETTING_SHUTDOWN_DEREGISTER_DELAY, SETTING_SHUTDOWN_DRAIN_TIMEOUT, SETTING_SHUTDOWN_TIMEOUT,
};
use permguard_core::{
    BoxFuture, BuildSettings, Config, Drained, IncompleteDrain, Layers, ProductIdentity,
    ServerContext, ServerHost, Service, ready,
};
use permguard_server::DefaultServerHost;
use permguard_std::audit::RecordingAuditSink;
use permguard_std::storage::MemoryStorage;
use permguard_transport::Surface;

fn identity() -> ProductIdentity {
    ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>")
}

fn config(drain: &str, total: &str) -> Config {
    Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(vec![
            (SETTING_SHUTDOWN_DRAIN_TIMEOUT.to_owned(), drain.to_owned()),
            (SETTING_SHUTDOWN_TIMEOUT.to_owned(), total.to_owned()),
        ]),
    )
    .expect("the config builds")
}

/// Writes down every hook the host called, in order.
struct Hooks {
    name: &'static str,
    journal: Arc<Mutex<Vec<String>>>,
    drained: Drained,
}

impl Hooks {
    fn note(&self, what: &str) {
        self.journal
            .lock()
            .unwrap()
            .push(format!("{} {what}", self.name));
    }
}

impl Service for Hooks {
    fn name(&self) -> &'static str {
        self.name
    }

    fn start<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        ready(Ok(()))
    }

    fn stop_intake(&self, context: &ServerContext<'_>) {
        assert!(!context.health().is_ready(), "readiness goes false first");
        self.note("intake");
    }

    fn drain<'a>(
        &'a self,
        _context: &'a ServerContext<'a>,
        _deadline: std::time::Instant,
    ) -> BoxFuture<'a, Result<Drained>> {
        self.note("drain");
        ready(Ok(self.drained.clone()))
    }

    fn stop<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        self.note("stop");
        ready(Ok(()))
    }
}

/// A drain hook that never finishes on its own.
struct Stuck;

impl Service for Stuck {
    fn name(&self) -> &'static str {
        "stuck"
    }

    fn start<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        ready(Ok(()))
    }

    fn drain<'a>(
        &'a self,
        _context: &'a ServerContext<'a>,
        _deadline: std::time::Instant,
    ) -> BoxFuture<'a, Result<Drained>> {
        Box::pin(async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            Ok(Drained::Complete)
        })
    }
}

async fn run(services: &[Box<dyn Service>], config: &Config) -> Result<()> {
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let context = ServerContext::new(identity(), config, &storage, &audit).with_services(services);
    DefaultServerHost::new()
        .run(&context, Box::pin(std::future::ready(())))
        .await
}

fn incomplete(outcome: Result<()>) -> IncompleteDrain {
    let error = outcome.expect_err("the drain is incomplete");
    error
        .downcast_ref::<IncompleteDrain>()
        .cloned()
        .unwrap_or_else(|| panic!("not an incomplete drain: {error:#}"))
}

/// When intake stopped, counted from the shutdown.
struct Timed {
    from: tokio::time::Instant,
    at: Arc<Mutex<Option<Duration>>>,
}

impl Service for Timed {
    fn name(&self) -> &'static str {
        "timed"
    }

    fn start<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        ready(Ok(()))
    }

    fn stop_intake(&self, context: &ServerContext<'_>) {
        assert!(!context.health().is_ready(), "readiness goes false first");
        *self.at.lock().unwrap() = Some(self.from.elapsed());
    }
}

/// The listeners serve through `shutdown.deregister_delay` after readiness goes false, the time
/// an orchestrator takes to remove the endpoint, and only then does intake stop; none by default.
#[tokio::test(start_paused = true)]
async fn intake_stops_only_after_the_deregistration_delay() {
    for (delay, at_least) in [(None, Duration::ZERO), (Some("3s"), Duration::from_secs(3))] {
        let mut settings = vec![
            (SETTING_SHUTDOWN_DRAIN_TIMEOUT.to_owned(), "10s".to_owned()),
            (SETTING_SHUTDOWN_TIMEOUT.to_owned(), "15s".to_owned()),
        ];
        if let Some(delay) = delay {
            settings.push((
                SETTING_SHUTDOWN_DEREGISTER_DELAY.to_owned(),
                delay.to_owned(),
            ));
        }
        let config = Config::from_layers(
            BuildSettings::new("9.9.9", "2026", "Test Holder"),
            Vec::<String>::new(),
            Layers::new().with_file(settings),
        )
        .expect("the config builds");
        let at = Arc::new(Mutex::new(None));
        let services: Vec<Box<dyn Service>> = vec![Box::new(Timed {
            from: tokio::time::Instant::now(),
            at: Arc::clone(&at),
        })];
        run(&services, &config).await.expect("a clean run");
        let stopped = at.lock().unwrap().expect("intake stopped");
        assert!(
            stopped >= at_least,
            "{delay:?}: intake stopped after {stopped:?}"
        );
        assert!(
            stopped < at_least + Duration::from_secs(1),
            "{delay:?}: {stopped:?}"
        );
    }
}

/// A Plane registered with the lifecycle, and what it was through the deregister delay: its phase
/// and whether a probe was told it serves, sampled once readiness went false, and its phase when
/// intake stopped.
struct Observed {
    during: Arc<Mutex<Option<(permguard_core::lifecycle::Phase, bool, bool)>>>,
    at_intake: Arc<Mutex<Option<permguard_core::lifecycle::Phase>>>,
}

impl Service for Observed {
    fn name(&self) -> &'static str {
        "observed"
    }

    fn start<'a>(&'a self, context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        use permguard_core::lifecycle::{Kind, Phase};

        let health = context.health().clone();
        health
            .lifecycle()
            .enter("data", Kind::Plane, false, Phase::Ready);
        let during = Arc::clone(&self.during);
        tokio::spawn(async move {
            let plane = permguard_core::PlaneHealth::new(health.clone(), "data");
            // Once the Host stops being ready, a second into the delay.
            while health.lifecycle().phase(permguard_core::lifecycle::HOST) != Some(Phase::Draining)
            {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            *during.lock().unwrap() = Some((plane.phase(), plane.serving(), health.is_ready()));
        });
        ready(Ok(()))
    }

    fn stop_intake(&self, context: &ServerContext<'_>) {
        *self.at_intake.lock().unwrap() = context.health().lifecycle().phase("data");
    }
}

/// BUG-0280: through `shutdown.deregister_delay` a Plane keeps accepting work, so a request a
/// load balancer still routes is served, while `/readyz` and the Plane's gRPC health say not
/// ready; it enters Draining, and its routes answer `plane_not_ready`, only when intake stops.
#[tokio::test(start_paused = true)]
async fn a_plane_serves_through_the_deregister_delay_and_drains_after_it() {
    use permguard_core::lifecycle::Phase;

    let config = Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(vec![
            (SETTING_SHUTDOWN_DRAIN_TIMEOUT.to_owned(), "10s".to_owned()),
            (SETTING_SHUTDOWN_TIMEOUT.to_owned(), "15s".to_owned()),
            (
                SETTING_SHUTDOWN_DEREGISTER_DELAY.to_owned(),
                "3s".to_owned(),
            ),
        ]),
    )
    .expect("the config builds");
    let during = Arc::new(Mutex::new(None));
    let at_intake = Arc::new(Mutex::new(None));
    let services: Vec<Box<dyn Service>> = vec![Box::new(Observed {
        during: Arc::clone(&during),
        at_intake: Arc::clone(&at_intake),
    })];
    run(&services, &config).await.expect("a clean run");

    let (phase, serving, ready) = during.lock().unwrap().expect("sampled during the delay");
    assert!(phase.accepts_work(), "the Plane accepts work: {phase:?}");
    assert!(!serving, "a probe of the Plane reads not serving");
    assert!(!ready, "/readyz reads not ready");
    assert_eq!(*at_intake.lock().unwrap(), Some(Phase::Draining));
}

#[tokio::test]
async fn every_intake_stops_before_any_drain_and_hooks_run_in_reverse_order() {
    let journal = Arc::new(Mutex::new(Vec::new()));
    let services: Vec<Box<dyn Service>> = ["first", "second", "third"]
        .into_iter()
        .map(|name| {
            Box::new(Hooks {
                name,
                journal: Arc::clone(&journal),
                drained: Drained::Complete,
            }) as Box<dyn Service>
        })
        .collect();

    run(&services, &config("2s", "3s"))
        .await
        .expect("a clean drain is a clean run");

    assert_eq!(
        *journal.lock().unwrap(),
        vec![
            "third intake",
            "second intake",
            "first intake",
            "third drain",
            "second drain",
            "first drain",
            "third stop",
            "second stop",
            "first stop",
        ]
    );
}

#[tokio::test]
async fn a_hook_that_reports_unfinished_work_makes_the_drain_incomplete_and_the_rest_still_runs() {
    let journal = Arc::new(Mutex::new(Vec::new()));
    let services: Vec<Box<dyn Service>> = vec![
        Box::new(Hooks {
            name: "producer",
            journal: Arc::clone(&journal),
            drained: Drained::Incomplete("12 records unshipped".to_owned()),
        }),
        Box::new(Hooks {
            name: "listener",
            journal: Arc::clone(&journal),
            drained: Drained::Complete,
        }),
    ];

    let drained = incomplete(run(&services, &config("2s", "3s")).await);
    assert_eq!(
        drained.unfinished,
        vec!["producer: 12 records unshipped".to_owned()]
    );
    // Incomplete is not a reason to stop releasing: every service was still stopped.
    let journal = journal.lock().unwrap();
    assert!(journal.contains(&"producer stop".to_owned()), "{journal:?}");
    assert!(journal.contains(&"listener stop".to_owned()), "{journal:?}");
}

#[tokio::test(start_paused = true)]
async fn a_forced_timeout_is_incomplete_and_never_reported_clean() {
    let services: Vec<Box<dyn Service>> = vec![Box::new(Stuck)];

    let drained = incomplete(run(&services, &config("2s", "3s")).await);
    assert_eq!(drained.unfinished.len(), 1, "{drained:?}");
    assert!(
        drained.unfinished[0].starts_with("stuck: the drain deadline passed"),
        "{drained:?}"
    );
}

#[test]
fn an_incomplete_drain_exits_75_and_any_other_failure_exits_1() {
    let drained = anyhow::Error::new(IncompleteDrain {
        unfinished: vec!["x".to_owned()],
    })
    .context("running the server");
    assert_eq!(
        format!("{:?}", permguard_server::app::exit_code_of(&drained)),
        format!("{:?}", std::process::ExitCode::from(75))
    );
    assert_eq!(permguard_core::EXIT_DRAIN_INCOMPLETE, 75);
    let other = anyhow::anyhow!("the port is already bound");
    assert_eq!(
        format!("{:?}", permguard_server::app::exit_code_of(&other)),
        format!("{:?}", std::process::ExitCode::FAILURE)
    );
}

/// A service owning one real listener, whose handler takes `work` to answer.
struct Listener {
    surface: Mutex<Option<Surface>>,
}

impl Listener {
    /// The listener, its address, and what its handler notifies as a request reaches it.
    async fn bound(work: Duration) -> (Self, SocketAddr, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let router = Router::new().route(
            "/slow",
            get({
                let entered = Arc::clone(&entered);
                move || {
                    entered.notify_one();
                    async move {
                        tokio::time::sleep(work).await;
                        "done"
                    }
                }
            }),
        );
        let surface = Surface::listener("test", "127.0.0.1:0", router)
            .start()
            .await
            .expect("the listener binds");
        let address = surface.address();
        (
            Self {
                surface: Mutex::new(Some(surface)),
            },
            address,
            entered,
        )
    }
}

/// Waits until a request has reached the handler, rather than for a time it usually takes.
async fn reached(entered: &Notify) {
    tokio::time::timeout(Duration::from_secs(10), entered.notified())
        .await
        .expect("the request reaches its handler");
}

impl Service for Listener {
    fn name(&self) -> &'static str {
        "listener"
    }

    fn start<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        ready(Ok(()))
    }

    fn stop_intake(&self, _context: &ServerContext<'_>) {
        if let Some(surface) = self.surface.lock().unwrap().as_ref() {
            surface.stop_intake();
        }
    }

    fn drain<'a>(
        &'a self,
        _context: &'a ServerContext<'a>,
        deadline: std::time::Instant,
    ) -> BoxFuture<'a, Result<Drained>> {
        let surface = self.surface.lock().unwrap().take();
        Box::pin(permguard_server::host::drain_surfaces(
            "test",
            surface.into_iter().collect(),
            deadline,
        ))
    }
}

/// Sends `GET /slow` and returns what came back, or the I/O error.
async fn ask(address: SocketAddr) -> std::io::Result<String> {
    let mut stream = tokio::net::TcpStream::connect(address).await?;
    stream
        .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut said = Vec::new();
    stream.read_to_end(&mut said).await?;
    Ok(String::from_utf8_lossy(&said).into_owned())
}

/// The shutdown signal arrives while a request is in flight: it finishes within the drain, and
/// the drain is clean.
#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_during_an_in_flight_request_lets_it_finish_within_the_drain() {
    let (listener, address, entered) = Listener::bound(Duration::from_millis(300)).await;
    let services: Vec<Box<dyn Service>> = vec![Box::new(listener)];
    let config = config("5s", "6s");
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();

    let in_flight = tokio::spawn(ask(address));
    // The request reaches its handler, then the process is asked to stop.
    reached(&entered).await;

    let context =
        ServerContext::new(identity(), &config, &storage, &audit).with_services(&services);
    DefaultServerHost::new()
        .run(&context, Box::pin(std::future::ready(())))
        .await
        .expect("the in-flight request finished within the drain: clean");

    let answered = in_flight
        .await
        .unwrap()
        .expect("the in-flight request is answered");
    assert!(answered.starts_with("HTTP/1.1 200"), "{answered}");
    assert!(answered.ends_with("done"), "{answered}");
}

/// A request still running at the drain deadline is cut, and the drain is incomplete.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_outlasting_the_drain_is_cut_and_the_drain_is_incomplete() {
    let (listener, address, entered) = Listener::bound(Duration::from_secs(30)).await;
    let services: Vec<Box<dyn Service>> = vec![Box::new(listener)];
    let config = config("300ms", "1s");
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();

    let in_flight = tokio::spawn(ask(address));
    reached(&entered).await;

    let context =
        ServerContext::new(identity(), &config, &storage, &audit).with_services(&services);
    let started = std::time::Instant::now();
    let outcome = DefaultServerHost::new()
        .run(&context, Box::pin(std::future::ready(())))
        .await;
    let took = started.elapsed();

    let drained = incomplete(outcome);
    assert!(
        drained.unfinished[0].starts_with("listener: requests in flight on"),
        "{drained:?}"
    );
    assert!(
        took < Duration::from_secs(1),
        "one budget bounds it all: {took:?}"
    );
    let cut = in_flight.await.unwrap();
    assert!(
        cut.as_ref().map_or(true, |said| !said.contains("done")),
        "the cut request was not answered: {cut:?}"
    );
}

/// What the log says, kept for the test to read.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// req5 P2: the stop signal and what the stop then says to other processes are apart. Readiness
/// goes false as soon as the stop is asked, while a close to a peer that never answers still
/// waits; that close is cut at the time the drain does not use, the cut said in the log, and the
/// stop goes on to drain, the whole run within `shutdown.timeout` of the stop.
#[tokio::test(start_paused = true)]
async fn readiness_goes_false_at_the_stop_and_a_close_that_never_ends_is_cut_within_the_budget() {
    let captured = Captured::default();
    let writer = captured.clone();
    let _logging = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish(),
    );
    // A second dispatcher, alive while this one is. With one alone, tracing caches whether an
    // event is wanted by the default of the thread that reaches it first: a sibling test of this
    // process that cuts a close with no subscriber would leave this test's cut unsaid.
    let _beside = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let journal = Arc::new(Mutex::new(Vec::new()));
    let services: Vec<Box<dyn Service>> = vec![Box::new(Hooks {
        name: "plane",
        journal: Arc::clone(&journal),
        drained: Drained::Complete,
    })];
    let config = config("2s", "5s");
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let context =
        ServerContext::new(identity(), &config, &storage, &audit).with_services(&services);

    let before_stop = Arc::new(Mutex::new(None));
    let while_closing = Arc::new(Mutex::new(None));
    let stopped_at = Arc::new(Mutex::new(None));
    let shutdown = {
        let (health, before_stop, stopped_at) = (
            context.health().clone(),
            Arc::clone(&before_stop),
            Arc::clone(&stopped_at),
        );
        Box::pin(async move {
            *before_stop.lock().unwrap() = Some(health.is_ready());
            *stopped_at.lock().unwrap() = Some(tokio::time::Instant::now());
        }) as BoxFuture<'_, ()>
    };
    let closing = {
        let (health, while_closing) = (context.health().clone(), Arc::clone(&while_closing));
        Box::pin(async move {
            *while_closing.lock().unwrap() = Some(health.is_ready());
            // A peer that never answers.
            std::future::pending::<()>().await;
        }) as BoxFuture<'_, ()>
    };

    let host = DefaultServerHost::new();
    let outcome = tokio::time::timeout(
        Duration::from_secs(60),
        host.run_closing(&context, shutdown, closing),
    )
    .await
    .expect("the stop is not held by a close that never ends");
    let took = stopped_at
        .lock()
        .unwrap()
        .expect("the stop was asked")
        .elapsed();

    outcome.expect("the drain itself completed");
    assert_eq!(
        *before_stop.lock().unwrap(),
        Some(true),
        "ready before the stop"
    );
    assert_eq!(
        *while_closing.lock().unwrap(),
        Some(false),
        "readiness is false before the close waits on anyone"
    );
    assert!(
        took >= Duration::from_secs(3) && took <= Duration::from_secs(5),
        "the close cut at the time the drain does not use, 5s - 2s, and the run within \
         `shutdown.timeout`: {took:?}"
    );
    let journal = journal.lock().unwrap().clone();
    assert!(
        journal.contains(&"plane drain".to_owned()),
        "the stop went on to drain: {journal:?}"
    );
    let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.lines()
            .any(|line| line.contains("server.closing_cut") && line.contains("bound_ms=3000")),
        "the cut is said: {log}"
    );
}

/// A drain that takes all the time it is given, finishing just inside its deadline, and keeps how
/// long it was given.
struct Unhurried(Arc<Mutex<Option<Duration>>>);

impl Service for Unhurried {
    fn name(&self) -> &'static str {
        "unhurried"
    }

    fn start<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        ready(Ok(()))
    }

    fn drain<'a>(
        &'a self,
        _context: &'a ServerContext<'a>,
        deadline: std::time::Instant,
    ) -> BoxFuture<'a, Result<Drained>> {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        *self.0.lock().unwrap() = Some(left);
        Box::pin(async move {
            tokio::time::sleep(left.saturating_sub(Duration::from_millis(10))).await;
            Ok(Drained::Complete)
        })
    }

    /// The release's own work: most of the reserve it is left.
    fn stop<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(900)).await;
            Ok(())
        })
    }
}

/// req5 P2: the close, the drain and the release share `shutdown.timeout` and never exceed it. A
/// close that never ends and a drain that uses all its time still leave the release its reserve,
/// one second, the drain giving it from its own: the run ends clean within the budget, never
/// incomplete for the split alone.
#[tokio::test(start_paused = true)]
async fn a_close_that_never_ends_and_a_full_drain_still_leave_the_release_its_time() {
    let given = Arc::new(Mutex::new(None));
    let services: Vec<Box<dyn Service>> = vec![Box::new(Unhurried(Arc::clone(&given)))];
    let config = config("2s", "5s");
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let context =
        ServerContext::new(identity(), &config, &storage, &audit).with_services(&services);
    let asked = tokio::time::Instant::now();
    let outcome = DefaultServerHost::new()
        .run_closing(
            &context,
            Box::pin(std::future::ready(())),
            Box::pin(std::future::pending::<()>()),
        )
        .await;
    let took = asked.elapsed();

    outcome.expect("the run ends clean: the release kept its time");
    assert!(
        took <= Duration::from_secs(5),
        "within `shutdown.timeout`: {took:?}"
    );
    // The close cut at 5s - 2s; the drain gave the release its second, and no more.
    let given = given.lock().unwrap().expect("the drain ran");
    assert!(
        given >= Duration::from_millis(990) && given <= Duration::from_secs(1),
        "the drain's 2 s less the release's second: {given:?}"
    );
}
