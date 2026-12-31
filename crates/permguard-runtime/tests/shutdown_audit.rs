// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The audit writes of a stop share its one budget (ISO-014): a sink that no longer answers makes
//! the drain incomplete at `shutdown.timeout`, and never holds the process past it.
//!
//! | The sink                            | The stop                                                |
//! | ----------------------------------- | ------------------------------------------------------- |
//! | never answers `service.stop`        | ends within `shutdown.timeout`, as an `IncompleteDrain` |
//! | never answers `server.stop`         | ends within `shutdown.timeout`, as an `IncompleteDrain` |
//! | never answers either                | the same, one budget for both                           |
//! | never answers, over three services  | stops the three and the store, then names every record  |
//! | refuses `service.stop`              | ends at once, as an `IncompleteDrain`                   |
//! | holds the thread it is written from | ends within `shutdown.timeout`, as an `IncompleteDrain` |
//! | is the Host's, its trails held      | the same                                                |
//! | answers                             | ends clean                                              |

#![allow(clippy::expect_used)]

use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use anyhow::Result;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::config::{SETTING_SHUTDOWN_DRAIN_TIMEOUT, SETTING_SHUTDOWN_TIMEOUT};
use permguard_core::identifier::HostId;
use permguard_core::{
    AuditError, AuditEvent, AuditRecorder, AuditSink, BoxFuture, BuildSettings, Config,
    IncompleteDrain, Layers, ProductIdentity, Pseudonymizer, ServerContext, ServerHost, Service,
    Storage, StorageError, ready,
};
use permguard_host::audit::store::{FileTrails, Listed, Trails};
use permguard_host::audit::trail::{Trail, TrailStore};
use permguard_host::audit::{Class, Engine, HostAuditSink, REGISTRY, Stamp};
use permguard_host::time::TimeGuard;
use permguard_host_core::storage::volume::Volume;
use permguard_runtime::host::DefaultServerHost;
use permguard_std::storage::MemoryStorage;

/// `shutdown.timeout` of these stops.
const TOTAL: Duration = Duration::from_secs(5);
/// Far past any budget: a stop still running then is one nothing bounds.
const FOREVER: Duration = Duration::from_secs(3600);

/// A sink that never answers the records of `stalled`, refuses those of `refused`, and takes every
/// other at once.
#[derive(Default)]
struct StallingSink {
    stalled: &'static [&'static str],
    refused: &'static [&'static str],
}

impl AuditSink for StallingSink {
    fn name(&self) -> &'static str {
        "stalling"
    }

    fn record<'a>(
        &'a self,
        event: &'a AuditEvent<'a>,
        _policy: Option<&'a dyn Pseudonymizer>,
    ) -> BoxFuture<'a, std::result::Result<(), AuditError>> {
        if self.stalled.contains(&event.action()) {
            return Box::pin(std::future::pending());
        }
        if self.refused.contains(&event.action()) {
            return ready(Err(AuditError::unavailable("the trail is full")));
        }
        ready(Ok(()))
    }
}

/// A service with nothing to do.
struct Idle;

impl Service for Idle {
    fn name(&self) -> &'static str {
        "idle"
    }

    fn start<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        ready(Ok(()))
    }
}

/// A configuration whose stop has `total`, `drain` of it for the drain.
fn config(drain: &str, total: &str) -> Config {
    Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(vec![
            (SETTING_SHUTDOWN_DRAIN_TIMEOUT.to_owned(), drain.to_owned()),
            (SETTING_SHUTDOWN_TIMEOUT.to_owned(), total.to_owned()),
        ]),
    )
    .expect("the configuration builds")
}

/// Runs a Host asked to stop at once over `sink`: its outcome and how long the stop took, or
/// nothing when it was still running at [`FOREVER`].
async fn stopped_over(sink: StallingSink) -> Option<(Result<()>, Duration)> {
    let config = config("2s", &format!("{}s", TOTAL.as_secs()));
    let storage = MemoryStorage::new();
    let services: Vec<Box<dyn Service>> = vec![Box::new(Idle)];
    let context = ServerContext::new(identity(), &config, &storage, &sink).with_services(&services);
    let asked = tokio::time::Instant::now();
    let host = DefaultServerHost::new();
    let run = host.run(&context, Box::pin(std::future::ready(())));
    let outcome = tokio::time::timeout(FOREVER, run).await.ok()?;
    Some((outcome, asked.elapsed()))
}

fn identity() -> ProductIdentity {
    ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>")
}

/// What an incomplete stop did not finish.
fn unfinished(outcome: Result<()>) -> Vec<String> {
    let error = outcome.expect_err("an unrecorded stop is never reported clean");
    error
        .downcast_ref::<IncompleteDrain>()
        .unwrap_or_else(|| panic!("not an incomplete drain, which exits 75: {error:#}"))
        .unfinished
        .clone()
}

/// What of a stop over a sink that stalls on `stalled` did not finish, within its budget.
async fn incomplete_within_the_budget(stalled: &'static [&'static str]) -> Vec<String> {
    let (outcome, took) = stopped_over(StallingSink {
        stalled,
        ..StallingSink::default()
    })
    .await
    .unwrap_or_else(|| panic!("the stop was still running {FOREVER:?} after it was asked"));
    assert!(took <= TOTAL, "past `shutdown.timeout`: {took:?}");
    unfinished(outcome)
}

const SERVICE_CUT: &str =
    "audit: service.stop of idle unrecorded: the shutdown budget ran out before the sink answered";
const SERVER_CUT: &str =
    "audit: server.stop unrecorded: the shutdown budget ran out before the sink answered";

#[tokio::test(start_paused = true)]
async fn iso_014_a_stalled_record_of_service_stop_is_cut_at_the_shutdown_timeout() {
    assert_eq!(
        incomplete_within_the_budget(&["service.stop"]).await,
        [SERVICE_CUT]
    );
}

#[tokio::test(start_paused = true)]
async fn iso_014_a_stalled_record_of_server_stop_is_cut_at_the_shutdown_timeout() {
    assert_eq!(
        incomplete_within_the_budget(&["server.stop"]).await,
        [SERVER_CUT]
    );
}

#[tokio::test(start_paused = true)]
async fn iso_014_the_records_of_a_stop_share_one_budget() {
    assert_eq!(
        incomplete_within_the_budget(&["service.stop", "server.stop"]).await,
        [SERVICE_CUT, SERVER_CUT]
    );
}

/// A service whose stop takes a moment, and is written down once it is done.
struct Unhurried(&'static str, Arc<Mutex<Vec<&'static str>>>);

impl Service for Unhurried {
    fn name(&self) -> &'static str {
        self.0
    }

    fn start<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        ready(Ok(()))
    }

    fn stop<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            self.1.lock().expect("the journal").push(self.0);
            Ok(())
        })
    }
}

/// A store whose release takes a moment, and is written down once it is done.
struct UnhurriedStorage(MemoryStorage, Arc<Mutex<Vec<&'static str>>>);

impl Storage for UnhurriedStorage {
    fn name(&self) -> &'static str {
        "unhurried"
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<(), StorageError>> {
        self.0.put(key, value)
    }

    fn get<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, std::result::Result<Option<Vec<u8>>, StorageError>> {
        self.0.get(key)
    }

    fn shutdown(&self) -> BoxFuture<'_, std::result::Result<(), StorageError>> {
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            self.1.lock().expect("the journal").push("the store");
            Ok(())
        })
    }
}

/// The first record is the one that hangs: what is behind it is stopped all the same, and every
/// record is named, in the order of the stops.
#[tokio::test(start_paused = true)]
async fn iso_014_a_sink_that_hangs_keeps_no_service_running() {
    let config = config("2s", &format!("{}s", TOTAL.as_secs()));
    let journal = Arc::new(Mutex::new(Vec::new()));
    let storage = UnhurriedStorage(MemoryStorage::new(), Arc::clone(&journal));
    let services: Vec<Box<dyn Service>> = ["one", "two", "three"]
        .into_iter()
        .map(|name| Box::new(Unhurried(name, Arc::clone(&journal))) as Box<dyn Service>)
        .collect();
    let sink = StallingSink {
        stalled: &["service.stop", "server.stop"],
        ..StallingSink::default()
    };
    let context = ServerContext::new(identity(), &config, &storage, &sink).with_services(&services);

    let asked = tokio::time::Instant::now();
    let outcome = DefaultServerHost::new()
        .run(&context, Box::pin(std::future::ready(())))
        .await;
    let took = asked.elapsed();

    assert_eq!(
        *journal.lock().expect("the journal"),
        ["three", "two", "one", "the store"]
    );
    assert_eq!(
        unfinished(outcome),
        [
            &SERVICE_CUT.replace("idle", "three"),
            &SERVICE_CUT.replace("idle", "two"),
            &SERVICE_CUT.replace("idle", "one"),
            SERVER_CUT,
        ]
    );
    assert!(took <= TOTAL, "past `shutdown.timeout`: {took:?}");
}

#[tokio::test(start_paused = true)]
async fn iso_014_a_service_stop_the_sink_refuses_is_an_incomplete_drain() {
    let (outcome, _) = stopped_over(StallingSink {
        refused: &["service.stop"],
        ..StallingSink::default()
    })
    .await
    .expect("the stop ends");
    let unfinished = unfinished(outcome);
    assert_eq!(unfinished.len(), 1, "{unfinished:?}");
    assert!(
        unfinished[0].starts_with("audit: service.stop of idle unrecorded: ")
            && unfinished[0].contains("the trail is full"),
        "{unfinished:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_sink_that_answers_ends_the_stop_clean() {
    let (outcome, took) = stopped_over(StallingSink::default())
        .await
        .expect("the stop ends");
    outcome.expect("clean");
    assert!(took <= TOTAL, "{took:?}");
}

/// A gate a thread waits at once it is shut, as one waits on a disk that hangs.
#[derive(Default)]
struct Gate {
    shut: Mutex<bool>,
    opened: Condvar,
}

impl Gate {
    fn shut(&self) {
        *self.shut.lock().expect("the gate") = true;
    }

    fn open(&self) {
        *self.shut.lock().expect("the gate") = false;
        self.opened.notify_all();
    }

    fn pass(&self) {
        let shut = self.shut.lock().expect("the gate");
        drop(
            self.opened
                .wait_while(shut, |shut| *shut)
                .expect("the gate"),
        );
    }
}

/// Shuts a gate when it stops: what the sink does after it is the stop's alone.
struct ShutsOnStop(Arc<Gate>);

impl Service for ShutsOnStop {
    fn name(&self) -> &'static str {
        "idle"
    }

    fn start<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        ready(Ok(()))
    }

    fn stop<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        self.0.shut();
        ready(Ok(()))
    }
}

/// Runs a Host over `sink`, which holds its thread at `gate` once its one service has stopped, on
/// the wall clock and one thread: what a held thread stops is that thread's timers.
async fn stopped_over_a_held(sink: Arc<dyn AuditSink>, gate: Arc<Gate>) -> Vec<String> {
    let config = config("100ms", "1500ms");
    let storage = MemoryStorage::new();
    let services: Vec<Box<dyn Service>> = vec![Box::new(ShutsOnStop(Arc::clone(&gate)))];
    let context = ServerContext::new(identity(), &config, &storage, sink.as_ref())
        .with_recorder(AuditRecorder::new(Arc::clone(&sink)))
        .with_services(&services);
    // Opened by a thread of its own, long after the budget: a stop the sink holds ends then, and
    // fails on its time rather than hangs.
    let (stopped, over) = std::sync::mpsc::channel::<()>();
    let opener = std::thread::spawn({
        let gate = Arc::clone(&gate);
        move || {
            let _ = over.recv_timeout(Duration::from_secs(20));
            gate.open();
        }
    });
    let asked = std::time::Instant::now();
    let outcome = DefaultServerHost::new()
        .run(&context, Box::pin(std::future::ready(())))
        .await;
    let took = asked.elapsed();
    drop(stopped);
    opener.join().expect("the gate opens");
    assert!(
        took < Duration::from_secs(10),
        "the sink held the stop, whose budget was 1.5s: {took:?}"
    );
    unfinished(outcome)
}

/// A sink that writes where it is polled, and waits at a gate to write.
struct Held(Arc<Gate>);

impl AuditSink for Held {
    fn name(&self) -> &'static str {
        "held"
    }

    fn record<'a>(
        &'a self,
        _: &'a AuditEvent<'a>,
        _: Option<&'a dyn Pseudonymizer>,
    ) -> BoxFuture<'a, std::result::Result<(), AuditError>> {
        Box::pin(async {
            self.0.pass();
            Ok(())
        })
    }
}

#[tokio::test]
async fn iso_014_a_sink_that_holds_its_thread_never_holds_the_stop() {
    let gate = Arc::new(Gate::default());
    let sink: Arc<dyn AuditSink> = Arc::new(Held(Arc::clone(&gate)));

    assert_eq!(
        stopped_over_a_held(sink, gate).await,
        [SERVICE_CUT, SERVER_CUT]
    );
}

/// The trails of a Host on a volume that hangs: whoever holds one to write waits at a gate.
struct HeldTrails {
    trails: FileTrails,
    gate: Arc<Gate>,
}

impl Trails for HeldTrails {
    fn hold(
        &self,
        class: Class,
        resource: &str,
        retention: Option<Duration>,
        work: &mut dyn FnMut(&mut Trail) -> bool,
    ) -> std::result::Result<(), String> {
        self.gate.pass();
        self.trails.hold(class, resource, retention, work)
    }

    fn view(
        &self,
        class: Class,
        resource: &str,
    ) -> std::result::Result<Option<Box<dyn TrailStore>>, String> {
        self.trails.view(class, resource)
    }

    fn held(&self) -> std::result::Result<Vec<Listed>, String> {
        self.trails.held()
    }
}

#[tokio::test]
async fn iso_014_the_hosts_own_sink_on_a_volume_that_hangs_never_holds_the_stop() {
    let root = std::env::temp_dir().join(format!(
        "permguard-runtime-shutdown-audit-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("the volume");
    let (trails, lost) = FileTrails::open(&volume, "2026-12-31").expect("the trails open");
    assert!(lost.is_empty(), "{lost:?}");
    let gate = Arc::new(Gate::default());
    let engine = Engine::over_registry(
        Arc::new(HeldTrails {
            trails,
            gate: Arc::clone(&gate),
        }),
        Vec::new(),
        REGISTRY,
        Stamp::draw(
            HostId::from_bytes([1; 16]),
            "9.9.9",
            permguard_host_core::records::zero_digest(),
        )
        .expect("a boot id"),
        Arc::new(TimeGuard::system(Duration::from_secs(30))),
        None,
    )
    .expect("the engine opens");
    let sink: Arc<dyn AuditSink> = Arc::new(HostAuditSink::new(Arc::new(engine), None));

    let unfinished = stopped_over_a_held(sink, gate).await;
    assert_eq!(unfinished[..2], [SERVICE_CUT, SERVER_CUT]);
    drop(volume);
    let _ = std::fs::remove_dir_all(&root);
}
