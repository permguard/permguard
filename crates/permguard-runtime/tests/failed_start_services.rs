// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A start that fails halfway releases what it had started (ISO-014): the services already running
//! are stopped in reverse order, then the storage is released, then the audit sink, within
//! `shutdown.timeout` of the failure.
//!
//! | The start                                | What is released                                    |
//! | ---------------------------------------- | --------------------------------------------------- |
//! | a service of the Host refuses            | the services before it, the storage, the sink       |
//! | a required Plane fails                   | its own duties and the Host's, the storage, the sink |
//! | a service's start is not recorded        | that service too: it runs                           |
//! | a service started never stops            | the storage and the sink, in the time kept for them |
//! | the sink never answers a stop's record   | the services and the storage, each in its turn      |

#![allow(clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use permguard_core::lifecycle::{HOST, Kind, Phase};
use permguard_core::{
    AuditError, AuditEvent, AuditSink, BoxFuture, Config, ProductIdentity, Pseudonymizer,
    ServerContext, ServerHost, Service, Storage, StorageError, ready,
};
use permguard_runtime::host::DefaultServerHost;

type Journal = Arc<Mutex<Vec<String>>>;

fn note(journal: &Journal, what: String) {
    journal.lock().expect("the journal").push(what);
}

/// What a service of these starts does.
#[derive(Clone, Copy, PartialEq)]
enum Does {
    Runs,
    /// Runs, and takes a moment to stop.
    StopsInAMoment,
    RefusesToStart,
    NeverStops,
}

/// A service that writes down its start and its stop.
struct Journaled {
    name: &'static str,
    plane: Option<&'static str>,
    does: Does,
    journal: Journal,
}

impl Service for Journaled {
    fn name(&self) -> &'static str {
        self.name
    }

    fn plane(&self) -> Option<&'static str> {
        self.plane
    }

    fn start<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        if self.does == Does::RefusesToStart {
            return ready(Err(anyhow::anyhow!("the port is already bound")));
        }
        note(&self.journal, format!("{} start", self.name));
        ready(Ok(()))
    }

    fn stop<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async {
            match self.does {
                Does::NeverStops => std::future::pending().await,
                Does::StopsInAMoment => tokio::time::sleep(Duration::from_millis(10)).await,
                Does::Runs | Does::RefusesToStart => {}
            }
            note(&self.journal, format!("{} stop", self.name));
            Ok(())
        })
    }
}

/// What a sink of these starts does, beside writing down its release.
#[derive(Clone, Copy, PartialEq)]
enum Sink {
    Answers,
    /// Refuses the record of the start of this service.
    RefusesTheStartOf(&'static str),
    /// Never answers the record of a stop.
    HangsOnStops,
}

struct JournaledSink {
    journal: Journal,
    does: Sink,
}

impl AuditSink for JournaledSink {
    fn name(&self) -> &'static str {
        "journaled"
    }

    fn shutdown(&self) -> BoxFuture<'_, std::result::Result<(), AuditError>> {
        note(&self.journal, "audit released".to_owned());
        ready(Ok(()))
    }

    fn record<'a>(
        &'a self,
        event: &'a AuditEvent<'a>,
        _policy: Option<&'a dyn Pseudonymizer>,
    ) -> BoxFuture<'a, std::result::Result<(), AuditError>> {
        let of = event.subject().render(None);
        match (self.does, event.action()) {
            (Sink::RefusesTheStartOf(name), "service.start") if of.contains(name) => {
                ready(Err(AuditError::unavailable("the trail is full")))
            }
            (Sink::HangsOnStops, "service.stop") => Box::pin(std::future::pending()),
            _ => ready(Ok(())),
        }
    }
}

/// A store that writes down its release alone.
struct JournaledStorage(Journal);

impl Storage for JournaledStorage {
    fn name(&self) -> &'static str {
        "journaled"
    }

    fn put<'a>(
        &'a self,
        _: &'a str,
        _: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<(), StorageError>> {
        ready(Ok(()))
    }

    fn get<'a>(
        &'a self,
        _: &'a str,
    ) -> BoxFuture<'a, std::result::Result<Option<Vec<u8>>, StorageError>> {
        ready(Ok(None))
    }

    fn shutdown(&self) -> BoxFuture<'_, std::result::Result<(), StorageError>> {
        note(&self.0, "storage released".to_owned());
        ready(Ok(()))
    }
}

/// Runs `services`, each with its name, its Plane and what it does, a Plane named required, until
/// the start fails: why it failed, what was written down, and how long the run took.
async fn failed_start(
    services: &[(&'static str, Option<&'static str>, Does)],
    sink: Sink,
) -> (String, Vec<String>, Duration) {
    let journal = Journal::default();
    let running: Vec<Box<dyn Service>> = services
        .iter()
        .map(|(name, plane, does)| {
            Box::new(Journaled {
                name,
                plane: *plane,
                does: *does,
                journal: Arc::clone(&journal),
            }) as Box<dyn Service>
        })
        .collect();
    let config = Config::default();
    let storage = JournaledStorage(Arc::clone(&journal));
    let audit = JournaledSink {
        journal: Arc::clone(&journal),
        does: sink,
    };
    let context = ServerContext::new(
        ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>"),
        &config,
        &storage,
        &audit,
    )
    .with_services(&running);
    for plane in services.iter().filter_map(|(_, plane, _)| *plane) {
        context
            .health()
            .lifecycle()
            .enter(plane, Kind::Plane, true, Phase::Bootstrap);
    }

    let asked = tokio::time::Instant::now();
    let refused = DefaultServerHost::new()
        .run(&context, Box::pin(std::future::pending()))
        .await
        .expect_err("the start fails");
    let took = asked.elapsed();
    assert!(!context.health().is_ready(), "never ready");
    assert_ne!(
        context.health().lifecycle().phase(HOST),
        Some(Phase::Serving),
        "never serving"
    );
    let written = journal.lock().expect("the journal").clone();
    (format!("{refused:#}"), written, took)
}

#[tokio::test]
async fn iso_014_a_start_that_fails_stops_the_services_it_had_started() {
    let (refused, written, _) = failed_start(
        &[
            ("first", None, Does::Runs),
            ("second", None, Does::Runs),
            ("refusing", None, Does::RefusesToStart),
            ("never", None, Does::Runs),
        ],
        Sink::Answers,
    )
    .await;

    assert!(refused.contains("refusing"), "{refused}");
    assert_eq!(
        written,
        [
            "first start",
            "second start",
            "second stop",
            "first stop",
            "storage released",
            "audit released"
        ]
    );
}

#[tokio::test]
async fn iso_014_a_required_plane_that_fails_takes_down_the_whole_start() {
    let (refused, written, _) = failed_start(
        &[
            ("host", None, Does::Runs),
            ("other-duty", Some("other"), Does::Runs),
            ("duty", Some("edge"), Does::Runs),
            ("listener", Some("edge"), Does::RefusesToStart),
        ],
        Sink::Answers,
    )
    .await;

    assert!(refused.contains("listener"), "{refused}");
    assert_eq!(
        written,
        [
            "host start",
            "other-duty start",
            "duty start",
            "duty stop",
            "other-duty stop",
            "host stop",
            "storage released",
            "audit released"
        ]
    );
}

#[tokio::test]
async fn iso_014_a_service_whose_start_is_not_recorded_is_stopped() {
    let (refused, written, _) = failed_start(
        &[("unrecorded", None, Does::Runs)],
        Sink::RefusesTheStartOf("unrecorded"),
    )
    .await;

    assert!(refused.contains("the trail is full"), "{refused}");
    assert_eq!(
        written,
        [
            "unrecorded start",
            "unrecorded stop",
            "storage released",
            "audit released"
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn iso_014_a_service_that_never_stops_leaves_the_release_its_time() {
    let (refused, written, took) = failed_start(
        &[
            ("stuck", None, Does::NeverStops),
            ("refusing", None, Does::RefusesToStart),
        ],
        Sink::Answers,
    )
    .await;

    assert!(refused.contains("refusing"), "{refused}");
    assert_eq!(
        written,
        ["stuck start", "storage released", "audit released"]
    );
    assert!(
        took <= Config::default().shutdown_timeout(),
        "past `shutdown.timeout`: {took:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn iso_014_a_start_that_fails_over_a_sink_that_hangs_stops_every_service() {
    let (refused, written, took) = failed_start(
        &[
            ("one", None, Does::StopsInAMoment),
            ("two", None, Does::StopsInAMoment),
            ("three", None, Does::StopsInAMoment),
            ("refusing", None, Does::RefusesToStart),
        ],
        Sink::HangsOnStops,
    )
    .await;

    assert!(refused.contains("refusing"), "{refused}");
    assert_eq!(
        written,
        [
            "one start",
            "two start",
            "three start",
            "three stop",
            "two stop",
            "one stop",
            "storage released",
            "audit released"
        ]
    );
    assert!(
        took <= Config::default().shutdown_timeout(),
        "past `shutdown.timeout`: {took:?}"
    );
}
