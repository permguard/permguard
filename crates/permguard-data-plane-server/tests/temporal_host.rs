// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The event log on the Host's real stream engine (WP-6.2a, owner decisions of 2026-10-18): a
//! volume with its identity, its `host.operations` and `data.attest` rings and the engine's event
//! producer, composed as the server composes it.
//!
//! A record names the Host and its run at the engine's sequence, chained by the engine's digests;
//! the plane reads its history back from the producer across a restart and a rollover; the floor
//! it registers replaces the one the producer was built with.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::Resource;
use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_data_plane::temporal::streams::{HostSide, Streams, Written};
use permguard_events::journal::Bounds;
use permguard_events::record::{PRODUCER_CLASS_DATA_PLANE, Producer, RECORD_TYPE, Record, Stream};
use permguard_events::stream::{Codec, STREAM};
use permguard_host::composition::{Declaration, Host};
use permguard_host::identity::{Identity, Suite, directories};
use permguard_host::keys::FileKeyProvider;
use permguard_host::keys::ring::testing::DATA_ATTEST;
use permguard_host::keys::ring::{Policy, Ring};
use permguard_host::streams::Served;
use permguard_host::streams::descriptor::testing::produced;
use permguard_host::time::TimeGuard;
use permguard_host_core::rings::HOST_OPERATIONS;
use permguard_host_core::storage::volume::Volume;
use permguard_stream::engine::{Producer as EngineProducer, Streams as Engine};
use serde_json::json;

const ZONE_ID: ZoneId = ZoneId::from_bytes([0xa1; 16]);
const LEDGER_ID: LedgerId = LedgerId::from_bytes([0xb1; 16]);

fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-temporal-host-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("created");
    path
}

/// A volume with what the Host composes for the event stream.
struct HostVolume {
    root: PathBuf,
    volume: Volume,
    identity: Arc<Identity>,
    operations: Arc<Ring>,
    attest: Arc<Ring>,
    time: Arc<TimeGuard>,
}

impl HostVolume {
    fn new(tag: &str) -> Self {
        let root = scratch(tag);
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let time = Arc::new(TimeGuard::system(Duration::from_secs(30)));
        let identity = Arc::new(
            Identity::provision(
                &volume,
                Arc::new(FileKeyProvider::new(
                    directories(&volume).expect("the identity directory").1,
                )),
                Suite::Ed25519Sha256V1,
                permguard_core::time::unix_now(),
                permguard_core::time::unix_now() * 1000,
            )
            .expect("provisioned"),
        );
        let ring = |id: &'static str| {
            let ring = Arc::new(
                Ring::open(
                    &volume,
                    id,
                    Suite::Ed25519Sha256V1,
                    Policy {
                        publish_ahead: Duration::from_secs(600),
                        rotate_every: Duration::from_secs(3600),
                        retain: Duration::from_secs(7200),
                    },
                    Arc::clone(&time),
                )
                .expect("the ring opens")
                .with_binder(identity.clone()),
            );
            permguard_core::KeyManager::maintain(ring.as_ref()).expect("the first key");
            ring
        };
        let operations = ring(HOST_OPERATIONS);
        let attest = ring(DATA_ATTEST);
        Self {
            root,
            volume,
            identity,
            operations,
            attest,
            time,
        }
    }

    /// The engine's event producer, as the server builds it: sealing under `data.attest`, kept
    /// whole until the plane registers its floor.
    fn producer(&self) -> Arc<EngineProducer<Codec>> {
        Arc::new(
            Engine::open(
                &self.volume,
                &self.identity,
                Arc::clone(&self.operations),
                Arc::clone(&self.time),
            )
            .expect("the engine opens")
            .register_producer(
                permguard_host_core::ids::PlaneId::from_bytes([0x5a; 16]),
                permguard_events::stream::descriptor(),
                Codec,
            )
            .expect("registered")
            .with_signer(Arc::clone(&self.attest))
            .expect("the descriptor's ring")
            .with_retention_floor(Arc::new(permguard_stream::engine::retention::KeepWhole)),
        )
    }

    /// The plane's streams over `producer`, as the temporal interface composes them.
    fn streams(&self, producer: &Arc<EngineProducer<Codec>>) -> Streams {
        let registration = Host::builder()
            .contracts(permguard_host::membership::contracts::contracts())
            .plane_streams(
                "data",
                Arc::new(Served::default().with(STREAM, Arc::clone(producer) as _)),
            )
            .host_id(self.identity.host_id())
            .build()
            .register(Declaration::new("data").stream(produced(STREAM)))
            .expect("registers");
        Streams::new(
            self.root.join("planes/data/temporal"),
            HostSide {
                producer: registration
                    .stream_producer(STREAM)
                    .expect("declared")
                    .expect("composed"),
                host_id: self.identity.host_id(),
            },
            Bounds::default(),
        )
        .expect("the floor is registered")
    }

    fn host_hex(&self) -> String {
        self.identity.host_id().hex()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn occurrence(id: u64, source: &str) -> Record {
    let at = permguard_core::time::to_canonical(1_700_000_000 + id as i64).expect("an instant");
    let event = json!({"event_id": format!("e-{id}"), "kind": "response", "action": "Read"});
    Record {
        v: 1,
        record_type: RECORD_TYPE.to_owned(),
        stream: Stream {
            producer: Producer {
                class: PRODUCER_CLASS_DATA_PLANE.to_owned(),
                id: "proposed".to_owned(),
                instance: "proposed".to_owned(),
            },
            zone: ZONE_ID.to_string(),
            ledger: LEDGER_ID.to_string(),
        },
        seq: 0,
        prev: String::new(),
        event_type: "permguard.dogwood.event.v1".to_owned(),
        event_id: format!("e-{id}"),
        source: Some(source.to_owned()),
        token_status: None,
        occurrence_digest: permguard_events::occurrence_digest_of(&event).expect("a digest"),
        kind: "response".to_owned(),
        profile: "temporal".to_owned(),
        policy_partitions: vec!["governance".to_owned()],
        commit: "sha256:commit".to_owned(),
        history_key: None,
        occurred_at: at.clone(),
        observed_at: at,
        event,
    }
}

#[test]
fn an_event_names_the_host_and_its_run_on_the_real_engine() {
    let host = HostVolume::new("names");
    let producer = host.producer();
    let streams = host.streams(&producer);
    for id in 1..=3 {
        let (written, record) = streams
            .append(ZONE_ID, LEDGER_ID, occurrence(id, "alice"))
            .expect("durable");
        assert!(matches!(written, Written::Appended { seq, .. } if seq == id));
        assert_eq!(record.stream.producer.id, host.host_hex());
    }
    let resource = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE_ID,
        LEDGER_ID,
    );
    let run = producer
        .state(&resource)
        .expect("state")
        .expect("a run")
        .run_id;
    // On the engine, at its sequences, chained by its digests: a version 1 event stream.
    let held: Vec<serde_json::Value> = producer
        .read(&resource, 1, 100)
        .expect("the stream reads")
        .records
        .into_iter()
        .map(|(_, value)| value)
        .collect();
    assert_eq!(held.len(), 3);
    for record in &held {
        assert_eq!(record["stream"]["producer"]["id"], host.host_hex());
        assert_eq!(record["stream"]["producer"]["instance"], hex(&run));
        assert_eq!(record["source"], "alice");
    }
    permguard_events::chain::verify(&held, None).expect("one unbroken chain");
    // The plane's read back is the engine's bytes.
    assert_eq!(
        streams.read_from(ZONE_ID, LEDGER_ID, 0, 100).expect("read"),
        held
    );
    // A retry from the same source is the stored position; from another, another occurrence.
    let (retried, _) = streams
        .append(ZONE_ID, LEDGER_ID, occurrence(2, "alice"))
        .expect("a retry is an answer");
    assert_eq!(retried, Written::Idempotent { seq: 2 });
    let (other, _) = streams
        .append(ZONE_ID, LEDGER_ID, occurrence(2, "bob"))
        .expect("another source");
    assert!(matches!(other, Written::Appended { seq: 4, .. }));
}

#[test]
fn the_history_reads_back_across_a_restart_and_a_rollover_on_the_real_engine() {
    let host = HostVolume::new("restart");
    let producer = host.producer();
    let streams = host.streams(&producer);
    streams
        .append(ZONE_ID, LEDGER_ID, occurrence(1, "alice"))
        .expect("durable");
    streams
        .append(ZONE_ID, LEDGER_ID, occurrence(2, "alice"))
        .expect("durable");
    drop(streams);
    let resource = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE_ID,
        LEDGER_ID,
    );
    producer.rollover(&resource, None).expect("rolled over");
    drop(producer);

    let producer = host.producer();
    let streams = host.streams(&producer);
    let (written, record) = streams
        .append(ZONE_ID, LEDGER_ID, occurrence(3, "alice"))
        .expect("durable");
    assert!(
        matches!(written, Written::Appended { seq: 3, .. }),
        "the ordinal runs on: {written:?}"
    );
    assert_eq!(record.seq, 1, "the new run starts at one");
    let held = streams.read_from(ZONE_ID, LEDGER_ID, 0, 100).expect("read");
    assert_eq!(
        held.iter()
            .map(|record| record["event_id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>(),
        ["e-1", "e-2", "e-3"]
    );
    assert_eq!(
        streams.record_at(ZONE_ID, LEDGER_ID, 2).expect("held")["event_id"],
        "e-2"
    );
    let (retried, _) = streams
        .append(ZONE_ID, LEDGER_ID, occurrence(1, "alice"))
        .expect("a retry after the restart");
    assert_eq!(retried, Written::Idempotent { seq: 1 });
}

/// WP-6.4b: this plane's stream as the logical index reads it. Its copy of a vouched-for key is
/// only one recorded under exactly that source, so another source's occurrence of the same id is
/// never that origin's; its records come in local order with their local positions.
#[test]
fn the_logical_index_reads_only_what_a_source_vouched_for_from_this_planes_stream() {
    use permguard_data_plane::temporal::imported::Local;

    let host = HostVolume::new("logical-local");
    let producer = host.producer();
    let streams = host.streams(&producer);
    for (id, source) in [(1, "bob"), (2, "alice"), (3, "alice")] {
        streams
            .append(ZONE_ID, LEDGER_ID, occurrence(id, source))
            .expect("durable");
    }

    // `e-1` is held, but bob's: no copy of alice's `e-1`.
    assert!(
        streams
            .copy(ZONE_ID, LEDGER_ID, "alice", "e-1")
            .expect("read")
            .is_none()
    );
    // `e-3` is alice's, and only alice's.
    let copy = streams
        .copy(ZONE_ID, LEDGER_ID, "alice", "e-3")
        .expect("read")
        .expect("held");
    assert_eq!(copy["event_id"], "e-3");
    assert_eq!(copy["stream"]["producer"]["id"], host.host_hex().as_str());
    assert!(
        streams
            .copy(ZONE_ID, LEDGER_ID, "bob", "e-3")
            .expect("read")
            .is_none()
    );

    let after = |from: u64, limit: usize| -> Vec<(u64, String)> {
        streams
            .after(ZONE_ID, LEDGER_ID, from, limit)
            .expect("read")
            .into_iter()
            .map(|(position, record)| (position, record["event_id"].as_str().unwrap().to_owned()))
            .collect()
    };
    assert_eq!(
        after(0, 10),
        [
            (1, "e-1".to_owned()),
            (2, "e-2".to_owned()),
            (3, "e-3".to_owned())
        ]
    );
    assert_eq!(after(1, 1), [(2, "e-2".to_owned())]);
    assert_eq!(after(2, 10), [(3, "e-3".to_owned())]);
    assert!(after(3, 10).is_empty());
}

/// WP-6.2a: the floor the plane measures is what it registered on the engine (whose replacement
/// of its own floor the engine's tests show), per run.
#[test]
fn the_floor_the_plane_measures_is_per_run() {
    use permguard_host::composition::StreamFloor as _;
    let host = HostVolume::new("floor");
    let producer = host.producer();
    let streams = host.streams(&producer);
    for id in 1..=4 {
        streams
            .append(ZONE_ID, LEDGER_ID, occurrence(id, "alice"))
            .expect("durable");
    }
    let resource = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE_ID,
        LEDGER_ID,
    );
    let run = producer
        .state(&resource)
        .expect("state")
        .expect("a run")
        .run_id;
    // Observed at 1_700_000_001 to _004: a horizon of _003 lets the first two go.
    streams.refresh_floors(1_700_000_003).expect("measured");
    let floors = streams.floors();
    assert_eq!(floors.retention_safe(&resource.to_string(), &run), Some(2));
    assert_eq!(
        floors.retention_safe(&resource.to_string(), &[9; 16]),
        None,
        "a run never measured is kept whole"
    );
    streams.refresh_floors(1_700_000_000).expect("measured");
    assert_eq!(
        floors.retention_safe(&resource.to_string(), &run),
        Some(0),
        "nothing observed before the horizon: nothing goes"
    );
}

/// One request to the temporal surface, its status and its JSON body.
async fn ask(router: &axum::Router, method: &str, uri: &str) -> (u16, serde_json::Value) {
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    let response = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .body(axum::body::Body::empty())
                .expect("a request"),
        )
        .await
        .expect("answered");
    let status = response.status().as_u16();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("a body")
        .to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// `req1-iam-community.md` A structural change (S-001): the Data Plane keeps no journal of its own,
/// so it serves no signers of one; which key signed what it shipped is its Host's stream's
/// (`GET /host/v1/streams/{plane}/{stream_type}/signers`). Its records are not readable here
/// either: reading events is the Control Plane's surface.
#[tokio::test]
async fn the_plane_serves_neither_signers_nor_records() {
    use permguard_data_plane_server::temporal::http;

    let host = HostVolume::new("no-signers");
    let producer = host.producer();
    let streams = Arc::new(host.streams(&producer));
    streams
        .append(ZONE_ID, LEDGER_ID, occurrence(1, "alice"))
        .expect("durable");

    let metrics = permguard_core::Metrics::none();
    let mirrors = host.root.join("mirrors");
    std::fs::create_dir_all(&mirrors).expect("created");
    let submitter = Arc::new(permguard_data_plane::temporal::submit::Submitter::new(
        Arc::new(permguard_data_plane::authz::decide::Decider::new(
            mirrors,
            Arc::new(permguard_data_plane::authz::cache::Cache::new(
                64,
                8 * 1024 * 1024,
            )),
            metrics.clone(),
            None,
            256,
        )),
        Arc::clone(&streams),
        permguard_data_plane::blocking::Blocking::new(
            permguard_core::config::default_max_blocking(),
            metrics.clone(),
        ),
        metrics,
    ));
    let router = http::routes(http::Surface {
        submitter,
        disclosure: permguard_core::Disclosure::Full,
        base_url: "http://plane.test".to_owned(),
        describer: permguard_core::stages::Describer::detached("data-plane"),
        pdp: "test-plane".to_owned(),
        authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
    })
    .into_router();

    for uri in [
        format!("/temporal/v1alpha1/zones/{ZONE_ID}/ledgers/{LEDGER_ID}/signers"),
        "/events/v1alpha1/signers".to_owned(),
        format!("/events/v1alpha1/zones/{ZONE_ID}/ledgers/{LEDGER_ID}/records"),
        format!("/temporal/v1alpha1/zones/{ZONE_ID}/ledgers/{LEDGER_ID}/records"),
    ] {
        let (status, _) = ask(&router, "GET", &uri).await;
        assert_eq!(status, 404, "{uri} is not served here");
    }
}

/// Observation follows the sequence. Submissions stamp `observed_at` when they arrive, before the
/// journal sequences them, so two racing across a second boundary could be sequenced against
/// their observation, and the later one would sort before the earlier one already applied
/// (`event_out_of_order` for nothing it did). Appended, no record is observed before the one ahead
/// of it by the width of that race, across appends and across a reopening; its event time is never
/// touched, and a clock that moved further than a race could carries nothing forward.
#[test]
fn a_record_is_never_observed_before_the_one_sequenced_ahead_of_it() {
    let host = HostVolume::new("observed-floor");
    let producer = host.producer();
    let streams = host.streams(&producer);
    let observed = |record: &Record| {
        permguard_core::time::from_canonical(&record.observed_at).expect("an instant")
    };

    let (_, first) = streams
        .append(ZONE_ID, LEDGER_ID, occurrence(5, "alice"))
        .expect("durable");
    assert_eq!(observed(&first), 1_700_000_005);
    // Stamped a second earlier, sequenced after: observed with the one ahead of it.
    let (_, second) = streams
        .append(ZONE_ID, LEDGER_ID, occurrence(4, "alice"))
        .expect("durable");
    assert_eq!(
        observed(&second),
        1_700_000_005,
        "moved forward to the one ahead"
    );
    assert_eq!(
        permguard_core::time::from_canonical(&second.occurred_at),
        Some(1_700_000_004),
        "the event time is the caller's and never moves"
    );
    // A later stamp is kept as it is.
    let (_, third) = streams
        .append(ZONE_ID, LEDGER_ID, occurrence(9, "alice"))
        .expect("durable");
    assert_eq!(observed(&third), 1_700_000_009);
    drop(streams);
    drop(producer);

    // Reopened, the floor is the stream's stored tail.
    let producer = host.producer();
    let streams = host.streams(&producer);
    let (written, fourth) = streams
        .append(ZONE_ID, LEDGER_ID, occurrence(2, "alice"))
        .expect("durable");
    assert_eq!(
        observed(&fourth),
        1_700_000_009,
        "the floor survives a reopening"
    );
    let Written::Appended { seq, .. } = written else {
        panic!("a fresh occurrence is appended: {written:?}");
    };
    let stored = streams.record_at(ZONE_ID, LEDGER_ID, seq).expect("read");
    assert_eq!(
        stored["observed_at"],
        fourth.observed_at.as_str(),
        "what was stored"
    );

    // A record ahead by more than a race could be is a clock that moved: nothing is carried
    // forward from it, and the submission keeps its own stamp.
    let mut behind = occurrence(10, "alice");
    behind.observed_at =
        permguard_core::time::to_canonical(1_700_000_009 - 31).expect("an instant");
    let (_, fifth) = streams.append(ZONE_ID, LEDGER_ID, behind).expect("durable");
    assert_eq!(
        observed(&fifth),
        1_700_000_009 - 31,
        "beyond a race, never moved"
    );
}
