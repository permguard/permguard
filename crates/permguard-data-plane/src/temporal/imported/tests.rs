// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! WP-6.2c2b1: the imported origins as the Data Plane reads them.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use permguard_core::encoding::hex;
use permguard_core::identifier::{HostId, LedgerId};
use permguard_host::composition::{ConsumedPage, ConsumedRun, StreamConsumerReads};
use permguard_host::membership::import::{Checkpoint, CheckpointOrigin, CheckpointRun, Gap};
use serde_json::json;

use super::*;

const ZONE: ZoneId = ZoneId::from_bytes([0x71; 16]);
const LEDGER: LedgerId = LedgerId::from_bytes([0x72; 16]);
/// A ledger whose runs cannot all be named, ordered before [`LEDGER`].
const DAMAGED: LedgerId = LedgerId::from_bytes([0x01; 16]);
const OWN: HostId = HostId::from_bytes([9; 16]);
const ORIGIN: HostId = HostId::from_bytes([1; 16]);
const RUN: [u8; 16] = [7; 16];
const EVENT_TYPE: &str = permguard_core::domains::event::DOGWOOD_V1;

/// An imported record of `producer`'s run `run` at `seq`, occurred at `at` (epoch seconds).
fn record(producer: HostId, run: [u8; 16], seq: u64, at: i64, event_id: &str) -> Value {
    json!({
        "v": 1,
        "seq": seq,
        "event_type": EVENT_TYPE,
        "event_id": event_id,
        "source": "spiffe://acme/gateway",
        "occurrence_digest": format!("sha256:{event_id}"),
        "kind": "response",
        "occurred_at": permguard_core::time::to_rfc3339(at),
        "observed_at": permguard_core::time::to_rfc3339(at),
        "event": { "action": "Drupe::Action::Login" },
        "stream": {
            "producer": {
                "class": permguard_events::PRODUCER_CLASS_DATA_PLANE,
                "id": producer.hex(),
                "instance": hex(&run),
            },
            "zone": ZONE,
            "ledger": LEDGER,
        },
    })
}

/// The resource of the ledger `ledger` of [`ZONE`].
fn ledger(ledger: LedgerId) -> Resource {
    Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE,
        ledger,
    )
}

/// One run the fake consumer holds.
struct Held {
    run: ConsumedRun,
    records: Vec<Value>,
}

/// The Host's consumer, as the plane reads it.
#[derive(Default)]
struct Consumer {
    runs: Mutex<Vec<Held>>,
    state: Mutex<Option<State>>,
    floor: Mutex<Option<Arc<dyn StreamFloor>>>,
    reads: Mutex<usize>,
    /// Whether it also holds [`DAMAGED`], and a run under a name that is no producer's.
    damaged: Mutex<bool>,
    /// Whether it also holds a ledger that is named by no ids.
    unnamed: Mutex<bool>,
}

impl StreamConsumerReads for Consumer {
    fn runs(&self, resource: &Resource) -> Result<Vec<ConsumedRun>, String> {
        if *self.damaged.lock().unwrap() && resource == &ledger(DAMAGED) {
            return Err("a run named by no id".to_owned());
        }
        assert_eq!(
            resource,
            &Resource::ledger(
                "data",
                permguard_core::identifier::Tenant::Platform,
                ZONE,
                LEDGER
            )
        );
        Ok(self
            .runs
            .lock()
            .unwrap()
            .iter()
            .map(|held| held.run.clone())
            .collect())
    }

    fn locate(
        &self,
        _: permguard_core::identifier::Tenant,
        _: &HostId,
        _: &[u8; 16],
    ) -> Result<Option<Resource>, String> {
        Ok(None)
    }

    fn records(
        &self,
        _: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        from: u64,
        limit: usize,
    ) -> Result<ConsumedPage, String> {
        *self.reads.lock().unwrap() += 1;
        let runs = self.runs.lock().unwrap();
        let held = runs
            .iter()
            .find(|held| held.run.producer == *producer && held.run.run == *run)
            .ok_or("no such run")?;
        let from = from.max(held.run.oldest_retained);
        Ok(ConsumedPage {
            // What it still holds, whatever its STATE says.
            records: (from..=held.run.acked)
                .take(limit)
                .filter_map(|seq| {
                    held.records
                        .get((seq - 1) as usize)
                        .map(|record| (seq, serde_json::to_vec(record).expect("bytes")))
                })
                .collect(),
            low_watermark: None,
        })
    }

    fn batch(
        &self,
        _: &Resource,
        _: &HostId,
        _: &[u8; 16],
        _: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }

    fn import_state(&self, _: &Resource) -> Result<Option<State>, String> {
        Ok(self.state.lock().unwrap().clone())
    }

    fn retain_above(&self, floor: Arc<dyn StreamFloor>) -> Result<(), String> {
        *self.floor.lock().unwrap() = Some(floor);
        Ok(())
    }

    fn resources(&self) -> Result<permguard_host::listed::Listed<Resource>, String> {
        let mut listed = permguard_host::listed::Listed::from(vec![ledger(LEDGER)]);
        if *self.unnamed.lock().unwrap() {
            listed.push(Resource::Ledger {
                plane: "data".to_owned(),
                tenant: permguard_core::identifier::Tenant::Platform,
                zone_id: "a-zone".to_owned(),
                ledger_id: "a-ledger".to_owned(),
            });
        }
        if *self.damaged.lock().unwrap() {
            listed.push(ledger(DAMAGED));
            listed.misname("tenants/platform/c0ffee/a-host".to_owned());
        }
        Ok(listed)
    }
}

fn held(producer: HostId, run: [u8; 16], times: &[i64]) -> Held {
    Held {
        run: ConsumedRun {
            producer,
            run,
            acked: times.len() as u64,
            oldest_retained: 1,
        },
        records: times
            .iter()
            .enumerate()
            .map(|(at, time)| {
                record(
                    producer,
                    run,
                    at as u64 + 1,
                    *time,
                    &format!("e-{}-{}", producer.as_bytes()[0], at + 1),
                )
            })
            .collect(),
    }
}

fn query(from: i64, until: i64) -> Query {
    Query {
        event_type: EVENT_TYPE.to_owned(),
        history: String::new(),
        action: None,
        kind: None,
        from,
        until,
    }
}

fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-imported-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn imported(tag: &str, consumer: &Arc<Consumer>) -> Imported {
    Imported::new(
        StreamConsumer::over(Arc::clone(consumer) as Arc<dyn StreamConsumerReads>),
        OWN,
        scratch(tag),
    )
    .expect("the floor is registered")
}

fn ids(records: &[Value]) -> Vec<String> {
    records
        .iter()
        .map(|record| record["event_id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_window_reads_the_imported_runs_it_covers_and_never_this_hosts_own() {
    let consumer = Arc::new(Consumer::default());
    consumer.runs.lock().unwrap().extend([
        held(ORIGIN, RUN, &[100, 200, 300]),
        held(OWN, [3; 16], &[150, 250]),
    ]);
    let imported = imported("window", &consumer);
    assert!(
        consumer.floor.lock().unwrap().is_some(),
        "the floor registered"
    );
    assert_eq!(
        ids(&imported
            .window(ZONE, LEDGER, &query(150, 300), None)
            .expect("read")),
        ["e-1-2", "e-1-3"]
    );

    // Caught up incrementally: a record admitted later is indexed and found.
    {
        let mut runs = consumer.runs.lock().unwrap();
        runs[0].records.push(record(ORIGIN, RUN, 4, 400, "e-1-4"));
        runs[0].run.acked = 4;
    }
    assert_eq!(
        ids(&imported
            .window(ZONE, LEDGER, &query(350, 450), None)
            .expect("read")),
        ["e-1-4"]
    );

    // Reopened: the persisted index serves without reading the indexed records again.
    let reopened = Imported::new(
        StreamConsumer::over(Arc::clone(&consumer) as Arc<dyn StreamConsumerReads>),
        OWN,
        imported.root.clone(),
    )
    .expect("reopened");
    *consumer.reads.lock().unwrap() = 0;
    assert_eq!(
        ids(&reopened
            .window(ZONE, LEDGER, &query(0, 150), None)
            .expect("read")),
        ["e-1-1"]
    );
    assert_eq!(
        *consumer.reads.lock().unwrap(),
        1,
        "the one window read, no re-indexing"
    );
}

#[test]
fn what_the_consumer_pruned_leaves_the_index_and_the_floor_follows_the_horizon() {
    let consumer = Arc::new(Consumer::default());
    consumer
        .runs
        .lock()
        .unwrap()
        .push(held(ORIGIN, RUN, &[100, 200, 300, 400]));
    let imported = imported("floor", &consumer);
    imported
        .window(ZONE, LEDGER, &query(0, 500), None)
        .expect("read");
    imported.refresh_floors(250).expect("measured");
    let floor = consumer.floor.lock().unwrap().clone().expect("registered");
    let resource = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE,
        LEDGER,
    )
    .to_string();
    assert_eq!(
        floor.retention_safe(&resource, &RUN),
        Some(2),
        "what no window reads"
    );
    assert_eq!(
        floor.retention_safe(&resource, &[8; 16]),
        None,
        "a run not measured"
    );

    // The consumer pruned through 2: its records leave the window.
    consumer.runs.lock().unwrap()[0].run.oldest_retained = 3;
    assert_eq!(
        ids(&imported
            .window(ZONE, LEDGER, &query(0, 500), None)
            .expect("read")),
        ["e-1-3", "e-1-4"]
    );
    imported.refresh_floors(1_000).expect("measured");
    assert_eq!(floor.retention_safe(&resource, &RUN), Some(4));
}

/// A ledger that holds a run named by no id is refused its floor, and says so; the floors of the
/// others are measured all the same, so the consumer still deletes what they no longer read.
#[test]
fn a_ledger_that_cannot_be_measured_keeps_no_other_from_its_floor() {
    let consumer = Arc::new(Consumer::default());
    consumer
        .runs
        .lock()
        .unwrap()
        .push(held(ORIGIN, RUN, &[100, 200, 300, 400]));
    *consumer.damaged.lock().unwrap() = true;
    let imported = imported("floor-damaged", &consumer);

    let refused = imported
        .refresh_floors(250)
        .expect_err("one ledger is not measured");
    assert!(refused.to_string().contains("named by no id"), "{refused}");
    let floor = consumer.floor.lock().unwrap().clone().expect("registered");
    assert_eq!(
        floor.retention_safe(&ledger(LEDGER).to_string(), &RUN),
        Some(2),
        "the other ledger's floor"
    );
    assert_eq!(
        floor.retention_safe(&ledger(DAMAGED).to_string(), &RUN),
        None,
        "nothing of the damaged one may go"
    );
}

/// The same for a ledger that is named by no ids: it is told, and the others get their floors.
#[test]
fn a_ledger_named_by_no_ids_keeps_no_other_from_its_floor() {
    let consumer = Arc::new(Consumer::default());
    consumer
        .runs
        .lock()
        .unwrap()
        .push(held(ORIGIN, RUN, &[100, 200, 300, 400]));
    *consumer.unnamed.lock().unwrap() = true;
    let imported = imported("floor-unnamed", &consumer);

    let refused = imported
        .refresh_floors(250)
        .expect_err("one ledger is not measured");
    assert!(refused.to_string().contains("a-zone"), "{refused}");
    let floor = consumer.floor.lock().unwrap().clone().expect("registered");
    assert_eq!(
        floor.retention_safe(&ledger(LEDGER).to_string(), &RUN),
        Some(2),
        "the other ledger's floor"
    );
}

#[test]
fn the_shared_view_names_what_is_behind_the_verified_checkpoint() {
    let consumer = Arc::new(Consumer::default());
    consumer
        .runs
        .lock()
        .unwrap()
        .push(held(ORIGIN, RUN, &[100, 200]));
    let imported = imported("shared", &consumer);
    let none = imported.shared(ZONE, LEDGER).expect("read");
    assert!(none.state.is_none() && none.checkpoint.is_none() && none.behind.is_empty());

    let checkpoint = Checkpoint {
        coordinator: HostId::from_bytes([2; 16]),
        resource: Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Platform,
            ZONE,
            LEDGER,
        )
        .to_string(),
        revision: [3; 32],
        origins: vec![
            CheckpointOrigin {
                host_id: ORIGIN,
                runs: vec![CheckpointRun {
                    run: RUN,
                    acked: 5,
                    oldest_retained: 1,
                    admitted_at: None,
                    anchor: None,
                }],
                keys: Vec::new(),
            },
            // This Host's own stream, named among the origins: never behind.
            CheckpointOrigin {
                host_id: OWN,
                runs: vec![CheckpointRun {
                    run: [3; 16],
                    acked: 9,
                    oldest_retained: 1,
                    admitted_at: None,
                    anchor: None,
                }],
                keys: Vec::new(),
            },
        ],
        issued_at: 1,
        channel_binding: [4; 32],
        ring_epoch: 1,
        key_set_digest: [5; 32],
    };
    let signed = permguard_objects::cose::Sign1::sign_with(
        permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
        permguard_core::domains::protected::EVENT_IMPORT_CHECKPOINT,
        b"k",
        checkpoint.encode().expect("encodes"),
        |_| Ok(vec![0; 64]),
    )
    .expect("an envelope")
    .encode()
    .expect("encodes");
    *consumer.state.lock().unwrap() = Some(State {
        membership_id: [6; 16],
        revision: [3; 32],
        checkpoint: signed,
        verified_at: 1_800_000_000,
        gaps: vec![Gap {
            origin: ORIGIN,
            run: [8; 16],
            from: 1,
            through: Some(4),
            reason: permguard_host::membership::import::RETENTION.to_owned(),
            detected_at: 1,
            revision: [3; 32],
            accepted_at: None,
            accepted_by: None,
        }],
    });
    let shared = imported.shared(ZONE, LEDGER).expect("read");
    assert_eq!(
        shared.checkpoint.as_ref().map(|held| held.revision),
        Some([3; 32])
    );
    assert_eq!(shared.behind, vec![(ORIGIN, RUN, 2, 5)]);
    assert_eq!(shared.state.as_ref().map(|state| state.gaps.len()), Some(1));
    let before = shared.watermark.clone();
    {
        let mut runs = consumer.runs.lock().unwrap();
        for seq in 3..=5 {
            runs[0]
                .records
                .push(record(ORIGIN, RUN, seq, 300, &format!("e-1-{seq}")));
        }
        runs[0].run.acked = 5;
    }
    let caught = imported.shared(ZONE, LEDGER).expect("read");
    assert!(
        caught.behind.is_empty(),
        "held through what the checkpoint names"
    );
    assert_ne!(
        caught.watermark, before,
        "the rebuild mark moves with the index"
    );
}

/// BUG-0137: an origin the verified checkpoint no longer names, as after the coordinator suspends
/// it, leaves the frontier a shared decision reads and an unbound window: its imported runs are
/// not read, while the origins named still are.
#[test]
fn an_origin_the_checkpoint_no_longer_names_leaves_shared_decisions() {
    const SUSPENDED: [u8; 16] = [4; 16];
    const ITS_RUN: [u8; 16] = [5; 16];
    let consumer = Arc::new(Consumer::default());
    consumer.runs.lock().unwrap().extend([
        held(ORIGIN, RUN, &[100, 200]),
        held(HostId::from_bytes(SUSPENDED), ITS_RUN, &[150, 250]),
    ]);
    let imported = imported("left-out", &consumer);
    // Before any checkpoint is verified, nothing tells the origins apart.
    assert_eq!(
        ids(&imported
            .window(ZONE, LEDGER, &query(0, 300), None)
            .expect("read")),
        ["e-1-1", "e-1-2", "e-4-1", "e-4-2"]
    );

    let checkpoint = Checkpoint {
        coordinator: HostId::from_bytes([2; 16]),
        resource: Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Platform,
            ZONE,
            LEDGER,
        )
        .to_string(),
        revision: [3; 32],
        origins: vec![CheckpointOrigin {
            host_id: ORIGIN,
            runs: vec![CheckpointRun {
                run: RUN,
                acked: 2,
                oldest_retained: 1,
                admitted_at: None,
                anchor: None,
            }],
            keys: Vec::new(),
        }],
        issued_at: 1,
        channel_binding: [4; 32],
        ring_epoch: 1,
        key_set_digest: [5; 32],
    };
    let signed = permguard_objects::cose::Sign1::sign_with(
        permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
        permguard_core::domains::protected::EVENT_IMPORT_CHECKPOINT,
        b"k",
        checkpoint.encode().expect("encodes"),
        |_| Ok(vec![0; 64]),
    )
    .expect("an envelope")
    .encode()
    .expect("encodes");
    *consumer.state.lock().unwrap() = Some(State {
        membership_id: [6; 16],
        revision: [3; 32],
        checkpoint: signed,
        verified_at: 1_800_000_000,
        gaps: Vec::new(),
    });

    let shared = imported.shared(ZONE, LEDGER).expect("read");
    let origins: Vec<&str> = shared
        .frontier
        .iter()
        .map(|run| run.origin.as_str())
        .collect();
    assert_eq!(
        origins,
        [hex(ORIGIN.as_bytes())],
        "the suspended origin left the frontier"
    );
    assert_eq!(
        ids(&imported
            .window(ZONE, LEDGER, &query(0, 300), Some(&shared.frontier))
            .expect("read")),
        ["e-1-1", "e-1-2"]
    );
    assert_eq!(
        ids(&imported
            .window(ZONE, LEDGER, &query(0, 300), None)
            .expect("read")),
        ["e-1-1", "e-1-2"],
        "an unbound window reads only the origins vouched for too"
    );
}

#[test]
fn one_logical_occurrence_applies_once_and_a_conflicting_one_is_quarantined() {
    let a = record(ORIGIN, RUN, 1, 100, "dup");
    let mut b = record(HostId::from_bytes([2; 16]), [5; 16], 1, 100, "dup");
    // The same occurrence, recorded by another plane: one applies.
    let (kept, quarantined) = deduplicated(vec![b.clone(), a.clone()], &Default::default());
    assert_eq!((kept.len(), quarantined), (1, 0));
    assert_eq!(
        kept[0]["stream"]["producer"]["id"],
        hex(ORIGIN.as_bytes()),
        "the first in order"
    );
    // Another source's identifier is another occurrence.
    let mut other_source = b.clone();
    other_source["source"] = json!("spiffe://acme/other");
    let (kept, _) = deduplicated(vec![a.clone(), other_source], &Default::default());
    assert_eq!(kept.len(), 2);
    // Different bytes for one key: every copy left out.
    b["occurrence_digest"] = json!("sha256:other");
    let lone = record(ORIGIN, RUN, 2, 200, "lone");
    let (kept, quarantined) = deduplicated(vec![a, b, lone], &Default::default());
    assert_eq!(quarantined, 1);
    assert_eq!(ids(&kept), ["lone"]);
}

#[test]
fn an_identity_nobody_vouched_for_never_collapses_another_origins_occurrence() {
    for source in [Some("anonymous"), None] {
        let mut a = record(ORIGIN, RUN, 1, 100, "same");
        let mut b = record(HostId::from_bytes([2; 16]), [5; 16], 1, 100, "same");
        b["occurrence_digest"] = json!("sha256:other");
        for held in [&mut a, &mut b] {
            match source {
                Some(source) => held["source"] = json!(source),
                None => {
                    held.as_object_mut().expect("a map").remove("source");
                }
            }
        }
        let (kept, quarantined) = deduplicated(vec![a.clone(), b.clone()], &Default::default());
        assert_eq!((kept.len(), quarantined), (2, 0), "{source:?}: per origin");
        // Within one origin the same key is still one occurrence.
        let (kept, _) = deduplicated(vec![a.clone(), a], &Default::default());
        assert_eq!(kept.len(), 1, "{source:?}");
    }
}

#[test]
fn a_record_the_index_names_and_the_consumer_lacks_is_refused_not_read_short() {
    let consumer = Arc::new(Consumer::default());
    let times: Vec<i64> = (0..200).map(|at| 100 + at).collect();
    consumer
        .runs
        .lock()
        .unwrap()
        .push(held(ORIGIN, RUN, &times));
    let reader = imported("short", &consumer);
    // Two records far apart: each read alone, nothing between them.
    *consumer.reads.lock().unwrap() = 0;
    assert_eq!(
        ids(&reader
            .window(ZONE, LEDGER, &query(100, 100), None)
            .expect("read")),
        ["e-1-1"]
    );
    assert_eq!(
        ids(&reader
            .window(ZONE, LEDGER, &query(299, 299), None)
            .expect("read")),
        ["e-1-200"]
    );
    assert_eq!(
        *consumer.reads.lock().unwrap(),
        3,
        "one to index the run, then one page each"
    );
    assert_eq!(
        reader
            .window(ZONE, LEDGER, &query(100, 299), None)
            .expect("read")
            .len(),
        200
    );

    // The consumer lost records its STATE and the index still name: refused, never read short.
    consumer.runs.lock().unwrap()[0].records.truncate(150);
    assert!(reader.window(ZONE, LEDGER, &query(100, 299), None).is_err());
}

#[test]
fn a_damaged_or_ahead_index_is_rebuilt_and_a_vanished_run_forgotten() {
    let consumer = Arc::new(Consumer::default());
    consumer
        .runs
        .lock()
        .unwrap()
        .push(held(ORIGIN, RUN, &[100, 200, 300]));
    let first = imported("rebuild", &consumer);
    assert_eq!(
        first
            .window(ZONE, LEDGER, &query(0, 400), None)
            .expect("read")
            .len(),
        3
    );
    let index = first
        .root
        .join(ZONE.to_string())
        .join(LEDGER.to_string())
        .join("imported")
        .join(hex(ORIGIN.as_bytes()))
        .join(hex(&RUN))
        .join("INDEX");
    std::fs::write(&index, b"not an index\n").expect("damaged");
    let reopened = Imported::new(
        StreamConsumer::over(Arc::clone(&consumer) as Arc<dyn StreamConsumerReads>),
        OWN,
        first.root.clone(),
    )
    .expect("reopened");
    assert_eq!(
        ids(&reopened
            .window(ZONE, LEDGER, &query(0, 400), None)
            .expect("read")),
        ["e-1-1", "e-1-2", "e-1-3"],
        "rebuilt from the consumer"
    );

    // The consumer restored to an older state: the index ahead of it is rebuilt.
    {
        let mut runs = consumer.runs.lock().unwrap();
        runs[0].records.truncate(2);
        runs[0].run.acked = 2;
    }
    assert_eq!(
        ids(&reopened
            .window(ZONE, LEDGER, &query(0, 400), None)
            .expect("read")),
        ["e-1-1", "e-1-2"]
    );
    // The run gone from the consumer: nothing of it is read.
    consumer.runs.lock().unwrap().clear();
    assert!(
        reopened
            .window(ZONE, LEDGER, &query(0, 400), None)
            .expect("read")
            .is_empty()
    );
}

#[test]
fn the_logical_index_holds_a_conflict_beyond_the_window_and_is_rebuilt_when_damaged() {
    let consumer = Arc::new(Consumer::default());
    let mut other = held(HostId::from_bytes([2; 16]), [5; 16], &[100]);
    other.records[0]["event_id"] = json!("dup");
    other.records[0]["occurrence_digest"] = json!("sha256:other");
    let mut first = held(ORIGIN, RUN, &[100, 300]);
    first.records[0]["event_id"] = json!("dup");
    consumer.runs.lock().unwrap().extend([first, other]);
    let reader = imported("logical", &consumer);
    let key = ("source:spiffe://acme/gateway".to_owned(), "dup".to_owned());

    let known = reader.conflicting(ZONE, LEDGER).expect("caught up");
    assert_eq!(known, [key.clone()].into());
    let quarantined = reader
        .quarantined(ZONE, LEDGER, "", 100, 100)
        .expect("caught up");
    assert_eq!(quarantined.len(), 1);
    assert_eq!(quarantined[0].positions.len(), 2, "every position kept");
    // One copy alone in a window is still quarantined: the index knows the other.
    let lone = record(ORIGIN, RUN, 1, 100, "dup");
    assert_eq!(deduplicated(vec![lone.clone()], &known), (Vec::new(), 1));
    assert_eq!(
        deduplicated(vec![lone], &Default::default()).0.len(),
        1,
        "what nobody knows to conflict applies"
    );

    // A damaged index does not read and is rebuilt from the consumer.
    let file = super::super::host::directory(&reader.root, ZONE, LEDGER)
        .join(super::super::logical::DIRECTORY)
        .join(super::super::logical::FILE);
    assert!(file.exists(), "the index is written at the catch-up");
    std::fs::write(&file, b"not json").expect("damaged");
    let reopened = Imported::new(
        StreamConsumer::over(Arc::clone(&consumer) as Arc<dyn StreamConsumerReads>),
        OWN,
        reader.root.clone(),
    )
    .expect("reopened");
    assert_eq!(
        reopened.conflicting(ZONE, LEDGER).expect("rebuilt"),
        [key].into()
    );
    assert_eq!(
        reopened
            .quarantined(ZONE, LEDGER, "", 0, 400)
            .expect("caught up")[0]
            .positions
            .len(),
        2
    );
    assert!(
        serde_json::from_slice::<Value>(&std::fs::read(&file).expect("rewritten")).is_ok(),
        "the rebuilt index is written back"
    );

    // Below the horizon no window reads it any more: the occurrence is forgotten, durably.
    reopened.refresh_floors(200).expect("measured");
    assert!(
        reopened
            .quarantined(ZONE, LEDGER, "", i64::MIN, i64::MAX)
            .expect("caught up")
            .is_empty()
    );
    let (index, loaded) = super::super::logical::Logical::open(&super::super::host::directory(
        &reader.root,
        ZONE,
        LEDGER,
    ));
    assert!(loaded);
    assert!(index.conflicting().is_empty(), "the pruning is saved");
}

/// This plane's own journal, as the logical index reads it: records at their local positions.
#[derive(Default)]
struct Journal(Mutex<Vec<(u64, Value)>>);

impl Local for Journal {
    fn copy(
        &self,
        _: ZoneId,
        _: LedgerId,
        source: &str,
        event_id: &str,
    ) -> Result<Option<Value>, JournalError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|(_, record)| record)
            .find(|record| record["source"] == source && record["event_id"] == event_id)
            .cloned())
    }

    fn after(
        &self,
        _: ZoneId,
        _: LedgerId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<(u64, Value)>, JournalError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(position, _)| *position > after)
            .take(limit)
            .cloned()
            .collect())
    }
}

#[test]
fn the_local_half_finds_this_planes_copy_whichever_arrives_first() {
    let consumer = Arc::new(Consumer::default());
    let journal = Arc::new(Journal::default());
    let open = |root: Option<PathBuf>| {
        Imported::new(
            StreamConsumer::over(Arc::clone(&consumer) as Arc<dyn StreamConsumerReads>),
            OWN,
            root.unwrap_or_else(|| scratch("local-half")),
        )
        .expect("the floor is registered")
        .with_local(Arc::clone(&journal) as Arc<dyn Local>)
    };
    let mut own_early = record(OWN, RUN, 1, 100, "early");
    own_early["occurrence_digest"] = json!("sha256:mine");
    let own_solo = record(OWN, RUN, 2, 100, "solo");
    journal
        .0
        .lock()
        .unwrap()
        .extend([(1, own_early), (2, own_solo)]);
    let reader = open(None);
    let key = |id: &str| ("source:spiffe://acme/gateway".to_owned(), id.to_owned());
    // Nobody else holds them: read past, nothing indexed.
    assert!(
        reader
            .conflicting(ZONE, LEDGER)
            .expect("caught up")
            .is_empty()
    );
    // Another origin's copies: one of "early" with other bytes, one of "late" before this plane
    // records it.
    let mut theirs = held(ORIGIN, [3; 16], &[100, 100]);
    theirs.records[0]["event_id"] = json!("early");
    theirs.records[1]["event_id"] = json!("late");
    theirs.records[1]["occurrence_digest"] = json!("sha256:late");
    consumer.runs.lock().unwrap().push(theirs);
    // This plane's copy, recorded and read past before the other origin's arrived, is found then.
    assert_eq!(
        reader.conflicting(ZONE, LEDGER).expect("caught up"),
        [key("early")].into()
    );
    let origins = |reader: &Imported, id: &str| -> Vec<String> {
        let held = reader.ledger(ZONE, LEDGER);
        let held = held.lock().unwrap();
        held.logical
            .get(&key(id))
            .map(|entry| entry.positions.iter().map(|at| at.0.clone()).collect())
            .unwrap_or_default()
    };
    assert_eq!(
        origins(&reader, "early"),
        [hex(ORIGIN.as_bytes()), hex(OWN.as_bytes())]
    );
    assert!(
        origins(&reader, "solo").is_empty(),
        "what no other origin holds needs no entry"
    );

    // This plane records "late" after the other origin's copy is indexed: read past the mark.
    let mut own_late = record(OWN, RUN, 3, 100, "late");
    own_late["occurrence_digest"] = json!("sha256:late");
    journal.0.lock().unwrap().push((3, own_late));
    assert_eq!(
        reader.conflicting(ZONE, LEDGER).expect("caught up"),
        [key("early")].into(),
        "equal bytes are one occurrence"
    );
    assert_eq!(
        origins(&reader, "late"),
        [hex(ORIGIN.as_bytes()), hex(OWN.as_bytes())]
    );

    // Lost, the index is rebuilt from the consumer and this plane's journal both.
    let file = super::super::host::directory(&reader.root, ZONE, LEDGER)
        .join(super::super::logical::DIRECTORY)
        .join(super::super::logical::FILE);
    std::fs::remove_file(&file).expect("lost");
    let reopened = open(Some(reader.root.clone()));
    assert_eq!(
        reopened.conflicting(ZONE, LEDGER).expect("rebuilt"),
        [key("early")].into()
    );
    assert_eq!(
        origins(&reopened, "early"),
        [hex(ORIGIN.as_bytes()), hex(OWN.as_bytes())]
    );
    assert_eq!(
        origins(&reopened, "late"),
        [hex(ORIGIN.as_bytes()), hex(OWN.as_bytes())]
    );
    // The floor refresh saves the local mark: a restart reads nothing of the journal again.
    reopened.refresh_floors(0).expect("measured");
    let (index, loaded) = super::super::logical::Logical::open(&super::super::host::directory(
        &reader.root,
        ZONE,
        LEDGER,
    ));
    assert!(loaded);
    assert_eq!(index.local_through(), 3);
}

#[test]
fn a_run_indexed_past_what_the_logical_index_saved_is_read_again() {
    let consumer = Arc::new(Consumer::default());
    let mut first = held(ORIGIN, RUN, &[100]);
    first.records[0]["event_id"] = json!("dup");
    consumer.runs.lock().unwrap().push(first);
    let reader = imported("logical-behind", &consumer);
    assert!(
        reader
            .conflicting(ZONE, LEDGER)
            .expect("caught up")
            .is_empty()
    );
    let file = super::super::host::directory(&reader.root, ZONE, LEDGER)
        .join(super::super::logical::DIRECTORY)
        .join(super::super::logical::FILE);
    let before = std::fs::read(&file).expect("written");

    let mut other = held(HostId::from_bytes([2; 16]), [5; 16], &[100]);
    other.records[0]["event_id"] = json!("dup");
    other.records[0]["occurrence_digest"] = json!("sha256:other");
    consumer.runs.lock().unwrap().push(other);
    let key = ("source:spiffe://acme/gateway".to_owned(), "dup".to_owned());
    assert_eq!(
        reader.conflicting(ZONE, LEDGER).expect("caught up"),
        [key.clone()].into()
    );
    // The process stopped after the run's index was written and before the logical index was.
    std::fs::write(&file, before).expect("the older logical index");
    let reopened = Imported::new(
        StreamConsumer::over(Arc::clone(&consumer) as Arc<dyn StreamConsumerReads>),
        OWN,
        reader.root.clone(),
    )
    .expect("reopened");
    assert_eq!(
        reopened.conflicting(ZONE, LEDGER).expect("read again"),
        [key].into()
    );
}

#[test]
fn a_ledger_nobody_read_gets_its_floor_and_the_horizon_is_exclusive() {
    let consumer = Arc::new(Consumer::default());
    consumer
        .runs
        .lock()
        .unwrap()
        .push(held(ORIGIN, RUN, &[100, 200, 300]));
    let imported = imported("unread", &consumer);
    // No decision read the ledger.
    imported.refresh_floors(300).expect("measured");
    let floor = consumer.floor.lock().unwrap().clone().expect("registered");
    let resource = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE,
        LEDGER,
    )
    .to_string();
    assert_eq!(
        floor.retention_safe(&resource, &RUN),
        Some(2),
        "a record at the horizon is still read"
    );
}

#[test]
fn a_checkpoint_that_does_not_read_or_names_another_ledger_vouches_for_nothing() {
    let consumer = Arc::new(Consumer::default());
    consumer
        .runs
        .lock()
        .unwrap()
        .push(held(ORIGIN, RUN, &[100]));
    let imported = imported("corrupt", &consumer);
    let state = |checkpoint: Vec<u8>, revision: [u8; 32]| State {
        membership_id: [6; 16],
        revision,
        checkpoint,
        verified_at: 1,
        gaps: Vec::new(),
    };
    *consumer.state.lock().unwrap() = Some(state(b"not a checkpoint".to_vec(), [3; 32]));
    assert!(imported.shared(ZONE, LEDGER).is_err());
    let signed = |resource: &str| {
        permguard_objects::cose::Sign1::sign_with(
            permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
            permguard_core::domains::protected::EVENT_IMPORT_CHECKPOINT,
            b"k",
            Checkpoint {
                coordinator: HostId::from_bytes([2; 16]),
                resource: resource.to_owned(),
                revision: [3; 32],
                origins: Vec::new(),
                issued_at: 1,
                channel_binding: [4; 32],
                ring_epoch: 1,
                key_set_digest: [5; 32],
            }
            .encode()
            .expect("encodes"),
            |_| Ok(vec![0; 64]),
        )
        .expect("an envelope")
        .encode()
        .expect("encodes")
    };
    *consumer.state.lock().unwrap() = Some(state(
        signed(
            &Resource::ledger(
                "data",
                permguard_core::identifier::Tenant::Platform,
                ZONE,
                LedgerId::from_bytes([0xbf; 16]),
            )
            .to_string(),
        ),
        [3; 32],
    ));
    assert!(imported.shared(ZONE, LEDGER).is_err(), "another ledger");
    let ours = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE,
        LEDGER,
    )
    .to_string();
    *consumer.state.lock().unwrap() = Some(state(signed(&ours), [9; 32]));
    assert!(imported.shared(ZONE, LEDGER).is_err(), "another origin set");
    *consumer.state.lock().unwrap() = Some(state(signed(&ours), [3; 32]));
    assert!(imported.shared(ZONE, LEDGER).is_ok());
}

/// WP-6.4a, after the review: a replay reads no further than the frontier its decision captured —
/// a run read through its `covered_through`, a run the frontier does not name not read — and the
/// shared view's frontier names what the plane indexed, sorted, this Host's own run excluded.
#[test]
fn a_window_bound_by_a_frontier_reads_exactly_what_it_cites() {
    let consumer = Arc::new(Consumer::default());
    consumer.runs.lock().unwrap().extend([
        held(ORIGIN, RUN, &[100, 200, 300]),
        held(HostId::from_bytes([2; 16]), [5; 16], &[150]),
        held(OWN, [3; 16], &[120]),
    ]);
    let imported = imported("window-bound", &consumer);
    let shared = imported.shared(ZONE, LEDGER).expect("the view");
    assert_eq!(
        shared
            .frontier
            .iter()
            .map(|run| (run.origin.clone(), run.covered_through))
            .collect::<Vec<_>>(),
        [("01".repeat(16), 3), ("02".repeat(16), 1)],
        "indexed, sorted, its own run left out"
    );

    let bound = [permguard_core::frontier::FrontierRun {
        origin: "01".repeat(16),
        run: "07".repeat(16),
        covered_through: 2,
        low_watermark: 1,
        gaps: Vec::new(),
    }];
    assert_eq!(
        ids(&imported
            .window(ZONE, LEDGER, &query(0, 1000), Some(&bound))
            .expect("read")),
        ["e-1-1", "e-1-2"],
        "through the cited sequence of the cited run, and no other run"
    );
}
