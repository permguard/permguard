// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! WP-6.2b: the public event reads over the Host's consumer, and the type index naming positions
//! in its runs.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use permguard_core::encoding::hex;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use permguard_core::authz::Resource;
use permguard_core::identifier::HostId;
use permguard_host::composition::{ConsumedPage, ConsumedRun, StreamConsumerReads};
use permguard_stream::engine::batch::{Envelope, Jws, KeyView, SealedBatch, digest_string};
use serde_json::json;

use super::*;

const ROOT: &[u8] = b"a-test-cursor-key-of-32-bytes!!!!";
const ZONE: ZoneId = ZoneId::from_bytes([0xa1; 16]);
const LEDGER: LedgerId = LedgerId::from_bytes([0xb1; 16]);
const LOGIN: &str = permguard_core::domains::event::DOGWOOD_V1;

fn scratch(tag: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "permguard-event-host-reads-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("a directory");
    root
}

/// The frontier a sealed watermark carries, read without its MAC: what a test inspects, never what
/// a read trusts (BUG-0490).
fn frontier_of(watermark: &str) -> Frontier {
    let payload = watermark
        .strip_prefix(permguard_stream::cursor::WATERMARK_PREFIX)
        .and_then(|rest| rest.split_once('.'))
        .map(|(payload, _)| payload)
        .expect("a sealed watermark");
    let held: serde_json::Value =
        serde_json::from_slice(&B64.decode(payload).expect("base64")).expect("JSON");
    serde_json::from_value(held["frontier"].clone()).expect("a frontier")
}

/// One consumer run the fake holds: its records, batched two at a time.
struct Run {
    resource: Resource,
    run: ConsumedRun,
    records: Vec<Vec<u8>>,
}

/// The Host's consumer, as a Plane reads it.
struct Held {
    runs: Mutex<Vec<Run>>,
}

impl Held {
    fn batch_of(run: &Run, seq: u64) -> Option<Vec<u8>> {
        let first = (seq - 1) / 2 * 2 + 1;
        let last = (first + 1).min(run.records.len() as u64);
        if seq > last {
            return None;
        }
        let records: Vec<&Vec<u8>> = (first..=last)
            .map(|at| &run.records[(at - 1) as usize])
            .collect();
        let leaves: Vec<String> = records
            .iter()
            .map(|record| digest_string(permguard_core::domains::digest::EVENT_RECORD, record))
            .collect();
        let envelope = Envelope {
            descriptor_version: 1,
            stream_key: KeyView {
                plane: "data".to_owned(),
                stream_type: "events".to_owned(),
                resource: run.resource.to_string(),
                producer_host_id: run.run.producer,
            },
            run: hex(&run.run.run),
            membership_id: None,
            epoch: None,
            first_seq: first,
            last_seq: last,
            count: last - first + 1,
            previous_head: "sha256:00".to_owned(),
            head: leaves.last().cloned().unwrap_or_default(),
            merkle_root: permguard_decisions::merkle::root(&leaves).expect("a root"),
            batch_id: format!("{}-{first}", hex(&run.run.run)),
            created_at: "2026-10-18T10:00:00Z".to_owned(),
            key_set_epoch: 1,
        };
        SealedBatch {
            signature: Jws {
                protected: "e30".to_owned(),
                payload: B64.encode(envelope.signed_bytes().expect("signed bytes")),
                signature: "c2ln".to_owned(),
            },
            records: records.iter().map(|record| B64.encode(record)).collect(),
        }
        .encode()
        .ok()
    }
}

impl StreamConsumerReads for Held {
    fn runs(&self, resource: &Resource) -> Result<Vec<ConsumedRun>, String> {
        Ok(self
            .runs
            .lock()
            .unwrap()
            .iter()
            .filter(|held| &held.resource == resource)
            .map(|held| held.run.clone())
            .collect())
    }

    fn locate(
        &self,
        tenant: permguard_core::identifier::Tenant,
        producer: &HostId,
        run: &[u8; 16],
    ) -> Result<Option<Resource>, String> {
        Ok(self
            .runs
            .lock()
            .unwrap()
            .iter()
            .find(|held| {
                held.resource.tenant() == Some(tenant)
                    && held.run.producer == *producer
                    && held.run.run == *run
            })
            .map(|held| held.resource.clone()))
    }

    fn records(
        &self,
        _: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        from: u64,
        limit: usize,
    ) -> Result<ConsumedPage, String> {
        let runs = self.runs.lock().unwrap();
        let held = runs
            .iter()
            .find(|held| held.run.producer == *producer && held.run.run == *run)
            .ok_or("no such run")?;
        let from = from.max(held.run.oldest_retained);
        Ok(ConsumedPage {
            records: (from..=held.run.acked)
                .take(limit)
                .map(|seq| (seq, held.records[(seq - 1) as usize].clone()))
                .collect(),
            low_watermark: None,
        })
    }

    fn batch(
        &self,
        _: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        seq: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        let runs = self.runs.lock().unwrap();
        Ok(runs
            .iter()
            .find(|held| held.run.producer == *producer && held.run.run == *run)
            .and_then(|held| Self::batch_of(held, seq)))
    }

    fn signers(
        &self,
        resource: &Resource,
    ) -> Result<Vec<permguard_host::composition::ConsumedSigners>, String> {
        Ok(self
            .runs
            .lock()
            .unwrap()
            .iter()
            .filter(|held| &held.resource == resource)
            .map(|held| permguard_host::composition::ConsumedSigners {
                producer: held.run.producer,
                run: held.run.run,
                acked: held.run.acked,
                spans: vec![(
                    1,
                    format!("kid-{}", held.run.producer.as_bytes()[0]),
                    json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}).to_string(),
                )],
            })
            .collect())
    }
}

/// An event of `producer`'s run `run` at `seq`, of type `event_type`, in its canonical encoding.
fn host_record(producer: u8, run: u8, seq: u64, event_type: &str) -> Vec<u8> {
    permguard_stream::jcs::canonicalize(&json!({
        "v": 1,
        "record_type": permguard_events::RECORD_TYPE,
        "event_type": event_type,
        "event_id": format!("h-{producer}-{run}-{seq}"),
        "seq": seq,
        "kind": "response",
        "occurred_at": "2026-10-18T10:00:00Z",
        "stream": {
            "producer": {
                "class": permguard_events::PRODUCER_CLASS_DATA_PLANE,
                "id": hex(&[producer; 16]),
                "instance": hex(&[run; 16]),
            },
            "zone": ZONE,
            "ledger": LEDGER,
        },
    }))
    .expect("canonical JSON")
}

fn run(resource: &Resource, producer: u8, run: u8, types: &[&str]) -> Run {
    Run {
        resource: resource.clone(),
        run: ConsumedRun {
            producer: HostId::from_bytes([producer; 16]),
            run: [run; 16],
            acked: types.len() as u64,
            oldest_retained: 1,
        },
        records: types
            .iter()
            .enumerate()
            .map(|(at, event_type)| host_record(producer, run, at as u64 + 1, event_type))
            .collect(),
    }
}

struct Fixture {
    /// The Control Plane's data in its space, where the type index is kept.
    data: std::path::PathBuf,
    index: Arc<EventIndex>,
    consumer: StreamConsumer,
    held: Arc<Held>,
    keys: CursorKeys,
}

impl Fixture {
    /// Two producers holding runs of the ledger.
    fn new(tag: &str) -> Self {
        let root = scratch(tag);
        let resource = Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Platform,
            ZONE,
            LEDGER,
        );
        let held = Arc::new(Held {
            runs: Mutex::new(vec![
                run(&resource, 2, 9, &[LOGIN, "other.v1", LOGIN]),
                run(&resource, 1, 7, &[LOGIN, LOGIN]),
            ]),
        });
        let data = root.join("data");
        Self {
            index: Arc::new(EventIndex::new(&data)),
            data,
            consumer: StreamConsumer::over(Arc::clone(&held) as Arc<dyn StreamConsumerReads>),
            held,
            keys: CursorKeys::from_root(ROOT, HostId::from_bytes([1; 16]), "events")
                .expect("a cursor key"),
        }
    }

    fn sources(&self) -> Sources<'_> {
        Sources {
            host: Some(&self.consumer),
            catalog: None,
            index: Some(&self.index),
        }
    }

    fn read(&self, scope: &Scope, filters: &Filters, window: &Window) -> Page {
        read_with(&self.sources(), scope, filters, &self.keys, window).expect("it reads")
    }
}

fn tenant() -> Scope {
    Scope::Tenant {
        tenant: permguard_core::identifier::Tenant::Platform,
        zone: ZONE.to_string(),
        ledger: LEDGER.to_string(),
    }
}

fn ids(page: &Page) -> Vec<String> {
    page.records
        .iter()
        .map(|record| record["event_id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn the_tenant_view_reads_every_consumer_run_of_its_ledger_in_order() {
    let fixture = Fixture::new("tenant");
    let page = fixture.read(&tenant(), &Filters::default(), &Window::default());
    assert_eq!(
        ids(&page),
        ["h-2-9-1", "h-2-9-2", "h-2-9-3", "h-1-7-1", "h-1-7-2"],
        "each run in the order the consumer answers them"
    );
    assert!(!page.more, "read to the end");
    let watermark = frontier_of(&page.high_watermark);
    assert_eq!(
        watermark.covered_through(&format!("host:{}:{}", hex(&[1; 16]), hex(&[7; 16]))),
        3
    );
}

#[test]
fn pages_resume_across_runs_without_a_gap_or_a_repeat() {
    let fixture = Fixture::new("pages");
    let mut window = Window {
        limit_records: 2,
        ..Window::default()
    };
    let mut seen = Vec::new();
    for _ in 0..10 {
        let page = fixture.read(&tenant(), &Filters::default(), &window);
        seen.extend(ids(&page));
        if !page.more {
            break;
        }
        window.from = Some(page.next);
    }
    assert_eq!(
        seen,
        ["h-2-9-1", "h-2-9-2", "h-2-9-3", "h-1-7-1", "h-1-7-2"]
    );
}

#[test]
fn a_stream_read_names_one_host_run() {
    let fixture = Fixture::new("stream");
    let scope = Scope::Stream {
        tenant: permguard_core::identifier::Tenant::Platform,
        zone: ZONE.to_string(),
        ledger: LEDGER.to_string(),
        class: permguard_events::PRODUCER_CLASS_DATA_PLANE.to_owned(),
        producer: hex(&[1; 16]),
        instance: hex(&[7; 16]),
    };
    let page = fixture.read(&scope, &Filters::default(), &Window::default());
    assert_eq!(ids(&page), ["h-1-7-1", "h-1-7-2"]);
    assert!(page.coverage.contiguous);
    // A run the consumer does not hold is no stream: `not_found`, never an empty page (WP-6.3c,
    // after the review).
    let unknown = Scope::Stream {
        tenant: permguard_core::identifier::Tenant::Platform,
        zone: ZONE.to_string(),
        ledger: LEDGER.to_string(),
        class: permguard_events::PRODUCER_CLASS_DATA_PLANE.to_owned(),
        producer: hex(&[1; 16]),
        instance: hex(&[8; 16]),
    };
    assert!(matches!(
        read_with(
            &fixture.sources(),
            &unknown,
            &Filters::default(),
            &fixture.keys,
            &Window::default()
        ),
        Err(ReadError::NotHeld(_))
    ));
}

#[test]
fn the_filters_apply_to_the_consumers_records() {
    let fixture = Fixture::new("filters");
    let filters = Filters {
        event_types: vec!["other.v1".to_owned()],
        ..Filters::default()
    };
    let page = fixture.read(&tenant(), &filters, &Window::default());
    assert_eq!(ids(&page), ["h-2-9-2"]);
    assert_eq!(
        page.coverage.examined, 6,
        "every consumer record indexed once, then the one position read"
    );
    assert!(!page.more);
    let again = fixture.read(&tenant(), &filters, &Window::default());
    assert_eq!(ids(&again), ["h-2-9-2"]);
    assert_eq!(
        again.coverage.examined, 1,
        "the index names the one position: no record of another type is read"
    );
    let by_producer = Filters {
        producer: Some(hex(&[1; 16])),
        ..Filters::default()
    };
    assert_eq!(
        ids(&fixture.read(&tenant(), &by_producer, &Window::default())),
        ["h-1-7-1", "h-1-7-2"]
    );
}

#[test]
fn a_host_proof_carries_the_sealed_batch_and_its_paths() {
    let fixture = Fixture::new("proof");
    let page = fixture.read(
        &tenant(),
        &Filters::default(),
        &Window {
            proof: true,
            ..Window::default()
        },
    );
    // Run 9's batches 1-2 and 3, run 7's batch 1-2: each once.
    assert_eq!(page.proof.len(), 3);
    for entry in &page.proof {
        assert_eq!(entry["format"], crate::decisions::read::HOST_FORMAT);
        assert!(entry["signature"]["payload"].is_string());
    }
    assert_eq!(page.inclusion.len(), page.records.len());
    let runs = fixture.held.runs.lock().unwrap();
    let leaf = digest_string(
        permguard_core::domains::digest::EVENT_RECORD,
        &runs[1].records[1],
    );
    assert_eq!(page.inclusion[4]["leaf"], leaf, "the event domain");
}

#[test]
fn a_position_behind_retention_is_answered_and_a_lookup_finds_a_host_record() {
    let fixture = Fixture::new("expired");
    let first = fixture.read(
        &tenant(),
        &Filters::default(),
        &Window {
            limit_records: 1,
            ..Window::default()
        },
    );
    fixture.held.runs.lock().unwrap()[0].run.oldest_retained = 3;
    let refused = read_with(
        &fixture.sources(),
        &tenant(),
        &Filters::default(),
        &fixture.keys,
        &Window {
            from: Some(first.next),
            ..Window::default()
        },
    )
    .expect_err("behind retention");
    assert!(matches!(refused, ReadError::Expired { .. }), "{refused}");
    let found = get(&fixture.sources(), &tenant(), "h-1-7-2", &fixture.keys)
        .expect("it reads")
        .expect("found");
    assert_eq!(found["seq"], 2);
    assert_eq!(
        get(&fixture.sources(), &tenant(), "nothing", &fixture.keys).expect("it reads"),
        None
    );
}

/// The facade a test serves its reads and signers from, over the fixture's consumer and index.
fn facade(fixture: &Fixture) -> crate::events::facade::EventFacade {
    crate::events::facade::EventFacade {
        pool: permguard_host::blocking::for_tests(permguard_host::blocking::Store::ControlPlane),
        members: None,
        index: Some(Arc::clone(&fixture.index)),
        host: Some(fixture.consumer.clone()),
        cursor_key: fixture.keys.clone(),
        catalog: None,
        fences: None,
        disclosure: permguard_core::Disclosure::Full,
        metrics: permguard_core::Metrics::none(),
        base_url: String::new(),
        describer: permguard_core::stages::Describer::detached("control-plane"),
        authorization: crate::evidence::permissive(),
        arrivals: std::sync::Arc::default(),
    }
}

#[test]
fn the_signers_read_answers_each_consumer_run_in_stream_order() {
    let fixture = Fixture::new("signers");
    let facade = facade(&fixture);
    let document = facade
        .signers_of(
            &permguard_core::authz::Actor::Anonymous,
            permguard_core::identifier::Tenant::Platform,
            &ZONE.to_string(),
            &LEDGER.to_string(),
            0,
            0,
            &crate::events::facade::StreamsAsked::default(),
        )
        .expect("answered");
    let streams: Vec<(String, String, u64)> = document
        .streams
        .iter()
        .map(|view| (view.producer.clone(), view.instance.clone(), view.acked))
        .collect();
    assert_eq!(
        streams,
        [
            (hex(&[1; 16]), hex(&[7; 16]), 2),
            (hex(&[2; 16]), hex(&[9; 16]), 3),
        ],
        "by (class, producer, instance)"
    );
    assert!(document.streams.iter().all(|view| view.producer_class
        == permguard_events::PRODUCER_CLASS_DATA_PLANE
        && view.spans.len() == 1));
    assert!(!document.truncated);
    // Narrowed to one producer, and resumed past the first stream.
    let narrowed = facade
        .signers_of(
            &permguard_core::authz::Actor::Anonymous,
            permguard_core::identifier::Tenant::Platform,
            &ZONE.to_string(),
            &LEDGER.to_string(),
            0,
            0,
            &crate::events::facade::StreamsAsked {
                producer: Some(hex(&[2; 16])),
                ..Default::default()
            },
        )
        .expect("answered");
    assert_eq!(narrowed.streams.len(), 1);
    let after = facade
        .signers_of(
            &permguard_core::authz::Actor::Anonymous,
            permguard_core::identifier::Tenant::Platform,
            &ZONE.to_string(),
            &LEDGER.to_string(),
            0,
            0,
            &crate::events::facade::StreamsAsked {
                after: Some(
                    permguard_stream::StreamPosition::new(
                        permguard_events::PRODUCER_CLASS_DATA_PLANE,
                        hex(&[1; 16]),
                        hex(&[7; 16]),
                    )
                    .expect("a position"),
                ),
                ..Default::default()
            },
        )
        .expect("answered");
    assert_eq!(after.streams.len(), 1);
    assert_eq!(after.streams[0].producer, hex(&[2; 16]));
}

/// WP-6.2b, after the review: a run longer than one page may examine is searched to its end, and
/// a bounded export keeps `more` until its runs are read to the bound.
#[test]
fn a_lookup_past_the_examination_bound_finds_the_record_and_more_holds() {
    let root = scratch("long-run");
    let resource = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE,
        LEDGER,
    );
    let count = permguard_stream::window::MAX_EXAMINED + 2;
    let types: Vec<&str> = vec![LOGIN; count];
    let held = Arc::new(Held {
        runs: Mutex::new(vec![run(&resource, 1, 7, &types)]),
    });
    let index = EventIndex::new(root.join("data"));
    let consumer = StreamConsumer::over(Arc::clone(&held) as Arc<dyn StreamConsumerReads>);
    let keys =
        CursorKeys::from_root(ROOT, HostId::from_bytes([1; 16]), "events").expect("a cursor key");
    let sources = Sources {
        host: Some(&consumer),
        catalog: None,
        index: Some(&index),
    };
    let last = format!("h-1-7-{count}");
    let found = get(&sources, &tenant(), &last, &keys)
        .expect("it reads")
        .expect("found past the bound");
    assert_eq!(found["event_id"], last);

    // A filtered export: the first page is bounded by the examination, and so is the second,
    // which must still say there is more.
    let filters = Filters {
        event_id: Some(last.clone()),
        ..Filters::default()
    };
    let first = read_with(&sources, &tenant(), &filters, &keys, &Window::default()).expect("read");
    assert!(first.records.is_empty() && first.coverage.scan_bounded && first.more);
    let bound = first.high_watermark.clone();
    let second = read_with(
        &sources,
        &tenant(),
        &filters,
        &keys,
        &Window {
            from: Some(first.next),
            until: Some(bound.clone()),
            ..Window::default()
        },
    )
    .expect("read");
    assert_eq!(second.records.len(), 1, "the record within the bound");
}

#[test]
fn a_page_holds_to_its_record_and_byte_bounds() {
    let fixture = Fixture::new("bounds");
    let mut window = Window {
        limit_records: 2,
        ..Window::default()
    };
    for _ in 0..10 {
        let page = fixture.read(&tenant(), &Filters::default(), &window);
        assert!(page.records.len() <= 2, "{}", page.records.len());
        if !page.more {
            break;
        }
        window.from = Some(page.next);
    }
    let tight = fixture.read(
        &tenant(),
        &Filters::default(),
        &Window {
            limit_bytes: 1,
            ..Window::default()
        },
    );
    assert_eq!(tight.records.len(), 1, "one record whatever the budget");
    assert!(tight.more);
}

#[test]
fn the_signers_read_narrows_the_consumer_runs_by_class() {
    let fixture = Fixture::new("signers-class");
    let facade = facade(&fixture);
    let none = facade
        .signers_of(
            &permguard_core::authz::Actor::Anonymous,
            permguard_core::identifier::Tenant::Platform,
            &ZONE.to_string(),
            &LEDGER.to_string(),
            0,
            0,
            &crate::events::facade::StreamsAsked {
                producer_class: Some("another.class".to_owned()),
                ..Default::default()
            },
        )
        .expect("answered");
    assert!(none.streams.is_empty());
    let one = facade
        .signers_of(
            &permguard_core::authz::Actor::Anonymous,
            permguard_core::identifier::Tenant::Platform,
            &ZONE.to_string(),
            &LEDGER.to_string(),
            0,
            0,
            &crate::events::facade::StreamsAsked {
                instance: Some(hex(&[7; 16])),
                ..Default::default()
            },
        )
        .expect("answered");
    assert_eq!(one.streams.len(), 1);
}

/// WP-6.2b, after the review: an export reads each consumer run up to the end its bound names,
/// and a run opened after the bound belongs to a later export, whatever the consumer acknowledged
/// since.
#[test]
fn an_export_reads_the_consumer_runs_to_its_bound_and_no_further() {
    let fixture = Fixture::new("bounded");
    let first = fixture.read(
        &tenant(),
        &Filters::default(),
        &Window {
            limit_records: 2,
            ..Window::default()
        },
    );
    assert_eq!(ids(&first), ["h-2-9-1", "h-2-9-2"]);
    let bound = first.high_watermark.clone();
    {
        // The ledger moves on: a run grows, and another opens.
        let resource = Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Platform,
            ZONE,
            LEDGER,
        );
        let mut runs = fixture.held.runs.lock().unwrap();
        runs[1].records.push(host_record(1, 7, 3, LOGIN));
        runs[1].run.acked = 3;
        runs.push(run(&resource, 3, 5, &[LOGIN]));
    }
    let mut window = Window {
        limit_records: 2,
        from: Some(first.next),
        until: Some(bound.clone()),
        ..Window::default()
    };
    let mut seen = Vec::new();
    for _ in 0..10 {
        let page = fixture.read(&tenant(), &Filters::default(), &window);
        assert_eq!(page.high_watermark, bound, "every page echoes its bound");
        seen.extend(ids(&page));
        if !page.more {
            break;
        }
        window.from = Some(page.next);
    }
    assert_eq!(seen, ["h-2-9-3", "h-1-7-1", "h-1-7-2"]);
}

/// A stream scope reads a consumer run only when it names the data-plane class: another class
/// with the same identifiers names no run, `not_found`.
#[test]
fn a_stream_read_of_another_class_never_names_a_host_run() {
    let fixture = Fixture::new("class");
    let scope = Scope::Stream {
        tenant: permguard_core::identifier::Tenant::Platform,
        zone: ZONE.to_string(),
        ledger: LEDGER.to_string(),
        class: "another-class".to_owned(),
        producer: hex(&[1; 16]),
        instance: hex(&[7; 16]),
    };
    let page = read_with(
        &fixture.sources(),
        &scope,
        &Filters::default(),
        &fixture.keys,
        &Window::default(),
    );
    assert!(
        matches!(page, Err(ReadError::NotHeld(_))),
        "{:?}",
        page.map(|page| ids(&page))
    );
}

/// WP-6.2b, the review's blocking defect: an export whose run outlasts two examination bounds is
/// read to its end. The bound names the run's end, and `more` may not take that for the run
/// having been read.
#[test]
fn an_export_reads_a_run_longer_than_two_examination_bounds_to_its_end() {
    let root = scratch("longer-run");
    let resource = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE,
        LEDGER,
    );
    let count = 2 * permguard_stream::window::MAX_EXAMINED + 2;
    let types: Vec<&str> = vec![LOGIN; count];
    let held = Arc::new(Held {
        runs: Mutex::new(vec![run(&resource, 1, 7, &types)]),
    });
    let index = EventIndex::new(root.join("data"));
    let consumer = StreamConsumer::over(Arc::clone(&held) as Arc<dyn StreamConsumerReads>);
    let keys =
        CursorKeys::from_root(ROOT, HostId::from_bytes([1; 16]), "events").expect("a cursor key");
    let sources = Sources {
        host: Some(&consumer),
        catalog: None,
        index: Some(&index),
    };
    let last = format!("h-1-7-{count}");
    let filters = Filters {
        event_id: Some(last.clone()),
        ..Filters::default()
    };
    let mut window = Window::default();
    let mut found = Vec::new();
    let mut pages = 0;
    loop {
        let page = read_with(&sources, &tenant(), &filters, &keys, &window).expect("read");
        pages += 1;
        found.extend(ids(&page));
        if !page.more || pages > 5 {
            break;
        }
        window.until = Some(page.high_watermark);
        window.from = Some(page.next);
    }
    assert_eq!(
        found,
        [last],
        "found on the third page, after two bounded ones"
    );
    assert_eq!(pages, 3);
}

/// BUG-0150: a tenant named by ids nothing ever held is no ledger: `scope_unknown`, never an empty
/// page; a tenant the consumer holds is read as before.
#[test]
fn a_tenant_read_by_ids_nothing_held_is_unknown() {
    let fixture = Fixture::new("never-held");
    let facade = facade(&fixture);
    let anybody = permguard_core::authz::Actor::Anonymous;
    let never = Scope::Tenant {
        tenant: permguard_core::identifier::Tenant::Platform,
        zone: "00000000-0000-4000-8000-0000000000aa".to_owned(),
        ledger: "00000000-0000-4000-8000-0000000000bb".to_owned(),
    };
    assert!(matches!(
        facade.gate(&anybody, never),
        Err(crate::evidence::Gated::Refused(
            crate::events::read::ReadError::Unknown(_)
        ))
    ));
    assert!(
        facade.gate(&anybody, tenant()).is_ok(),
        "a held tenant reads"
    );
}

/// BUG-0149: asked by a name, the signers are gated as the reads are, so a caller who may not read
/// the ledger gets one refusal whether the name exists or not; asked by ids, the route stays open.
#[test]
fn the_signers_by_name_tell_nobody_which_ledgers_exist() {
    let fixture = Fixture::new("signers-oracle");
    let mut facade = facade(&fixture);
    facade.authorization = Arc::new(permguard_host::composition::Authorization::closed());
    let root = scratch("signers-oracle-catalog");
    let catalog: Arc<dyn crate::catalog::Catalog> =
        Arc::new(crate::catalog::files::FileCatalog::new(root.join("zones")));
    let platform = permguard_core::identifier::Tenant::Platform;
    let zone = catalog.create_zone("acme", platform).expect("a zone");
    catalog
        .create_ledger(
            platform,
            &permguard_core::catalog::Selector::Id(zone.id),
            "main-ledger",
        )
        .expect("a ledger");
    facade.catalog = Some(catalog);
    let anybody = permguard_core::authz::Actor::Anonymous;
    let asked = crate::events::facade::StreamsAsked::default();
    let refusal = |zone: &str, ledger: &str| match facade.signers_of(
        &anybody,
        permguard_core::identifier::Tenant::Platform,
        zone,
        ledger,
        0,
        0,
        &asked,
    ) {
        Err(crate::evidence::Gated::Denied(denial)) => format!("{denial:?}"),
        Err(crate::evidence::Gated::Refused(error)) => panic!("{zone}/{ledger}: refused {error:?}"),
        Ok(_) => panic!("{zone}/{ledger}: answered"),
    };
    let held = refusal("acme", "main-ledger");
    assert_eq!(refusal("nope", "main-ledger"), held, "a missing zone");
    assert_eq!(refusal("acme", "nope"), held, "a missing ledger");
    // By ids, which name no ledger to whoever does not hold them already, the route is open.
    assert!(
        facade
            .signers_of(
                &anybody,
                permguard_core::identifier::Tenant::Platform,
                "00000000-0000-4000-8000-0000000000aa",
                "00000000-0000-4000-8000-0000000000bb",
                0,
                0,
                &asked
            )
            .is_ok()
    );
}

/// BUG-0398: an event carried into another run keeps its id and names where it was first
/// written; the tenant view, and a lookup by id, read it there when this consumer holds that
/// place, as the Control Plane of a Host running both Planes does, and read the copy where it does
/// not, as a coordinator.
#[test]
fn a_carried_event_is_read_once_where_its_original_is_held() {
    let fixture = Fixture::new("carried");
    let resource = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE,
        LEDGER,
    );
    let mut copy: serde_json::Value =
        serde_json::from_slice(&host_record(1, 7, 2, LOGIN)).expect("a record");
    copy["seq"] = json!(1);
    copy["stream"]["producer"]["instance"] = json!(hex(&[8; 16]));
    copy["stream"]["producer"]["carried_from"] = json!({"instance": hex(&[7; 16]), "seq": 2});
    fixture.held.runs.lock().unwrap().push(Run {
        resource,
        run: ConsumedRun {
            producer: HostId::from_bytes([1; 16]),
            run: [8; 16],
            acked: 2,
            oldest_retained: 1,
        },
        records: vec![
            permguard_stream::jcs::canonicalize(&copy).expect("canonical JSON"),
            host_record(1, 8, 2, LOGIN),
        ],
    });
    let instance_of = |record: &serde_json::Value| {
        record["stream"]["producer"]["instance"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    // The original held: the copy is left out, and the lookup finds the original.
    let page = fixture.read(&tenant(), &Filters::default(), &Window::default());
    assert_eq!(
        ids(&page),
        [
            "h-2-9-1", "h-2-9-2", "h-2-9-3", "h-1-7-1", "h-1-7-2", "h-1-8-2"
        ]
    );
    let found = get(&fixture.sources(), &tenant(), "h-1-7-2", &fixture.keys)
        .expect("it reads")
        .expect("found");
    assert_eq!(instance_of(&found), hex(&[7; 16]));

    // A coordinator, which never received the original run: the copy is read, and found.
    fixture
        .held
        .runs
        .lock()
        .unwrap()
        .retain(|held| held.run.run != [7; 16]);
    let page = fixture.read(&tenant(), &Filters::default(), &Window::default());
    assert_eq!(
        ids(&page),
        ["h-2-9-1", "h-2-9-2", "h-2-9-3", "h-1-7-2", "h-1-8-2"]
    );
    let found = get(&fixture.sources(), &tenant(), "h-1-7-2", &fixture.keys)
        .expect("it reads")
        .expect("found");
    assert_eq!(instance_of(&found), hex(&[8; 16]));
}

/// A fork gave one run two contents: this consumer holds one branch, and the producer carried an
/// event of the other, which names the same run and sequence. It is another event, so the tenant
/// view and a lookup by id read it.
#[test]
fn an_event_carried_from_the_other_branch_of_a_fork_is_read() {
    let fixture = Fixture::new("forked-carried");
    let resource = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE,
        LEDGER,
    );
    let mut copy: serde_json::Value =
        serde_json::from_slice(&host_record(1, 7, 2, LOGIN)).expect("a record");
    copy["event_id"] = json!("h-other-branch");
    copy["seq"] = json!(1);
    copy["stream"]["producer"]["instance"] = json!(hex(&[8; 16]));
    copy["stream"]["producer"]["carried_from"] = json!({"instance": hex(&[7; 16]), "seq": 2});
    fixture.held.runs.lock().unwrap().push(Run {
        resource,
        run: ConsumedRun {
            producer: HostId::from_bytes([1; 16]),
            run: [8; 16],
            acked: 1,
            oldest_retained: 1,
        },
        records: vec![permguard_stream::jcs::canonicalize(&copy).expect("canonical JSON")],
    });
    let page = fixture.read(&tenant(), &Filters::default(), &Window::default());
    assert!(ids(&page).iter().any(|id| *id == "h-1-7-2"));
    assert!(ids(&page).iter().any(|id| *id == "h-other-branch"));
    assert!(
        get(
            &fixture.sources(),
            &tenant(),
            "h-other-branch",
            &fixture.keys
        )
        .expect("it reads")
        .is_some()
    );
}

/// BUG-0408: a copy carried before copies named their original carries nothing that proves it
/// one, its id and body alike: the tenant view reads it beside its original, never dropping a
/// record on a likeness.
#[test]
fn a_carried_event_that_names_no_original_is_read_beside_it() {
    let fixture = Fixture::new("unnamed-copy");
    let resource = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE,
        LEDGER,
    );
    let mut copy: serde_json::Value =
        serde_json::from_slice(&host_record(1, 7, 2, LOGIN)).expect("a record");
    copy["seq"] = json!(1);
    copy["stream"]["producer"]["instance"] = json!(hex(&[8; 16]));
    fixture.held.runs.lock().unwrap().push(Run {
        resource,
        run: ConsumedRun {
            producer: HostId::from_bytes([1; 16]),
            run: [8; 16],
            acked: 1,
            oldest_retained: 1,
        },
        records: vec![permguard_stream::jcs::canonicalize(&copy).expect("canonical JSON")],
    });

    let page = fixture.read(&tenant(), &Filters::default(), &Window::default());
    assert_eq!(
        ids(&page),
        [
            "h-2-9-1", "h-2-9-2", "h-2-9-3", "h-1-7-1", "h-1-7-2", "h-1-7-2"
        ]
    );
}

/// Tenants on the volume: the event-type index of a ledger is kept under its zone, in its
/// tenant's directory, `data/tenants/<tenant>/zones/<zone>/events/<ledger>/`, one file a run
/// naming positions in it and never a record's bytes; a typed read reads only those positions, a
/// line a crash tore is indexed again, and a run the consumer no longer holds takes its file with
/// it.
#[test]
fn the_type_index_names_positions_in_the_runs_under_the_zone_of_its_tenant() {
    let fixture = Fixture::new("index-files");
    let logins = Filters {
        event_types: vec![LOGIN.to_owned()],
        ..Filters::default()
    };
    let page = fixture.read(&tenant(), &logins, &Window::default());
    assert_eq!(ids(&page), ["h-2-9-1", "h-2-9-3", "h-1-7-1", "h-1-7-2"]);
    let directory = fixture
        .data
        .join("tenants/platform/zones")
        .join(ZONE.to_string())
        .join("events")
        .join(LEDGER.to_string());
    let file = directory.join(format!("{}-{}.idx", hex(&[2; 16]), hex(&[9; 16])));
    let held = std::fs::read_to_string(&file).expect("the run's index");
    assert_eq!(
        held,
        format!("[1,\"{LOGIN}\"]\n[2,\"other.v1\"]\n[3,\"{LOGIN}\"]\n"),
        "positions and types, never a record"
    );
    let mut names: Vec<String> = std::fs::read_dir(&directory)
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            format!("{}-{}.idx", hex(&[1; 16]), hex(&[7; 16])),
            format!("{}-{}.idx", hex(&[2; 16]), hex(&[9; 16])),
        ]
    );

    // A line a crash tore is cut and indexed again; the answer is the same.
    std::fs::write(&file, format!("[1,\"{LOGIN}\"]\n[2,\"oth")).expect("torn");
    let again = fixture.read(&tenant(), &logins, &Window::default());
    assert_eq!(ids(&again), ids(&page));
    assert_eq!(
        std::fs::read_to_string(&file).expect("the run's index"),
        held
    );

    // A run the consumer no longer holds leaves no positions behind.
    fixture.held.runs.lock().unwrap().remove(0);
    let rest = fixture.read(&tenant(), &logins, &Window::default());
    assert_eq!(ids(&rest), ["h-1-7-1", "h-1-7-2"]);
    assert!(!file.exists());
}

/// SEC-023: a typed read of one tenant's ledger opens only that tenant's directory: the index of
/// a zone of another tenant is never written or read by it, and each tenant's index names only
/// positions in its own runs.
#[test]
fn sec_023_a_typed_read_keeps_its_index_in_its_own_tenants_directory() {
    let fixture = Fixture::new("sec-023-index");
    let other = permguard_core::identifier::Tenant::parse("2000000000000009").expect("a tenant");
    let theirs = Resource::ledger("data", other, ZONE, LEDGER);
    fixture
        .held
        .runs
        .lock()
        .unwrap()
        .push(run(&theirs, 3, 3, &[LOGIN, LOGIN]));
    let logins = Filters {
        event_types: vec![LOGIN.to_owned()],
        ..Filters::default()
    };
    let page = fixture.read(&tenant(), &logins, &Window::default());
    assert_eq!(
        ids(&page),
        ["h-2-9-1", "h-2-9-3", "h-1-7-1", "h-1-7-2"],
        "the tenant's runs alone"
    );
    assert!(
        !fixture
            .data
            .join("tenants")
            .join(other.to_string())
            .exists(),
        "nothing of the other tenant is opened or written"
    );
}

/// SEC-023 and SEC-042 on `postgresql-s3`, where no type index is kept (D-392): a typed read walks
/// its ledger's runs in the consumer, which files them by tenant, and is bounded as a read with the
/// index is. A page examines at most `MAX_EXAMINED` records, answers `scan_bounded` with `more`
/// and its cursor where it stopped, and the next page goes on from there; the runs of another
/// tenant's ledger of the same zone and name are never read.
#[test]
fn sec_042_a_typed_read_without_an_index_is_bounded_and_reads_only_its_tenants_runs() {
    let resource = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZONE,
        LEDGER,
    );
    let other = permguard_core::identifier::Tenant::parse("2000000000000009").expect("a tenant");
    let bound = permguard_stream::window::MAX_EXAMINED;
    // The one record of the type asked comes after more records than a page examines.
    let mut types: Vec<&str> = vec![LOGIN; bound + 2];
    types.push("other.v1");
    let held = Arc::new(Held {
        runs: Mutex::new(vec![
            run(&resource, 1, 7, &types),
            run(
                &Resource::ledger("data", other, ZONE, LEDGER),
                3,
                3,
                &["other.v1"],
            ),
        ]),
    });
    let consumer = StreamConsumer::over(Arc::clone(&held) as Arc<dyn StreamConsumerReads>);
    let keys =
        CursorKeys::from_root(ROOT, HostId::from_bytes([1; 16]), "events").expect("a cursor key");
    let sources = Sources {
        host: Some(&consumer),
        catalog: None,
        index: None,
    };
    let filters = Filters {
        event_types: vec!["other.v1".to_owned()],
        ..Filters::default()
    };

    let first = read_with(&sources, &tenant(), &filters, &keys, &Window::default()).expect("read");
    assert!(
        first.records.is_empty(),
        "nothing of the type within the bound"
    );
    assert!(first.coverage.scan_bounded && first.more);
    assert!(
        first.coverage.examined <= bound,
        "a page examines at most the bound: {}",
        first.coverage.examined
    );
    let second = read_with(
        &sources,
        &tenant(),
        &filters,
        &keys,
        &Window {
            from: Some(first.next),
            until: Some(first.high_watermark.clone()),
            ..Window::default()
        },
    )
    .expect("read");
    assert_eq!(
        ids(&second),
        [format!("h-1-7-{}", bound + 3)],
        "the next page goes on from the bound, and the other tenant's run is never read"
    );
    assert!(second.coverage.examined <= bound);
}
