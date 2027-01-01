// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used, clippy::unwrap_used)]

use permguard_core::encoding::hex;
use permguard_core::identifier::{HostId, LedgerId, Uuid, ZoneId};
use permguard_host::composition::RingId;
use permguard_host::membership::contracts::{DECISIONS_SHIP, EVENTS_SHIP, POLICY_MIRROR};
use permguard_host_core::manifest::{Limits, TaskType};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::domains::{digest, protected};
use permguard_core::fault::{self, Fault};
use permguard_host::identity::{Suite, directories};
use permguard_host::keys::FileKeyProvider;
use permguard_host::keys::ring::Policy;

use permguard_host::streams::StreamIngest as _;

use super::producer::RESERVE_BYTES;
use super::*;

/// The space the tests' streams are registered in.
const SPACE: PlaneId = PlaneId::from_bytes([0x5a; 16]);

/// A record of the tests' streams: text.
struct Text;

impl RecordCodec for Text {
    type Record = String;

    fn encode(&self, record: &String) -> Result<Vec<u8>, String> {
        Ok(record.as_bytes().to_vec())
    }

    fn decode(&self, bytes: &[u8]) -> Result<String, String> {
        String::from_utf8(bytes.to_vec()).map_err(|error| error.to_string())
    }

    fn is_carried_from(
        &self,
        record: &String,
        from: permguard_host::composition::CarriedFrom,
    ) -> bool {
        record.ends_with(&origin(from))
    }
}

/// What a test's Plane writes after the text of a record it carries: the place it was carried
/// from.
fn origin(from: permguard_host::composition::CarriedFrom) -> String {
    format!(" <- {}:{}", hex(&from.run_id), from.seq)
}

static SCRATCH: AtomicU64 = AtomicU64::new(0);

/// A fresh directory for one test.
fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-stream-engine-{tag}-{}-{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("a scratch directory");
    path
}

/// One Host on `root`: its volume, identity, `host.operations` ring and time.
struct Host {
    root: PathBuf,
    volume: Volume,
    identity: Arc<Identity>,
    operations: Arc<Ring>,
    /// The `data.attest` ring the tests' batches are sealed under.
    attest: Arc<Ring>,
    time: Arc<TimeGuard>,
}

impl Host {
    fn new(tag: &str) -> Self {
        Self::on(
            tag,
            Arc::new(TimeGuard::system(Duration::from_secs(30))),
            Policy {
                publish_ahead: Duration::from_secs(600),
                rotate_every: Duration::from_secs(3600),
                retain: Duration::from_secs(7200),
            },
        )
    }

    /// A Host on `time`, its operations ring under `policy`.
    fn on(tag: &str, time: Arc<TimeGuard>, policy: Policy) -> Self {
        let root = scratch(tag);
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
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
        let operations = Arc::new(
            Ring::open(
                &volume,
                HOST_OPERATIONS,
                Suite::Ed25519Sha256V1,
                policy,
                Arc::clone(&time),
            )
            .expect("the ring opens")
            .with_binder(identity.clone()),
        );
        permguard_core::KeyManager::maintain(operations.as_ref()).expect("maintained");
        let attest = Arc::new(
            Ring::open(
                &volume,
                permguard_host::keys::ring::testing::DATA_ATTEST,
                Suite::Ed25519Sha256V1,
                policy,
                Arc::clone(&time),
            )
            .expect("the ring opens")
            .with_binder(identity.clone()),
        );
        permguard_core::KeyManager::maintain(attest.as_ref()).expect("maintained");
        Self {
            root,
            volume,
            identity,
            operations,
            attest,
            time,
        }
    }

    /// Another key set of this Host, opened as the Host opens what a Plane declares, and maintained.
    fn ring(&self, name: &'static str) -> Arc<Ring> {
        let ring = permguard_host::keys::registry::Opener {
            home: Box::new(permguard_host::keys::home::VolumeHome {
                volume: &self.volume,
                time: Arc::clone(&self.time),
            }),
            host_id: self.identity.host_id(),
            custodian: Arc::new(permguard_host::keys::custody::Custodian::development()),
            time: Arc::clone(&self.time),
            binder: Some(self.identity.clone()),
            recorder: None,
        }
        .open(
            name,
            Suite::Ed25519Sha256V1,
            Policy {
                publish_ahead: Duration::from_secs(600),
                rotate_every: Duration::from_secs(3600),
                retain: Duration::from_secs(7200),
            },
        )
        .expect("the ring opens");
        permguard_core::KeyManager::maintain(ring.as_ref()).expect("maintained");
        ring
    }

    fn streams(&self) -> Streams {
        Streams::open(
            &self.volume,
            &self.identity,
            Arc::clone(&self.operations),
            Arc::clone(&self.time),
        )
        .expect("the engine opens")
    }

    fn producer(&self) -> Producer<Text> {
        self.streams()
            .register_producer(SPACE, descriptor(), Text)
            .expect("registered")
    }

    /// A producer sealing under the `data.attest` ring.
    fn sealer(&self) -> Producer<Text> {
        self.producer()
            .with_signer(Arc::clone(&self.attest))
            .expect("the descriptor's ring")
    }

    /// The `data.attest` keys published now.
    fn attest_keys(&self) -> Vec<permguard_core::keys::Jwk> {
        self.attest.statement().expect("a statement").keys
    }

    /// The producer directory of `resource`.
    fn producer_dir(&self, resource: &Resource) -> PathBuf {
        let key = descriptor()
            .key(resource, self.identity.host_id())
            .expect("a key");
        self.root
            .join("spaces")
            .join(SPACE.to_string())
            .join(STREAMS)
            .join("decisions")
            .join("1")
            .join("producer")
            .join(key.resource_component())
            .join(self.identity.host_id().hex())
    }
}

fn descriptor() -> Descriptor {
    Descriptor {
        plane: "data".to_owned(),
        stream_type: "decisions".to_owned(),
        version: 1,
        batch_typ: protected::DECISION_BATCH,
        record_domain: digest::DECISION_RECORD,
        codec_version: 1,
        event_types: Vec::new(),
        resource_shape: ResourceShape::Ledger,
        max_record_bytes: 4096,
        max_batch_records: 100,
        retention: Retention::Evidence,
        subscription_required: true,
        ring: DATA_ATTEST,
        task: Some(DECISIONS_SHIP.signed_under(RingId::new(DATA_ATTEST))),
    }
}

fn ledger(n: u8) -> Resource {
    Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        ZoneId::from_bytes([0x0a; 16]),
        LedgerId::from_bytes([n; 16]),
    )
}

fn records_dir(path: &Path) -> PathBuf {
    path.join("records")
}

/// The current segment of a journal: what a fault is aimed at, so the failure record beside it
/// stays writable and the journal recovers.
fn segment(records: &Path) -> PathBuf {
    let mut segments: Vec<PathBuf> = std::fs::read_dir(records)
        .expect("records")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "pgj"))
        .collect();
    segments.sort();
    segments.pop().expect("a segment")
}

/// WP-5.1: a descriptor names lowercase names, versions from 1, registered domains, a known ring
/// and the ring its task's provider signs with; registering a version again with another
/// protected field is refused, while a new version, or a changed limit, registers.
#[test]
fn a_descriptor_is_validated_and_a_protected_change_is_a_new_version() {
    descriptor().check().expect("valid");
    let refused = |change: fn(&mut Descriptor)| {
        let mut changed = descriptor();
        change(&mut changed);
        assert!(
            matches!(changed.check(), Err(StreamError::Descriptor(_))),
            "{changed:?}"
        );
    };
    refused(|d| d.plane = "Data".to_owned());
    refused(|d| d.stream_type = "decisions/v2".to_owned());
    refused(|d| d.version = 0);
    refused(|d| d.codec_version = 0);
    refused(|d| d.batch_typ = "no-such-batch-typ");
    refused(|d| d.record_domain = "no-such-record-domain");
    refused(|d| d.event_types = vec!["Decision".to_owned()]);
    refused(|d| d.event_types = vec!["a".to_owned(), "a".to_owned()]);
    refused(|d| d.max_record_bytes = 0);
    refused(|d| d.max_record_bytes = MAX_RECORD_BYTES + 1);
    refused(|d| d.ring = "audit.sign");
    refused(|d| d.ring = CONTROL_ATTEST);
    refused(|d| d.task = Some(POLICY_MIRROR.signed_under(RingId::new(CONTROL_ATTEST))));

    let host = Host::new("descriptor");
    host.streams()
        .register_producer(SPACE, descriptor(), Text)
        .expect("registered");
    let mut changed = descriptor();
    changed.codec_version = 2;
    assert!(matches!(
        host.streams()
            .register_producer(SPACE, changed.clone(), Text),
        Err(StreamError::Descriptor(_))
    ));
    changed.version = 2;
    host.streams()
        .register_producer(SPACE, changed, Text)
        .expect("a new version");
    let mut tuned = descriptor();
    tuned.max_record_bytes = 8192;
    tuned.subscription_required = false;
    host.streams()
        .register_producer(SPACE, tuned, Text)
        .expect("a limit is no protected field");
}

/// ISO-007: a Plane of another repository names what its stream is signed and shipped with under
/// itself. Permguard's names, another Plane's, the Host's ring and a name that is not one are
/// refused, whatever the Plane is called.
#[test]
fn a_plane_of_another_repository_names_its_streams_under_itself() {
    use permguard_host::tasks::contracts::Contract;

    static SHIP: Contract = Contract {
        task_type: TaskType::named("fixture.ship"),
        ..DECISIONS_SHIP
    };
    static ANOTHERS: Contract = Contract {
        task_type: TaskType::named("other.ship"),
        ..SHIP
    };
    let own = || Descriptor {
        plane: "fixture".to_owned(),
        stream_type: "receipts".to_owned(),
        batch_typ: "fixture.receipt.batch.v1",
        record_domain: "fixture.receipt.v1\n",
        resource_shape: ResourceShape::Plane,
        ring: "fixture.attest",
        task: Some(SHIP.signed_under(RingId::new("fixture.attest"))),
        ..descriptor()
    };
    own().check().expect("all of it its own");
    Descriptor {
        task: None,
        ..own()
    }
    .check()
    .expect("shipped by no task");
    let refused = |change: fn(&mut Descriptor), named: &str| {
        let mut changed = own();
        change(&mut changed);
        let refused = changed.check().expect_err("refused").to_string();
        assert!(refused.contains(named), "{refused}");
    };
    refused(
        |d| d.batch_typ = protected::DECISION_BATCH,
        protected::DECISION_BATCH,
    );
    refused(|d| d.batch_typ = "other.receipt.v1", "other.receipt.v1");
    refused(|d| d.batch_typ = "fixture.", "fixture.");
    refused(|d| d.batch_typ = "fixture.Receipt", "fixture.Receipt");
    refused(|d| d.batch_typ = "fixture.a..b", "fixture.a..b");
    refused(
        |d| d.record_domain = digest::DECISION_RECORD,
        digest::DECISION_RECORD.trim_end(),
    );
    refused(
        |d| d.record_domain = "fixture.receipt.v1",
        "record digest domain",
    );
    refused(|d| d.ring = DATA_ATTEST, DATA_ATTEST);
    refused(|d| d.ring = HOST_OPERATIONS, HOST_OPERATIONS);
    refused(
        |d| d.task = Some(ANOTHERS.signed_under(RingId::new("fixture.attest"))),
        "other.ship",
    );
    refused(
        |d| d.task = Some(SHIP.signed_under(RingId::new("fixture.other"))),
        "the `fixture.ship` task is not signed with `fixture.attest`",
    );
    refused(
        |d| d.task = Some(POLICY_MIRROR.signed_under(RingId::new("fixture.attest"))),
        "policy.mirror",
    );
    // A Plane called as Permguard or as the Host names nothing of its own. The registry holds no
    // such `typ`, so it is put together here.
    const AS_PERMGUARD: &str = concat!("permguard", ".receipt.batch.v1");
    refused(
        |d| {
            d.plane = "permguard".to_owned();
            d.batch_typ = AS_PERMGUARD;
        },
        AS_PERMGUARD,
    );
    refused(
        |d| {
            d.plane = "host".to_owned();
            d.batch_typ = "host.receipt.batch.v1";
        },
        "host.receipt.batch.v1",
    );

    // It is kept and sealed as Permguard's are, and read as nobody else's.
    let host = Host::new("fixture");
    let ring = host.ring("fixture.attest");
    let producer = host
        .streams()
        .register_producer(Place::Host("fixture"), own(), Text)
        .expect("registered")
        .with_signer(Arc::clone(&ring))
        .expect("its own ring");
    let plane = Resource::plane("fixture");
    producer.append(&plane, &"a".to_owned()).expect("appended");
    let (_, _, _, bytes) = sealed(producer.seal(&plane, 10).expect("sealed"));
    let batch = batch::SealedBatch::decode(&bytes).expect("a canonical batch");
    let keys = ring.statement().expect("a statement").keys;
    let (_, records) = batch
        .verify(&keys, "fixture.receipt.batch.v1", "fixture.receipt.v1\n")
        .expect("under its own names");
    assert_eq!(records, [b"a".to_vec()]);
    assert!(
        batch
            .verify(&keys, protected::DECISION_BATCH, digest::DECISION_RECORD)
            .is_err(),
        "never as a decision's batch"
    );
    // And a Plane of Permguard takes no name outside the registry.
    let mut data = descriptor();
    data.batch_typ = "data.receipt.batch.v1";
    assert!(matches!(data.check(), Err(StreamError::Descriptor(_))));
}

/// WP-5.1: one engine registers a stream and role once; a consumer of the same stream is
/// another handle.
#[test]
fn a_duplicate_identity_or_handler_is_refused() {
    let host = Host::new("duplicate");
    let streams = host.streams();
    let _producer = streams
        .register_producer(SPACE, descriptor(), Text)
        .expect("the producer");
    assert!(matches!(
        streams.register_producer(SPACE, descriptor(), Text),
        Err(StreamError::Duplicate(_))
    ));
    let _consumer = streams
        .register_consumer(SPACE, descriptor(), Text)
        .expect("the consumer");
    assert!(matches!(
        streams.register_consumer(SPACE, descriptor(), Text),
        Err(StreamError::Duplicate(_))
    ));
}

/// Each handle keeps in memory where the next record of its files goes, so a stream and role has one
/// at a time on a volume, whichever engine opens it (iteration 6, WP-04): two would answer both their
/// callers and keep the records of one. Dropping it is what lets the next one open.
#[test]
fn a_second_handle_of_a_stream_is_refused_whichever_engine_opens_it() {
    let host = Host::new("two-engines");
    let (first, second) = (host.streams(), host.streams());
    let writes = first
        .register_producer(SPACE, descriptor(), Text)
        .expect("the producer");
    let receives = first
        .register_consumer(SPACE, descriptor(), Text)
        .expect("the consumer");
    let refused = second
        .register_producer(SPACE, descriptor(), Text)
        .expect_err("a second producer");
    assert_eq!(
        refused.to_string(),
        format!(
            "the producer of `data/decisions` version 1 in the space {SPACE} is registered twice"
        )
    );
    assert!(matches!(
        second.register_consumer(SPACE, descriptor(), Text),
        Err(StreamError::Duplicate(_))
    ));
    writes
        .append(&ledger(1), &"a".to_owned())
        .expect("the first goes on");
    drop(writes);
    let after = second
        .register_producer(SPACE, descriptor(), Text)
        .expect("the first is gone")
        .with_signer(Arc::clone(&host.attest))
        .expect("the descriptor's ring");
    after
        .append(&ledger(1), &"b".to_owned())
        .expect("appended after it");
    let mut records = Vec::new();
    while let Sealing::Sealed { bytes, .. } = after.seal(&ledger(1), 100).expect("sealed") {
        records.extend(open_batch(&bytes, &host.attest_keys()).1);
    }
    assert_eq!(records, [b"a".to_vec(), b"b".to_vec()], "none lost");
    drop(receives);
    second
        .register_consumer(SPACE, descriptor(), Text)
        .expect("the first is gone");
}

/// The Planes that run in no space keep their streams in the Host's, each below its own name: two of
/// them may have a type of the same name, and one removed leaves nothing the other trips on
/// (iteration 6, WP-04). A stream there names its Plane, or is refused.
#[test]
fn two_planes_without_a_space_have_streams_of_one_type() {
    let host = Host::new("no-space");
    let of = |plane: &'static str| {
        let mut own = descriptor();
        own.plane = plane.to_owned();
        own.stream_type = "receipts".to_owned();
        own.task = None;
        (own.batch_typ, own.record_domain, own.ring) = match plane {
            "alpha" => (
                "alpha.receipt.batch.v1",
                "alpha.receipt.v1\n",
                "alpha.attest",
            ),
            _ => ("beta.receipt.batch.v1", "beta.receipt.v1\n", "beta.attest"),
        };
        own.resource_shape = ResourceShape::Plane;
        own
    };
    let streams = host.streams();
    for plane in ["alpha", "beta"] {
        let producer = streams
            .register_producer(Place::Host(plane), of(plane), Text)
            .unwrap_or_else(|refused| panic!("{plane}: {refused}"));
        producer
            .append(&Resource::plane(plane), &plane.to_owned())
            .expect("appended");
        assert!(
            host.root
                .join("spaces")
                .join(PlaneId::HOST.to_string())
                .join(STREAMS)
                .join(plane)
                .join("receipts/1/producer")
                .is_dir(),
            "{plane}: below its own name"
        );
    }
    let refused = streams
        .register_producer(PlaneId::HOST, of("alpha"), Text)
        .expect_err("nobody's");
    assert!(
        refused
            .to_string()
            .contains("without the name of the Plane"),
        "{refused}"
    );
}

/// Every Plane of a Host opens an engine of its own on the one volume (iteration 6, WP-04). Engines
/// opened together register at the same moment, each writes its own streams while the others write
/// theirs, a record one ships is taken by the consumer another registered in the same space, and
/// each reads back its own on reopening.
#[test]
fn several_engines_live_on_one_volume_one_for_each_plane() {
    const ENGINES: u8 = 4;
    const RECORDS: usize = 20;
    let space = |n: u8| PlaneId::from_bytes([0x60 + n; 16]);
    let host = Host::new("several-engines");
    let sealer = |streams: &Streams, n: u8| {
        streams
            .register_producer(space(n), descriptor(), Text)
            .expect("the producer of this engine's space")
            .with_signer(Arc::clone(&host.attest))
            .expect("the descriptor's ring")
    };
    // The records of `ledger(1)` in this engine's space, as its batches carry them.
    let sealed_records = |producer: &Producer<Text>| {
        let mut found = Vec::new();
        while let Sealing::Sealed { bytes, .. } = producer.seal(&ledger(1), 100).expect("sealed") {
            found.extend(open_batch(&bytes, &host.attest_keys()).1);
        }
        found
    };
    let gate = std::sync::Barrier::new(usize::from(ENGINES));
    std::thread::scope(|scope| {
        for n in 0..ENGINES {
            let (host, gate, sealer) = (&host, &gate, &sealer);
            scope.spawn(move || {
                let streams = host.streams();
                gate.wait();
                let producer = sealer(&streams, n);
                streams
                    .register_consumer(space((n + 1) % ENGINES), descriptor(), Text)
                    .expect("the consumer in another engine's space");
                for at in 0..RECORDS {
                    producer
                        .append(&ledger(1), &format!("{n}/{at}"))
                        .expect("appended");
                }
            });
        }
    });
    for n in 0..ENGINES {
        let expected: Vec<Vec<u8>> = (0..RECORDS)
            .map(|at| format!("{n}/{at}").into_bytes())
            .collect();
        assert_eq!(sealed_records(&sealer(&host.streams(), n)), expected);
    }

    // What one engine's producer seals, another engine's consumer of the same space takes.
    let member = Host::new("several-engines-member");
    let (producer, _, batches) = shipped(&member, 3, 100);
    let consumer = member
        .streams()
        .register_consumer(SPACE, descriptor(), Text)
        .expect("the consumer beside the producer");
    let (answer, forked) = ingest(
        &consumer,
        &member,
        &ship_of(&member, batches.first().expect("a batch")),
    )
    .expect("taken");
    assert!(forked.is_none(), "{forked:?}");
    assert_eq!(answer.acked, 3);
    producer
        .append(&ledger(1), &"after".to_owned())
        .expect("the producer goes on");
}

/// What a Plane opens of its streams (iteration 6, WP-04): it seals under the key set of its own
/// space alone, whatever Planes of its kind run beside it; under none when its configuration turns
/// that set off, or for another Plane's stream; and is refused when it names one it did not declare.
/// Without a space its streams live in the Host's.
#[test]
fn a_plane_opens_its_streams_under_its_own_key_set() {
    use super::open::PlaneStreams;
    use permguard_host::composition::{Backend, DATA_ATTEST as DATA_SET, Opening, StreamOpening};
    use permguard_host::keys::ring::testing::{DATA_SPACE, spaces};
    use permguard_host::spaces::Space;

    struct Silent;
    impl permguard_host::streams::Retention for Silent {
        fn seconds(&self, _: TaskType, _: &str, _: &HostId) -> Option<u64> {
            None
        }
        fn receives(&self, _: TaskType, _: &str) -> bool {
            false
        }
    }

    let host = Host::new("opened");
    let first = spaces()
        .into_iter()
        .find(|space| space.plane_id() == DATA_SPACE)
        .expect("a Data Plane's space");
    let second = Space::new(
        PlaneId::from_bytes([0x02; 16]),
        permguard_core::identifier::PermguardId::parse(
            "permguard://cluster.local/global/local-region/platform/data-plane/second",
        )
        .expect("an identifier"),
    )
    .expect("a second Data Plane's space");
    let beside = host.ring(permguard_host_core::rings::in_space(
        second.plane_id(),
        DATA_ATTEST,
    ));
    let config = permguard_core::Config::default();
    let retention: Arc<dyn permguard_host::streams::Retention> = Arc::new(Silent);
    let opened =
        |plane: &'static str, space: Option<&Space>, rings: &[(RingId, Option<Arc<Ring>>)]| {
            PlaneStreams::open(&Opening {
                plane,
                config: &config,
                space,
                backend: Backend::Volume(&host.volume),
                streams: Some(StreamOpening {
                    identity: &host.identity,
                    operations: &host.operations,
                    time: &host.time,
                    retention: &retention,
                    rings,
                    planes: &["data"],
                }),
            })
            .expect("opened")
            .expect("a Host with its operations ring")
            .producer(descriptor(), Text)
            .map(|producer| producer.expect("on a volume"))
        };
    for (space, ring) in [(&first, &host.attest), (&second, &beside)] {
        let producer = opened("data", Some(space), &[(DATA_SET, Some(Arc::clone(ring)))])
            .expect("under its own key set");
        producer
            .append(&ledger(1), &"a".to_owned())
            .expect("appended");
        let (_, _, _, bytes) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
        open_batch(&bytes, &ring.statement().expect("a statement").keys);
        assert!(
            host.root
                .join("spaces")
                .join(space.plane_id().to_string())
                .join(STREAMS)
                .join("decisions")
                .is_dir(),
            "in its space"
        );
        let twice = opened("data", Some(space), &[(DATA_SET, Some(Arc::clone(ring)))])
            .expect_err("opened again while the first is held");
        assert!(
            format!("{twice:#}").contains("is registered twice"),
            "{twice:#}"
        );
    }
    let refused = opened("data", Some(&first), &[]).expect_err("a key set it did not declare");
    assert!(format!("{refused:#}").contains(DATA_ATTEST), "{refused:#}");
    for (plane, rings) in [("data", &[(DATA_SET, None)][..]), ("control", &[])] {
        let producer = opened(plane, Some(&first), rings).expect("sealing nothing");
        producer
            .append(&ledger(2), &"a".to_owned())
            .expect("appended");
        assert!(
            producer.seal(&ledger(2), 10).is_err(),
            "{plane} holds no key of the stream"
        );
    }
    opened("data", None, &[(DATA_SET, Some(Arc::clone(&host.attest)))]).expect("in no space");
    assert!(
        host.root
            .join("spaces")
            .join(PlaneId::HOST.to_string())
            .join(STREAMS)
            .join("data/decisions")
            .is_dir(),
        "in the Host's, below its name"
    );
}

/// WP-5.1: the stream key is `(plane, type, resource, producer_host_id)`; a resource of another
/// shape or plane is refused, and paths hold its digest, never its text.
#[test]
fn a_stream_key_names_its_four_parts_and_no_path_holds_caller_text() {
    let key = descriptor()
        .key(&ledger(1), HostId::from_bytes([7; 16]))
        .expect("a key");
    assert_eq!(key.plane, "data");
    assert_eq!(key.stream_type, "decisions");
    assert_eq!(
        key.resource,
        "plane/data/tenant/platform/profile/native/zone/0a0a0a0a-0a0a-0a0a-0a0a-0a0a0a0a0a0a/ledger/01010101-0101-0101-0101-010101010101"
    );
    assert_eq!(key.producer_host_id, HostId::from_bytes([7; 16]));
    assert_eq!(key.resource_component().len(), 64);
    assert!(
        descriptor()
            .key(
                &Resource::zone(
                    "data",
                    permguard_core::identifier::Tenant::Platform,
                    permguard_core::identifier::ZoneId::from_bytes([0x0a; 16])
                ),
                HostId::from_bytes([7; 16])
            )
            .is_err()
    );
    assert!(
        descriptor()
            .key(
                &Resource::ledger(
                    "control",
                    permguard_core::identifier::Tenant::Platform,
                    permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
                    permguard_core::identifier::LedgerId::from_bytes([0x0b; 16])
                ),
                HostId::from_bytes([7; 16])
            )
            .is_err()
    );
    let host = Host::new("key");
    host.producer()
        .append(&ledger(1), &"first".to_owned())
        .expect("appended");
    let dir = host.producer_dir(&ledger(1));
    assert!(dir.join("STATE").is_file());
    assert!(dir.join("RESERVE").is_file());
    assert!(records_dir(&dir).is_dir());
    let mut paths = vec![
        host.root
            .join("spaces")
            .join(SPACE.to_string())
            .join(STREAMS),
    ];
    while let Some(path) = paths.pop() {
        let name = path.to_string_lossy().into_owned();
        assert!(
            !name.contains("01010101-0101-0101-0101-010101010101")
                && !name.contains("0a0a0a0a-0a0a-0a0a-0a0a-0a0a0a0a0a0a"),
            "{name}"
        );
        if path.is_dir() {
            for entry in std::fs::read_dir(&path).expect("a directory") {
                paths.push(entry.expect("an entry").path());
            }
        }
    }
    assert!(
        host.root
            .join("spaces")
            .join(SPACE.to_string())
            .join("streams/decisions/1/DESCRIPTOR")
            .is_file()
    );
}

/// WP-5.1: the first append opens a genesis run, signed under `host.operations` and durable
/// before the record, its sequence from 1; STATE names it.
#[test]
fn a_genesis_run_is_signed_under_host_operations_and_starts_at_one() {
    let host = Host::new("genesis");
    let producer = host.producer();
    let first = producer
        .append(&ledger(1), &"one".to_owned())
        .expect("appended");
    let second = producer
        .append(&ledger(1), &"two".to_owned())
        .expect("appended");
    assert_eq!((first.seq, second.seq), (1, 2));
    assert_eq!(first.run_id, second.run_id);
    assert_eq!(
        first.record_digest,
        record_digest(digest::DECISION_RECORD, b"one")
    );
    let run = producer.open_run(&ledger(1), None).expect("the run");
    assert_eq!(run.run_id, first.run_id);
    assert_eq!(run.predecessor, None);
    assert_eq!(run.fence, None, "a standalone Host's run");
    assert_eq!(run.producer_boot_id, host.identity.boot_id());
    let state = producer.state(&ledger(1)).expect("read").expect("a STATE");
    assert_eq!(state.run_id, run.run_id);
    // Another resource is another physical stream, from 1 again.
    assert_eq!(
        producer
            .append(&ledger(2), &"other".to_owned())
            .expect("appended")
            .seq,
        1
    );
    // The run statement on disk verifies under the ring and names the stream key.
    drop(producer);
    let reopened = host.producer();
    assert_eq!(
        reopened.read(&ledger(1), 1, 10).expect("read").records,
        vec![(1, "one".to_owned()), (2, "two".to_owned())]
    );
    assert_eq!(
        reopened
            .append(&ledger(1), &"three".to_owned())
            .expect("appended")
            .seq,
        3
    );
}

/// WP-5.1, owner decision: a run opened for a stream shipped under a membership carries its fence.
#[test]
fn a_run_shipped_under_a_membership_carries_its_fence() {
    let host = Host::new("fence");
    let fence = Fence {
        membership_id: [3; 16],
        task_id: "decisions".to_owned(),
        epoch: 4,
    };
    let run = host
        .producer()
        .open_run(&ledger(1), Some(fence.clone()))
        .expect("opened");
    assert_eq!(run.fence, Some(fence.clone()));
    let encoded = run.encode().expect("encodes");
    assert_eq!(RunStatement::decode(&encoded).expect("decodes"), run);
    // The fence moves with a rollover: the successor names the epoch it now ships under.
    let next = Fence { epoch: 5, ..fence };
    let successor = host
        .producer()
        .rollover(&ledger(1), Some(next.clone()))
        .expect("rolled over");
    assert_eq!(successor.fence, Some(next));
}

/// BUG-0116: an ended run whose batches went, once a later run is sealed, is a finding offline
/// and is never sealed again; nor is the current run's range whose batches went, its STATE
/// sealed watermark never moving back.
#[test]
fn an_ended_runs_missing_batches_are_found_and_never_sealed_again() {
    let host = Host::new("ended-batches");
    let producer = host.sealer();
    let first = producer.append(&ledger(1), &"a".to_owned()).expect("a");
    producer.append(&ledger(1), &"b".to_owned()).expect("b");
    sealed(producer.seal(&ledger(1), 10).expect("the first run"));
    producer.rollover(&ledger(1), None).expect("rolled over");
    let second = producer.append(&ledger(1), &"c".to_owned()).expect("c");
    sealed(producer.seal(&ledger(1), 10).expect("the second run"));
    let producer_dir = host.producer_dir(&ledger(1));
    let batches_of = |run: &[u8; 16]| {
        std::fs::read_dir(producer_dir.join("batches").join(hex(run)))
            .map(|entries| entries.count())
            .unwrap_or(0)
    };
    std::fs::remove_dir_all(producer_dir.join("batches").join(hex(&first.run_id)))
        .expect("the ended run's batches removed");

    let keys = super::verify::Keys::from_document(
        &host.attest.export_document().expect("the ring exports"),
        DATA_ATTEST,
    )
    .expect("the keys");
    let report =
        super::verify::verify_directory(&producer_dir, &keys, &[descriptor()]).expect("checked");
    assert!(!report.sound(), "{}", report.render());
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.contains(&hex(&first.run_id))
                && finding.contains("the seal passed it")),
        "{}",
        report.render()
    );

    // A fresh handle surveys, and refuses to seal the ended run again.
    producer.append(&ledger(1), &"d".to_owned()).expect("d");
    drop(producer);
    let fresh = host.sealer();
    assert!(matches!(
        fresh.seal(&ledger(1), 10),
        Err(StreamError::Corruption(_))
    ));
    assert_eq!(batches_of(&first.run_id), 0, "not sealed again");
    // And says so where the Host's health reads it, not only in a log (AC2).
    {
        let refused = fresh.refused().expect("read");
        assert!(
            refused
                .iter()
                .any(|refusal| refusal.resource == ledger(1).to_string()
                    && refusal.state.starts_with("corrupt")),
            "{refused:?}"
        );
    }
    // Its pressure is not measured as if it could record: a Plane refuses its records and,
    // when it can record nowhere else, holds its readiness (AC2).
    assert!(matches!(
        fresh.measure_pressure(
            &ledger(1),
            PressureBounds {
                max_bytes: u64::MAX,
                max_age_secs: u64::MAX,
            }
        ),
        Err(StreamError::Corruption(_))
    ));
    // What `host streams runs` reads: the ended run stays sealed through its end, as the later
    // run's batches prove, not read back as never sealed (AC3).
    {
        use permguard_host::api::streams::StreamReads as _;
        let reads = permguard_host::streams::Reads::default()
            .with(Arc::new(fresh) as Arc<dyn permguard_host::streams::Inspect>);
        let frontier = reads
            .frontier("data", "decisions", &ledger(1).to_string())
            .expect("read")
            .expect("served");
        let ended = frontier
            .producer
            .iter()
            .find(|run| run.run == hex(&first.run_id))
            .expect("listed");
        assert_eq!((ended.sealed, ended.last_seq), (2, 2), "{ended:?}");
    }

    // The current run's batches removed: STATE's watermark does not move back.
    let host = Host::new("current-batches");
    let producer = host.sealer();
    let only = producer.append(&ledger(1), &"a".to_owned()).expect("a");
    sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    producer.append(&ledger(1), &"b".to_owned()).expect("b");
    let producer_dir = host.producer_dir(&ledger(1));
    std::fs::remove_dir_all(producer_dir.join("batches").join(hex(&only.run_id))).expect("removed");
    drop(producer);
    assert!(matches!(
        host.sealer().seal(&ledger(1), 10),
        Err(StreamError::Corruption(_))
    ));
    let _ = second;
}

/// A producer writing each journal frame to its own segment, so a test rewrites one frame by
/// rewriting one file; sealing under `data.attest` when `sealing`.
fn one_frame_producer(host: &Host, sealing: bool) -> Producer<Text> {
    let producer = host
        .streams()
        .with_segment_bytes(1)
        .register_producer(SPACE, descriptor(), Text)
        .expect("registered");
    if sealing {
        producer
            .with_signer(Arc::clone(&host.attest))
            .expect("the descriptor's ring")
    } else {
        producer
    }
}

/// Rewrites, in a journal of one frame a segment, each frame `change` answers new bytes for, its
/// checksum recomputed as a holder of the volume can: how many it rewrote.
fn rewrite_frames(records: &Path, mut change: impl FnMut(u16, &[u8]) -> Option<Vec<u8>>) -> usize {
    let mut rewritten = 0;
    for entry in std::fs::read_dir(records).expect("records") {
        let path = entry.expect("entry").path();
        let bytes = std::fs::read(&path).expect("a segment");
        // header (48) | length u32 | kind u16 | claim u64 | payload | checksum (32)
        if bytes.len() < 62 + 32 {
            continue;
        }
        let kind = u16::from_be_bytes([bytes[52], bytes[53]]);
        let claim = u64::from_be_bytes(bytes[54..62].try_into().expect("eight bytes"));
        let Some(payload) = change(kind, &bytes[62..bytes.len() - 32]) else {
            continue;
        };
        let mut segment = bytes[..48].to_vec();
        segment.extend(
            permguard_host_core::storage::journal::encode_frame(kind, claim, &payload)
                .expect("a frame"),
        );
        std::fs::write(&path, segment).expect("rewritten");
        rewritten += 1;
    }
    rewritten
}

/// A record group's payload with `from` replaced by `to` in its one record.
fn altered_group(payload: &[u8], from: &str, to: &str) -> Option<Vec<u8>> {
    let (first, records) = decode_group(payload).ok()?;
    if records.len() != 1 || records[0] != from.as_bytes() {
        return None;
    }
    encode_group(first, [to.as_bytes()]).ok()
}

/// BUG-0116: right after a `dr` restore, its successor still empty, an ended run whose batches
/// went is a finding offline, through what the successor's signed statement says was sealed, and
/// is never sealed again; a record altered in it is found through the same finding, its last
/// record by content, and a successor's statement altered is found under the `host.operations`
/// keys.
#[test]
fn an_ended_runs_batches_removed_while_its_successor_is_empty_are_found_and_never_sealed_again() {
    let host = Host::new("ended-empty-successor");
    let producer = one_frame_producer(&host, true);
    let first = producer.append(&ledger(1), &"a".to_owned()).expect("a");
    producer.append(&ledger(1), &"b".to_owned()).expect("b");
    producer.append(&ledger(1), &"c".to_owned()).expect("c");
    sealed(producer.seal(&ledger(1), 2).expect("the first batch"));
    sealed(producer.seal(&ledger(1), 2).expect("the second batch"));
    drop(producer);
    // The `dr` restore's rollover: the successor names how far its predecessor was sealed.
    let restored = one_frame_producer(&host, false)
        .succeed_restored()
        .expect("restored");
    assert_eq!(restored.rolled.len(), 1);
    let successor = &restored.rolled[0];
    assert_eq!(
        successor.predecessor.map(|end| (end.run_id, end.last_seq)),
        Some((first.run_id, 3))
    );
    assert_eq!(successor.predecessor_sealed_seq, Some(3));

    let producer_dir = host.producer_dir(&ledger(1));
    let keys = super::verify::Keys::from_document(
        &host.attest.export_document().expect("the ring exports"),
        DATA_ATTEST,
    )
    .expect("the keys");
    let run_keys = super::verify::Keys::from_document(
        &host.operations.export_document().expect("the ring exports"),
        permguard_host_core::rings::HOST_OPERATIONS,
    )
    .expect("the run keys")
    .keys;
    let check = |dir: &Path, run_keys: &[permguard_core::keys::Jwk]| {
        super::verify::verify_directory_under(dir, &keys, run_keys, &[descriptor()])
            .expect("checked")
    };
    let copy = |tag: &str| -> PathBuf {
        let to = scratch(tag).join(producer_dir.file_name().expect("a name"));
        copy_tree(&producer_dir, &to);
        to
    };
    let missing = |report: &super::verify::Report| {
        report.findings.iter().any(|finding| {
            finding.contains(&hex(&first.run_id))
                && finding.contains("sealed through 3, and its batches reach 0")
        })
    };
    // As it is, it verifies; under the run keys the statements verify too.
    let sound = check(&copy("empty-successor-sound"), &[]);
    assert!(sound.sound(), "{}", sound.render());
    assert!(
        sound
            .notes
            .iter()
            .any(|note| note.contains("no `host.operations` keys")),
        "{}",
        sound.render()
    );
    let sound = check(&copy("empty-successor-sound-run-keys"), &run_keys);
    assert!(sound.sound(), "{}", sound.render());
    assert!(
        !sound
            .notes
            .iter()
            .any(|note| note.contains("no `host.operations` keys")),
        "{}",
        sound.render()
    );

    // The ended run's batches removed: a finding naming it, the exit-2 path.
    let removed = copy("empty-successor-removed");
    std::fs::remove_dir_all(removed.join("batches").join(hex(&first.run_id))).expect("removed");
    for run_keys in [&[][..], &run_keys[..]] {
        let report = check(&removed, run_keys);
        assert!(!report.sound(), "{}", report.render());
        assert!(missing(&report), "{}", report.render());
    }

    // And a record in the middle of its range altered: the same finding names the run.
    let altered = copy("empty-successor-altered");
    std::fs::remove_dir_all(altered.join("batches").join(hex(&first.run_id))).expect("removed");
    assert_eq!(
        rewrite_frames(&altered.join("records"), |kind, payload| {
            (kind == super::producer::RECORDS)
                .then(|| altered_group(payload, "b", "x"))
                .flatten()
        }),
        1
    );
    let report = check(&altered, &[]);
    assert!(missing(&report), "{}", report.render());
    // Its last record altered: found by content, against the digest the successor names.
    let last = copy("empty-successor-last");
    std::fs::remove_dir_all(last.join("batches").join(hex(&first.run_id))).expect("removed");
    rewrite_frames(&last.join("records"), |kind, payload| {
        (kind == super::producer::RECORDS)
            .then(|| altered_group(payload, "c", "z"))
            .flatten()
    });
    let report = check(&last, &[]);
    assert!(
        report.findings.iter().any(|finding| finding
            .contains("record 3 is not the last one its successor's statement names")),
        "{}",
        report.render()
    );

    // The successor's statement altered by a holder of the volume, who cannot sign it again:
    // under the run keys, a finding naming its frame.
    let forged = copy("empty-successor-forged");
    rewrite_frames(&forged.join("records"), |kind, payload| {
        let statement = (kind == super::producer::RUN_OPEN)
            .then(|| payload_of(payload))
            .and_then(|bytes| RunStatement::decode(&bytes).ok())?;
        statement.predecessor?;
        let mut envelope = payload.to_vec();
        let last = envelope.len() - 1;
        envelope[last] ^= 0x01;
        Some(envelope)
    });
    let report = check(&forged, &run_keys);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.contains("its run statement does not verify")),
        "{}",
        report.render()
    );

    // On the volume, the same removal and alteration: the Host does not seal the range again,
    // says so on health, and keeps the run sealed through 3.
    std::fs::remove_dir_all(producer_dir.join("batches").join(hex(&first.run_id)))
        .expect("removed");
    rewrite_frames(&records_dir(&producer_dir), |kind, payload| {
        (kind == super::producer::RECORDS)
            .then(|| altered_group(payload, "b", "x"))
            .flatten()
    });
    let fresh = one_frame_producer(&host, true);
    assert!(matches!(
        fresh.seal(&ledger(1), 10),
        Err(StreamError::Corruption(_))
    ));
    assert_eq!(
        std::fs::read_dir(producer_dir.join("batches").join(hex(&first.run_id)))
            .map(|entries| entries.count())
            .unwrap_or(0),
        0,
        "not sealed again"
    );
    let refused = fresh.refused().expect("read");
    assert!(
        refused
            .iter()
            .any(|refusal| refusal.resource == ledger(1).to_string()
                && refusal.state.starts_with("corrupt")),
        "{refused:?}"
    );
    // Its pressure fails as corrupt: what holds the Plane's readiness on `/health` (AC2).
    assert!(matches!(
        fresh.measure_pressure(
            &ledger(1),
            PressureBounds {
                max_bytes: u64::MAX,
                max_age_secs: u64::MAX,
            }
        ),
        Err(StreamError::Corruption(_))
    ));
    {
        use permguard_host::api::streams::StreamReads as _;
        let reads = permguard_host::streams::Reads::default()
            .with(Arc::new(fresh) as Arc<dyn permguard_host::streams::Inspect>);
        let frontier = reads
            .frontier("data", "decisions", &ledger(1).to_string())
            .expect("read")
            .expect("served");
        let ended = frontier
            .producer
            .iter()
            .find(|run| run.run == hex(&first.run_id))
            .expect("listed");
        assert_eq!((ended.sealed, ended.last_seq), (3, 3), "{ended:?}");
    }
}

/// BUG-0116: a successor's statement of an earlier release names no sealed watermark of its
/// predecessor. Such a stream still verifies, opens and seals as before; its ended run's batches
/// removed while every later run holds no sealed batch are noted unsealed, as before, and not
/// found.
#[test]
fn a_successor_statement_of_an_earlier_release_verifies_as_before() {
    let host = Host::new("earlier-successor");
    let producer = one_frame_producer(&host, true);
    let first = producer.append(&ledger(1), &"a".to_owned()).expect("a");
    producer.append(&ledger(1), &"b".to_owned()).expect("b");
    sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let successor = producer.rollover(&ledger(1), None).expect("rolled over");
    assert_eq!(successor.predecessor_sealed_seq, Some(2));
    drop(producer);
    // The successor as an earlier release signed it: no `predecessor_sealed_seq`.
    let earlier = RunStatement {
        predecessor_sealed_seq: None,
        ..successor.clone()
    };
    let envelope = earlier.sign(&host.operations).expect("signed");
    let producer_dir = host.producer_dir(&ledger(1));
    assert_eq!(
        rewrite_frames(&records_dir(&producer_dir), |kind, payload| {
            (kind == super::producer::RUN_OPEN
                && RunStatement::decode(&payload_of(payload))
                    .is_ok_and(|statement| statement.run_id == successor.run_id))
            .then(|| envelope.clone())
        }),
        1
    );
    let dir = permguard_host_core::storage::Dir::open(&producer_dir).expect("the stream");
    let mut state = super::state::State::decode(
        &permguard_host_core::storage::write::read_view(
            &dir,
            "STATE",
            permguard_host_core::storage::format::VIEW,
        )
        .expect("read")
        .expect("held"),
    )
    .expect("decodes");
    state.run_statement_digest = super::run::statement_digest(&envelope);
    permguard_host_core::storage::write::replace_view(
        &dir,
        "STATE",
        permguard_host_core::storage::format::VIEW,
        &state.encode().expect("encodes"),
    )
    .expect("written");

    let keys = super::verify::Keys::from_document(
        &host.attest.export_document().expect("the ring exports"),
        DATA_ATTEST,
    )
    .expect("the keys");
    let run_keys = super::verify::Keys::from_document(
        &host.operations.export_document().expect("the ring exports"),
        permguard_host_core::rings::HOST_OPERATIONS,
    )
    .expect("the run keys")
    .keys;
    let check = |dir: &Path| {
        super::verify::verify_directory_under(dir, &keys, &run_keys, &[descriptor()])
            .expect("checked")
    };
    let copy = |tag: &str| -> PathBuf {
        let to = scratch(tag).join(producer_dir.file_name().expect("a name"));
        copy_tree(&producer_dir, &to);
        to
    };
    let report = check(&copy("earlier-sound"));
    assert!(report.sound(), "{}", report.render());
    assert_eq!((report.runs, report.batches, report.records), (2, 1, 2));
    // What it cannot prove, as before: noted unsealed.
    let removed = copy("earlier-removed");
    std::fs::remove_dir_all(removed.join("batches").join(hex(&first.run_id))).expect("removed");
    let report = check(&removed);
    assert!(report.sound(), "{}", report.render());
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("2 record(s) past the last batch, not yet sealed")),
        "{}",
        report.render()
    );

    // It opens, and its successor seals as before.
    let reopened = one_frame_producer(&host, true);
    let next = reopened.append(&ledger(1), &"c".to_owned()).expect("c");
    assert_eq!((next.run_id, next.seq), (successor.run_id, 1));
    let (run, from, through, _) = sealed(reopened.seal(&ledger(1), 10).expect("sealed"));
    assert_eq!((run, from, through), (successor.run_id, 1, 1));
}

/// BUG-0116: a successor's statement naming how far its predecessor was sealed never leaves the
/// producer's volume. What a member ships is the batch and its `data.attest` ring statement, so a
/// coordinator of an earlier release, whose decoder refuses a label it does not know, never meets
/// `predecessor_sealed_seq`: both runs ship and are acknowledged.
#[test]
fn a_successor_naming_its_predecessors_seal_is_never_shipped() {
    let member = Host::new("sealed-successor-member");
    let coordinator = Host::new("sealed-successor-coordinator");
    let consumer = consumer_on(&coordinator);
    let producer = member.sealer();
    let first = producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened");
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    producer.append(&ledger(1), &"b".to_owned()).expect("b");
    sealed(producer.seal(&ledger(1), 10).expect("the first run"));
    let successor = producer
        .rollover(&ledger(1), Some(fence(1)))
        .expect("rolled over");
    assert_eq!(successor.predecessor_sealed_seq, Some(2));
    producer.append(&ledger(1), &"c".to_owned()).expect("c");
    sealed(producer.seal(&ledger(1), 10).expect("the successor"));
    let payload = successor.encode().expect("encodes");

    let subscription = subscribed("decisions", true, 1);
    let resource = ledger(1).to_string();
    assert!(
        producer
            .due(&subscription)
            .expect("due")
            .contains(&resource)
    );
    let mut shipped = Vec::new();
    while let Some(shipment) = producer
        .next(&subscription, &resource, 448 * 1024, u64::MAX)
        .expect("next")
    {
        // The batch and the ring statement, nothing else: no run statement rides along.
        let ship = Ship::decode(&shipment.body).expect("a shipped batch");
        batch::SealedBatch::decode(&ship.batch).expect("a sealed batch");
        permguard_host_core::statement::RingStatement::decode(&ship.statement)
            .expect("a ring statement");
        assert!(
            !shipment
                .body
                .windows(payload.len())
                .any(|window| window == payload.as_slice()),
            "the successor's statement is shipped"
        );
        let (answer, _) = ingest(&consumer, &member, &shipment.body).expect("ingested");
        assert_eq!(answer.outcome, Outcome::Ok);
        shipped.push(shipment.run);
        assert!(
            producer
                .answered(
                    &subscription,
                    &resource,
                    &shipment,
                    &answer.encode().expect("encodes"),
                )
                .expect("answered")
        );
    }
    assert_eq!(shipped, vec![first.run_id, successor.run_id]);
}

/// BUG-0191: a run sealed through its end, then an ended run with no record, then a run with
/// records: the seal moves past the empty run, in the same handle and without a restart.
#[test]
fn the_seal_passes_over_an_ended_run_with_no_record() {
    let host = Host::new("seal-empty-run");
    let producer = host.sealer();
    let first = producer.append(&ledger(1), &"a".to_owned()).expect("a");
    producer
        .rollover(&ledger(1), None)
        .expect("an empty successor");
    let last = producer.rollover(&ledger(1), None).expect("and another");
    producer.append(&ledger(1), &"b".to_owned()).expect("b");
    let (run, from, through, _) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    assert_eq!(
        (run, from, through),
        (first.run_id, 1, 1),
        "the first run first"
    );
    let (run, from, through, _) = sealed(
        producer
            .seal(&ledger(1), 10)
            .expect("the empty run is passed over"),
    );
    assert_eq!((run, from, through), (last.run_id, 1, 1));
    assert!(matches!(
        producer.seal(&ledger(1), 10).expect("nothing left"),
        Sealing::Nothing
    ));
}

/// WP-5.1, owner decisions: a rollover ends the run with a TERMINAL its successor names, the
/// sequence restarting at 1; a successor after a fork names the approved plan.
#[test]
fn a_rollover_names_the_terminal_record_and_a_successor_after_a_fork_names_an_approved_plan() {
    let host = Host::new("rollover");
    let producer = host.producer();
    let first = producer.append(&ledger(1), &"a".to_owned()).expect("a");
    producer.append(&ledger(1), &"b".to_owned()).expect("b");
    let successor = producer.rollover(&ledger(1), None).expect("rolled over");
    assert_eq!(
        successor.predecessor,
        Some(RunEnd {
            run_id: first.run_id,
            last_seq: 2,
            last_record_digest: record_digest(digest::DECISION_RECORD, b"b"),
        })
    );
    assert_eq!(successor.approval, None);
    let next = producer.append(&ledger(1), &"c".to_owned()).expect("c");
    assert_eq!((next.run_id, next.seq), (successor.run_id, 1));
    // An approval without a fork is refused; a fork stops appends and plain rollovers.
    assert!(
        producer
            .succeed_after_fork(&ledger(1), [9; 32], None)
            .is_err()
    );
    producer.report_fork(&ledger(1), 1).expect("reported");
    assert!(matches!(
        producer.append(&ledger(1), &"d".to_owned()),
        Err(StreamError::Forked { at_seq: 1 })
    ));
    let approved = producer
        .succeed_after_fork(&ledger(1), [9; 32], None)
        .expect("approved");
    assert_eq!(approved.approval, Some([9; 32]));
    assert_eq!(
        approved.predecessor.map(|end| (end.run_id, end.last_seq)),
        Some((successor.run_id, 1))
    );
    assert_eq!(
        producer.append(&ledger(1), &"e".to_owned()).expect("e").seq,
        1
    );
    // Everything reads back across a reopen.
    drop(producer);
    let reopened = host.producer();
    assert_eq!(
        reopened.open_run(&ledger(1), None).expect("run").run_id,
        approved.run_id
    );
}

/// WP-5.1: a forked stream opens no run of its own, across a restart too.
#[test]
fn a_forked_stream_opens_no_run_of_its_own() {
    let host = Host::new("forked");
    let producer = host.producer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    producer.report_fork(&ledger(1), 1).expect("reported");
    assert!(matches!(
        producer.rollover(&ledger(1), None),
        Err(StreamError::Forked { at_seq: 1 })
    ));
    drop(producer);
    let reopened = host.producer();
    assert!(matches!(
        reopened.rollover(&ledger(1), None),
        Err(StreamError::Forked { .. })
    ));
    assert!(matches!(
        reopened.append(&ledger(1), &"b".to_owned()),
        Err(StreamError::Forked { .. })
    ));
}

/// WP-7.7 (owner decision of 2026-10-26): a `dr` restore rolls every run of the producer over,
/// each successor naming where its snapshot's run ended and keeping its fence; what the restored
/// producer appends lands in the successor, never in a run a coordinator may hold further.
#[test]
fn a_restored_producer_rolls_every_run_over_and_appends_only_to_successors() {
    let host = Host::new("restored");
    let producer = host.producer();
    let mut ended = Vec::new();
    for n in [1, 2] {
        producer
            .open_run(&ledger(n), Some(fence(1)))
            .expect("opened");
        producer.append(&ledger(n), &"a".to_owned()).expect("a");
        let last = producer.append(&ledger(n), &"b".to_owned()).expect("b");
        ended.push(RunEnd {
            run_id: last.run_id,
            last_seq: 2,
            last_record_digest: last.record_digest,
        });
    }
    // The restore, offline: a producer of its own over the snapshot's streams.
    drop(producer);
    let restored = host.producer().succeed_restored().expect("rolled over");
    assert!(restored.forked.is_empty());
    let mut successors = restored.rolled;
    successors.sort_by_key(|statement| statement.key.resource.clone());
    assert_eq!(successors.len(), 2);
    let mut predecessors: Vec<RunEnd> = successors
        .iter()
        .map(|statement| statement.predecessor.expect("a predecessor"))
        .collect();
    predecessors.sort_by_key(|end| end.run_id);
    ended.sort_by_key(|end| end.run_id);
    assert_eq!(predecessors, ended);
    for successor in &successors {
        assert_eq!(successor.fence, Some(fence(1)), "the run's fence is kept");
        assert_eq!(successor.producer_boot_id, host.identity.boot_id());
        assert_eq!(successor.approval, None);
    }
    // The restarted producer writes in the successors, from sequence 1.
    let restarted = host.producer();
    for n in [1, 2] {
        let next = restarted.append(&ledger(n), &"c".to_owned()).expect("c");
        assert!(
            successors
                .iter()
                .any(|successor| successor.run_id == next.run_id)
        );
        assert_eq!(next.seq, 1);
    }
}

/// BUG-0410: after a `dr` restore from a backup taken while the member shipped, the coordinator
/// holds more of the run the restore ended than the snapshot kept; its answer counts that run as
/// shipped and the successor ships, where it stopped the subscription `ack_ahead`. A run no
/// restore ended is still stopped.
#[test]
fn a_coordinator_ahead_of_a_run_a_restore_ended_lets_the_successor_ship() {
    let host = Host::new("restored-ahead");
    let producer = host.sealer();
    let run = producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened")
        .run_id;
    for n in 0..2 {
        producer
            .append(&ledger(1), &format!("r{n}"))
            .expect("appended");
    }
    let resource = ledger(1).to_string();
    let subscription = subscribed("decisions", true, 1);
    producer.due(&subscription).expect("due");
    let shipment = producer
        .next(&subscription, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    assert_eq!((shipment.first_seq, shipment.last_seq), (1, 2));
    // The backup holds this; the coordinator went on to 5 of the run before the loss.
    drop(producer);
    host.producer().succeed_restored().expect("restored");
    let producer = host.sealer();
    let ahead = Answer::of(Outcome::Ok, 5).encode().expect("encodes");
    assert!(
        producer
            .answered(&subscription, &resource, &shipment, &ahead)
            .expect("answered"),
        "ships on"
    );
    let held = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(held.state, SubscriptionState::Active);
    assert_eq!(held.acked(&run), 2, "the run counts as shipped whole");
    let successor = producer
        .append(&ledger(1), &"after".to_owned())
        .expect("appended")
        .run_id;
    assert_ne!(successor, run);
    producer.due(&subscription).expect("due");
    let next = producer
        .next(&subscription, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("the successor ships");
    assert_eq!(next.run, successor);

    // The successor, which no restore ended: an answer past it is still `ack_ahead`.
    let past = Answer::of(Outcome::Ok, 9).encode().expect("encodes");
    assert!(
        !producer
            .answered(&subscription, &resource, &next, &past)
            .expect("answered")
    );
    assert_eq!(
        producer
            .subscription(&ledger(1), &MEMBERSHIP, "decisions")
            .expect("read")
            .expect("held")
            .state,
        SubscriptionState::Stopped {
            reason: permguard_core::codes::stream::ACK_AHEAD.to_owned()
        }
    );
}

/// WP-7.7: a restore leaves a forked stream to its operator: not rolled over, named, still forked.
#[test]
fn a_restore_leaves_a_forked_stream_forked() {
    let host = Host::new("restored-forked");
    let producer = host.producer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    producer.append(&ledger(2), &"a".to_owned()).expect("a");
    producer.report_fork(&ledger(2), 1).expect("reported");
    drop(producer);
    let restored = host.producer().succeed_restored().expect("restored");
    assert_eq!(restored.rolled.len(), 1);
    assert_eq!(
        restored.forked,
        vec![(ledger(2).to_string(), 1)],
        "the forked stream is named with where it forked"
    );
    assert!(matches!(
        host.producer().append(&ledger(2), &"b".to_owned()),
        Err(StreamError::Forked { at_seq: 1 })
    ));
}

/// WP-5.1, done when: concurrent appenders never share a sequence; every sequence of the run is
/// taken once, and their records read back at the sequence they were answered.
#[test]
fn concurrent_appenders_never_share_a_sequence() {
    let host = Host::new("concurrent");
    let producer = Arc::new(host.producer());
    let threads: Vec<_> = (0..8)
        .map(|thread| {
            let producer = Arc::clone(&producer);
            std::thread::spawn(move || {
                (0..100)
                    .map(|n| {
                        let record = format!("{thread}-{n}");
                        let receipt = producer.append(&ledger(1), &record).expect("appended");
                        (receipt.seq, record)
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut answered: Vec<(u64, String)> = threads
        .into_iter()
        .flat_map(|thread| thread.join().expect("the thread"))
        .collect();
    answered.sort();
    let sequences: Vec<u64> = answered.iter().map(|(seq, _)| *seq).collect();
    assert_eq!(
        sequences,
        (1..=800).collect::<Vec<_>>(),
        "each once, none skipped"
    );
    drop(producer);
    assert_eq!(
        host.producer()
            .read(&ledger(1), 1, 1000)
            .expect("read")
            .records,
        answered,
        "each record at the sequence it was answered"
    );
    // The appends shared flushes: fewer frames than records.
    let frames = permguard_host_core::storage::journal::Journal::open(
        permguard_host_core::storage::Dir::open(&records_dir(&host.producer_dir(&ledger(1))))
            .expect("the records"),
        permguard_host_core::storage::journal::Options::default(),
    )
    .expect("opens")
    .0
    .frames()
    .expect("frames")
    .len();
    assert!(
        frames < 801,
        "{frames} frames for 800 records: no flush was shared"
    );
}

/// WP-5.1: no caller is answered before the flush covering its record: a flush that fails
/// answers an error, the stream stops, and on reopening the record is not there.
#[test]
fn no_append_is_answered_before_the_flush_that_covers_it() {
    let host = Host::new("flush");
    let producer = host.producer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    let records = records_dir(&host.producer_dir(&ledger(1)));
    {
        let _failing = fault::inject_exact(segment(&records), Fault::Fsync);
        assert!(producer.append(&ledger(1), &"b".to_owned()).is_err());
        assert!(
            producer.append(&ledger(1), &"c".to_owned()).is_err(),
            "the stream stopped"
        );
    }
    drop(producer);
    let reopened = host.producer();
    assert_eq!(
        reopened.read(&ledger(1), 1, 10).expect("read").records,
        vec![(1, "a".to_owned())]
    );
    assert_eq!(
        reopened.append(&ledger(1), &"d".to_owned()).expect("d").seq,
        2
    );
}

/// BUG-0430: a stream a failed flush stopped is not measured as if it could record: its
/// pressure is refused, so a Plane refuses its records and holds its readiness.
#[test]
fn a_stopped_stream_has_no_pressure_to_measure() {
    let (host, _wall, _mono) = manual_host("stopped-pressure");
    let (producer, _run) = streaming(&host, 1);
    let bounds = PressureBounds {
        max_bytes: u64::MAX,
        max_age_secs: u64::MAX,
    };
    assert!(producer.measure_pressure(&ledger(1), bounds).is_ok());
    let records = records_dir(&host.producer_dir(&ledger(1)));
    {
        let _failing = fault::inject_exact(segment(&records), Fault::Fsync);
        assert!(producer.append(&ledger(1), &"b".to_owned()).is_err());
    }
    let refused = producer
        .measure_pressure(&ledger(1), bounds)
        .expect_err("a stopped stream");
    assert!(
        refused.to_string().contains("the stream stopped"),
        "{refused}"
    );
}

/// BUG-0430: a write the volume refuses for want of space stops the stream: its appends and its
/// measure are refused, and a retry due while the volume stays full finds no room. Once there is
/// room again the next due retry resumes it in this process, without opening its journal again:
/// the next record takes the sequence and `prev` that follow the last durable one, none of the
/// refused records is written, and a new process reads the same records.
#[test]
fn a_stream_refused_for_want_of_space_resumes_once_there_is_room() {
    let (host, _wall, mono) = manual_host("refused-space");
    let producer = host.sealer();
    let bounds = PressureBounds {
        max_bytes: u64::MAX,
        max_age_secs: u64::MAX,
    };
    let first = producer.append(&ledger(1), &"a".to_owned()).expect("a");
    let dir = host.producer_dir(&ledger(1));
    {
        // The stream's whole directory full: no failure record could be written either.
        let _full = fault::inject(&dir, Fault::DiskFull { remaining_bytes: 0 });
        let refused = producer
            .append(&ledger(1), &"b".to_owned())
            .expect_err("no space");
        assert!(refused.to_string().contains("no space left"), "{refused}");
        let measured = producer
            .measure_pressure(&ledger(1), bounds)
            .expect_err("a stopped stream is not measured");
        assert!(
            measured.to_string().contains("the stream stopped"),
            "{measured}"
        );
        // Due, and still full: the retry finds no room.
        mono.advance(Duration::from_secs(60));
        assert!(producer.measure_pressure(&ledger(1), bounds).is_err());
        mono.advance(Duration::from_secs(60));
        assert!(
            producer.append(&ledger(1), &"c".to_owned()).is_err(),
            "refused, never written"
        );
    }
    assert!(
        !records_dir(&dir).join("FAILED").exists(),
        "the journal kept its handle: nothing to recover"
    );
    mono.advance(Duration::from_secs(60));
    producer
        .measure_pressure(&ledger(1), bounds)
        .expect("resumed by the measure, without a restart");
    let resumed = producer
        .append_with(&ledger(1), |position| {
            assert_eq!(position.run_id, first.run_id);
            assert_eq!(position.seq, 2, "no gap where the refused records were");
            assert_eq!(position.prev, first.record_digest, "the chain goes on");
            Ok(vec![b"d".to_vec()])
        })
        .expect("d");
    assert_eq!((resumed.run_id, resumed.seq), (first.run_id, 2));
    let held = vec![(1, "a".to_owned()), (2, "d".to_owned())];
    assert_eq!(
        producer.read(&ledger(1), 1, 10).expect("read").records,
        held
    );
    drop(producer);
    let reopened = host.sealer();
    assert_eq!(
        reopened.read(&ledger(1), 1, 10).expect("read").records,
        held
    );
    assert_eq!(
        reopened.append(&ledger(1), &"e".to_owned()).expect("e").seq,
        3
    );
}

/// The frames of a stream's journal, read without opening it.
fn frames_of(dir: &Path) -> Vec<permguard_host_core::storage::journal::Frame> {
    permguard_host_core::storage::journal::read_frames(
        &permguard_host_core::storage::Dir::open(&records_dir(dir)).expect("the records"),
    )
    .expect("the frames")
}

/// BUG-0430: a stream whose genesis RUN_OPEN the volume refuses for want of space keeps nothing
/// of it, is refused and unmeasured, which holds a Plane's readiness, and once there is room a
/// due retry lets the next append open the run, in this process, the volume reopening as it was.
#[test]
fn a_genesis_refused_for_want_of_space_opens_its_run_once_there_is_room() {
    let (host, _wall, mono) = manual_host("genesis-refused");
    let producer = host.sealer();
    let bounds = PressureBounds {
        max_bytes: u64::MAX,
        max_age_secs: u64::MAX,
    };
    // The stream's directory and journal exist, and no run yet.
    producer
        .measure_pressure(&ledger(1), bounds)
        .expect("measured");
    let dir = host.producer_dir(&ledger(1));
    {
        let _full = fault::inject(&dir, Fault::DiskFull { remaining_bytes: 0 });
        assert!(producer.append(&ledger(1), &"a".to_owned()).is_err());
        assert!(
            producer
                .measure_pressure(&ledger(1), bounds)
                .expect_err("a stopped stream is not measured")
                .to_string()
                .contains("the stream stopped")
        );
        mono.advance(Duration::from_secs(60));
        assert!(producer.measure_pressure(&ledger(1), bounds).is_err());
        mono.advance(Duration::from_secs(60));
        assert!(producer.append(&ledger(1), &"a".to_owned()).is_err());
    }
    assert!(frames_of(&dir).is_empty(), "nothing of the run stays");
    assert!(!records_dir(&dir).join("FAILED").exists());
    mono.advance(Duration::from_secs(60));
    producer
        .measure_pressure(&ledger(1), bounds)
        .expect("resumed, without a restart");
    let first = producer.append(&ledger(1), &"a".to_owned()).expect("a");
    assert_eq!(first.seq, 1);
    assert_eq!(frames_of(&dir).len(), 2, "one RUN_OPEN, one group");
    drop(producer);
    let reopened = host.sealer();
    assert_eq!(
        reopened.read(&ledger(1), 1, 10).expect("read").records,
        vec![(1, "a".to_owned())]
    );
    let next = reopened.append(&ledger(1), &"b".to_owned()).expect("b");
    assert_eq!((next.run_id, next.seq), (first.run_id, 2));
}

/// BUG-0430: a genesis whose RUN_OPEN is durable and whose STATE the volume refuses keeps that
/// run: it is never opened a second time. The stream is refused and unmeasured until a due retry
/// writes STATE once there is room, in this process; the records then take the run from sequence
/// 1, and the volume reopens without corruption.
#[test]
fn a_genesis_whose_state_is_refused_keeps_its_run_and_writes_state_once_there_is_room() {
    let (host, _wall, mono) = manual_host("genesis-state");
    let producer = host.sealer();
    let bounds = PressureBounds {
        max_bytes: u64::MAX,
        max_age_secs: u64::MAX,
    };
    // The size of a genesis RUN_OPEN frame, from a stream whose resource is as long.
    producer.open_run(&ledger(2), None).expect("a run");
    let run_open = frames_of(&host.producer_dir(&ledger(2)))[0].payload.len() as u64 + 46;
    producer
        .measure_pressure(&ledger(1), bounds)
        .expect("measured");
    let dir = host.producer_dir(&ledger(1));
    let opened = {
        // Room for the RUN_OPEN, and not for STATE.
        let _full = fault::inject(
            &dir,
            Fault::DiskFull {
                remaining_bytes: run_open + 16,
            },
        );
        assert!(producer.open_run(&ledger(1), None).is_err());
        let frames = frames_of(&dir);
        assert_eq!(frames.len(), 1, "the RUN_OPEN is durable");
        assert_eq!(frames[0].kind, super::producer::RUN_OPEN);
        assert!(producer.state(&ledger(1)).expect("read").is_none());
        assert!(producer.measure_pressure(&ledger(1), bounds).is_err());
        mono.advance(Duration::from_secs(60));
        assert!(producer.measure_pressure(&ledger(1), bounds).is_err());
        mono.advance(Duration::from_secs(60));
        assert!(producer.append(&ledger(1), &"a".to_owned()).is_err());
        let held = producer.open_run(&ledger(1), None).expect("the run held");
        assert_eq!(frames_of(&dir).len(), 1, "never opened again");
        assert_eq!(
            frames[0].payload,
            frames_of(&dir)[0].payload,
            "{:?}",
            held.run_id
        );
        frames
    };
    mono.advance(Duration::from_secs(60));
    producer
        .measure_pressure(&ledger(1), bounds)
        .expect("resumed, without a restart");
    let state = producer
        .state(&ledger(1))
        .expect("read")
        .expect("STATE written");
    let first = producer.append(&ledger(1), &"a".to_owned()).expect("a");
    assert_eq!((first.run_id, first.seq), (state.run_id, 1));
    let frames = frames_of(&dir);
    assert_eq!(frames.len(), 2, "one RUN_OPEN, one group");
    assert_eq!(frames[0], opened[0]);
    drop(producer);
    let reopened = host.sealer();
    assert_eq!(
        reopened.read(&ledger(1), 1, 10).expect("read").records,
        vec![(1, "a".to_owned())]
    );
    let next = reopened.append(&ledger(1), &"b".to_owned()).expect("b");
    assert_eq!((next.run_id, next.seq), (first.run_id, 2));
}

/// BUG-0430: a genesis whose STATE the volume refused, the process then restarted with room
/// again: opening writes STATE for the run the segments hold, as after a crash between the two,
/// and the records take that run from sequence 1.
#[test]
fn a_genesis_whose_state_was_refused_reopens_with_its_run() {
    let host = Host::new("genesis-state-restart");
    let producer = host.sealer();
    producer.open_run(&ledger(2), None).expect("a run");
    let run_open = frames_of(&host.producer_dir(&ledger(2)))[0].payload.len() as u64 + 46;
    let dir = host.producer_dir(&ledger(1));
    assert!(producer.state(&ledger(1)).expect("opened").is_none());
    {
        let _full = fault::inject(
            &dir,
            Fault::DiskFull {
                remaining_bytes: run_open + 16,
            },
        );
        assert!(producer.open_run(&ledger(1), None).is_err());
    }
    let frames = frames_of(&dir);
    assert_eq!(frames.len(), 1, "the RUN_OPEN is durable");
    drop(producer);
    let reopened = host.sealer();
    let state = reopened.state(&ledger(1)).expect("read").expect("STATE");
    let first = reopened.append(&ledger(1), &"a".to_owned()).expect("a");
    assert_eq!((first.run_id, first.seq), (state.run_id, 1));
    assert_eq!(frames_of(&dir)[0], frames[0], "the same run");
}

/// BUG-0430: appends racing a volume that fills: every append answered a receipt has its record
/// at that sequence, no refused one is written, and the stream resumed holds one contiguous run
/// of sequences, whatever the interleaving.
#[test]
fn appends_racing_a_full_volume_answer_only_what_is_durable() {
    let (host, _wall, mono) = manual_host("refused-race");
    let producer = Arc::new(host.sealer());
    producer
        .append(&ledger(1), &"first".to_owned())
        .expect("first");
    let dir = host.producer_dir(&ledger(1));
    let answered = {
        let _filling = fault::inject(
            &dir,
            Fault::DiskFull {
                remaining_bytes: 2_000,
            },
        );
        let threads: Vec<_> = (0..4)
            .map(|thread| {
                let producer = Arc::clone(&producer);
                std::thread::spawn(move || {
                    let mut answered = Vec::new();
                    for n in 0..40 {
                        let record = format!("t{thread}-{n}");
                        if let Ok(receipt) = producer.append(&ledger(1), &record) {
                            answered.push((receipt.seq, record));
                        }
                    }
                    answered
                })
            })
            .collect();
        let mut answered: Vec<(u64, String)> = threads
            .into_iter()
            .flat_map(|thread| thread.join().expect("joined"))
            .collect();
        answered.push((1, "first".to_owned()));
        answered.sort();
        answered
    };
    assert!(answered.len() < 161, "the volume filled under the appends");
    // Each advance passes the longest backoff: the first due retry finds room.
    mono.advance(Duration::from_secs(60));
    let resumed = producer
        .append(&ledger(1), &"after".to_owned())
        .expect("resumed by its append, without a restart");
    let held = producer.read(&ledger(1), 1, 1000).expect("read").records;
    let mut expected = answered.clone();
    expected.push((resumed.seq, "after".to_owned()));
    assert_eq!(held, expected, "the answered records, and nothing else");
    let sequences: Vec<u64> = held.iter().map(|(seq, _)| *seq).collect();
    assert_eq!(
        sequences,
        (1..=resumed.seq).collect::<Vec<_>>(),
        "one contiguous run"
    );
}

/// BUG-0430: a stream a failed flush, or a write failed for another reason than want of space,
/// stopped is not retried in this process: not once a refusal's backoff has passed, nor once the
/// fault is gone. A new process opens its journal again, the failed record cut.
#[test]
fn a_stream_stopped_by_another_failure_stays_stopped_until_a_restart() {
    for (tag, fault) in [
        ("stays-fsync", Fault::Fsync),
        ("stays-write", Fault::WriteFails),
    ] {
        let (host, _wall, mono) = manual_host(tag);
        let producer = host.sealer();
        let bounds = PressureBounds {
            max_bytes: u64::MAX,
            max_age_secs: u64::MAX,
        };
        producer.append(&ledger(1), &"a".to_owned()).expect("a");
        let records = records_dir(&host.producer_dir(&ledger(1)));
        {
            let _failing = fault::inject_exact(segment(&records), fault);
            assert!(producer.append(&ledger(1), &"b".to_owned()).is_err());
        }
        mono.advance(Duration::from_secs(3600));
        let refused = producer
            .measure_pressure(&ledger(1), bounds)
            .expect_err("stopped for good");
        assert!(
            refused.to_string().contains("the stream stopped"),
            "{refused}"
        );
        assert!(
            producer.append(&ledger(1), &"c".to_owned()).is_err(),
            "{tag}: refused"
        );
        drop(producer);
        let reopened = host.sealer();
        assert_eq!(
            reopened.read(&ledger(1), 1, 10).expect("read").records,
            vec![(1, "a".to_owned())],
            "{tag}"
        );
        assert_eq!(
            reopened.append(&ledger(1), &"d".to_owned()).expect("d").seq,
            2
        );
    }
}

/// WP-5.1: recovery re-derives the head from the segments, cutting a torn final frame.
#[test]
fn recovery_rederives_the_head_and_truncates_a_torn_tail() {
    let host = Host::new("torn");
    let producer = host.producer();
    for record in ["a", "b", "c"] {
        producer
            .append(&ledger(1), &record.to_owned())
            .expect("appended");
    }
    drop(producer);
    let records = records_dir(&host.producer_dir(&ledger(1)));
    let segment = std::fs::read_dir(&records)
        .expect("records")
        .map(|entry| entry.expect("an entry").path())
        .find(|path| path.extension().is_some_and(|ext| ext == "pgj"))
        .expect("a segment");
    // Half a frame: a length claiming more than is there.
    let mut torn = std::fs::read(&segment).expect("read");
    torn.extend_from_slice(&[0, 0, 0, 40, 0, 2, 1, 2, 3]);
    std::fs::write(&segment, torn).expect("written");
    let reopened = host.producer();
    assert_eq!(
        reopened
            .read(&ledger(1), 1, 10)
            .expect("read")
            .records
            .len(),
        3
    );
    assert_eq!(
        reopened.append(&ledger(1), &"d".to_owned()).expect("d").seq,
        4
    );
}

/// WP-5.1: a STATE naming another stream's run is refused, and nothing is changed.
#[test]
fn a_state_naming_another_stream_is_refused() {
    let host = Host::new("state");
    let producer = host.producer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    producer.append(&ledger(2), &"b".to_owned()).expect("b");
    drop(producer);
    let other = std::fs::read(host.producer_dir(&ledger(2)).join("STATE")).expect("read");
    std::fs::write(host.producer_dir(&ledger(1)).join("STATE"), &other).expect("written");
    assert!(matches!(
        host.producer().append(&ledger(1), &"c".to_owned()),
        Err(StreamError::Corruption(_))
    ));
    assert_eq!(
        std::fs::read(host.producer_dir(&ledger(1)).join("STATE")).expect("read"),
        other,
        "left as it was"
    );
}

/// WP-5.1: RESERVE holds allocated blocks, never a sparse file, kept across a rollover; where
/// the filesystem cannot allocate, it is left empty and the stream keeps closed pressure.
#[test]
fn the_reserve_is_allocated_or_the_stream_closes_under_pressure() {
    let host = Host::new("reserve");
    let producer = host.producer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    let reserve = host.producer_dir(&ledger(1)).join("RESERVE");
    let check = || {
        let len = std::fs::metadata(&reserve).expect("the reserve").len();
        assert!(len == 0 || len >= RESERVE_BYTES, "{len} bytes");
        #[cfg(unix)]
        if len > 0 {
            use std::os::unix::fs::MetadataExt as _;
            let blocks = std::fs::metadata(&reserve).expect("the reserve").blocks();
            assert!(
                blocks * 512 >= RESERVE_BYTES,
                "allocated, not sparse: {blocks} blocks"
            );
        }
    };
    check();
    producer.rollover(&ledger(1), None).expect("rolled over");
    check();
}

/// WP-5.1: a rollover a crash stopped at any step completes with the same signed successor on
/// reopening: before TERMINAL, before RUN_OPEN, and before STATE followed.
#[test]
fn a_rollover_stopped_at_any_step_completes_on_reopening() {
    let host = Host::new("crash");
    let producer = host.producer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    let dir = host.producer_dir(&ledger(1));
    let records = records_dir(&dir);
    // Before TERMINAL: STATE names the successor, the journal refuses the write.
    {
        let _failing = fault::inject_exact(segment(&records), Fault::WriteFails);
        assert!(producer.rollover(&ledger(1), None).is_err());
    }
    drop(producer);
    let pending = std::fs::read(dir.join("STATE")).expect("read");
    let reopened = host.producer();
    let run = reopened.open_run(&ledger(1), None).expect("the successor");
    assert_eq!(run.predecessor.map(|end| end.last_seq), Some(1));
    let state = reopened.state(&ledger(1)).expect("read").expect("a STATE");
    assert_eq!((state.run_id, state.pending_successor), (run.run_id, None));
    // Before STATE followed: the successor opened, STATE still names the old run.
    drop(reopened);
    std::fs::write(dir.join("STATE"), &pending).expect("written");
    let reopened = host.producer();
    assert_eq!(
        reopened.open_run(&ledger(1), None).expect("the run").run_id,
        run.run_id
    );
    assert_eq!(
        reopened.append(&ledger(1), &"b".to_owned()).expect("b"),
        Receipt {
            run_id: run.run_id,
            seq: 1,
            record_digest: record_digest(digest::DECISION_RECORD, b"b"),
        }
    );
    // Before RUN_OPEN: TERMINAL written, then the disk full.
    let end_frame = RunEnd {
        run_id: run.run_id,
        last_seq: 1,
        last_record_digest: record_digest(digest::DECISION_RECORD, b"b"),
    }
    .encode()
    .expect("encodes")
    .len()
        + 46;
    {
        let _full = fault::inject_exact(
            segment(&records),
            Fault::DiskFull {
                remaining_bytes: end_frame as u64,
            },
        );
        assert!(reopened.rollover(&ledger(1), None).is_err());
    }
    drop(reopened);
    let reopened = host.producer();
    let third = reopened.open_run(&ledger(1), None).expect("the successor");
    assert_eq!(
        third.predecessor.map(|end| (end.run_id, end.last_seq)),
        Some((run.run_id, 1))
    );
    assert_eq!(
        reopened.append(&ledger(1), &"c".to_owned()).expect("c").seq,
        1
    );
}

/// WP-5.1: a Plane appends through its typed producer and reads through its typed consumer;
/// the consumer keeps a producer run's records contiguous and refuses a gap.
#[test]
fn a_producer_appends_and_a_consumer_reads_back_through_typed_handles() {
    let host = Host::new("handles");
    let streams = host.streams();
    let producer = streams
        .register_producer(SPACE, descriptor(), Text)
        .expect("the producer");
    let consumer = streams
        .register_consumer(SPACE, descriptor(), Text)
        .expect("the consumer");
    let receipt = producer.append(&ledger(1), &"a".to_owned()).expect("a");
    let remote = HostId::from_bytes([5; 16]);
    assert_eq!(
        consumer
            .admit(
                &ledger(1),
                remote,
                receipt.run_id,
                1,
                &[b"a".to_vec(), b"b".to_vec()]
            )
            .expect("admitted"),
        2
    );
    assert!(
        consumer
            .admit(&ledger(1), remote, receipt.run_id, 4, &[b"d".to_vec()])
            .is_err(),
        "a gap"
    );
    assert!(
        consumer
            .admit(&ledger(1), remote, receipt.run_id, 3, &[vec![0xff]])
            .is_err(),
        "not a record of the codec"
    );
    assert_eq!(
        consumer
            .read(&ledger(1), remote, receipt.run_id, 2, 10)
            .expect("read")
            .records,
        vec![(2, "b".to_owned())]
    );
}

/// WP-5.1, after the review: a run stays verifiable after the `host.operations` key that signed
/// it rotated out and was destroyed: the producer checks its own segments against every key the
/// ring ever published.
#[test]
fn a_stream_opens_after_the_key_of_its_first_run_is_gone() {
    let wall = Arc::new(permguard_host::time::ManualClock::at(
        i64::try_from(permguard_core::time::unix_now()).expect("in range"),
    ));
    let mono = Arc::new(permguard_host::time::ManualMonotonic::default());
    let time = Arc::new(TimeGuard::new(
        wall.clone(),
        mono.clone(),
        Duration::from_secs(30),
    ));
    let host = Host::on(
        "rotated",
        time,
        Policy {
            publish_ahead: Duration::from_secs(10),
            rotate_every: Duration::from_secs(20),
            retain: Duration::from_secs(30),
        },
    );
    let first = permguard_core::keys::Sign::active_key_id(host.operations.as_ref()).expect("a key");
    host.producer()
        .append(&ledger(1), &"a".to_owned())
        .expect("a");
    let published = |host: &Host| {
        host.operations
            .statement()
            .expect("a statement")
            .keys
            .iter()
            .any(|jwk| jwk.kid == first.as_str())
    };
    for _ in 0..40 {
        if !published(&host) {
            break;
        }
        wall.jump(15);
        mono.advance(Duration::from_secs(15));
        permguard_core::KeyManager::maintain(host.operations.as_ref()).expect("maintained");
    }
    assert!(!published(&host), "the first key left the published set");
    let reopened = host.producer();
    assert_eq!(
        reopened.append(&ledger(1), &"b".to_owned()).expect("b").seq,
        2
    );
}

/// WP-5.1, after the review: appends and rollovers interleaved: every append is answered with
/// the run its record was written in, no two share `(run, seq)`, each run's sequences run from 1
/// without a gap, and the stream never stops.
#[test]
fn appends_interleaved_with_rollovers_are_each_answered_in_their_run() {
    let host = Host::new("interleaved");
    let producer = Arc::new(host.producer());
    producer
        .append(&ledger(1), &"first".to_owned())
        .expect("first");
    let appenders: Vec<_> = (0..4)
        .map(|thread| {
            let producer = Arc::clone(&producer);
            std::thread::spawn(move || {
                (0..150)
                    .map(|n| {
                        producer
                            .append(&ledger(1), &format!("{thread}-{n}"))
                            .expect("answered")
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let rolling = {
        let producer = Arc::clone(&producer);
        std::thread::spawn(move || {
            for _ in 0..20 {
                producer.rollover(&ledger(1), None).expect("rolled over");
                std::thread::yield_now();
            }
        })
    };
    rolling.join().expect("the rollovers");
    let mut by_run: std::collections::BTreeMap<[u8; 16], Vec<u64>> = Default::default();
    for appender in appenders {
        for receipt in appender.join().expect("an appender") {
            by_run.entry(receipt.run_id).or_default().push(receipt.seq);
        }
    }
    assert_eq!(by_run.values().map(Vec::len).sum::<usize>(), 600);
    for sequences in by_run.values_mut() {
        sequences.sort_unstable();
        let first = sequences[0];
        assert!(
            first == 1 || first == 2,
            "a run starts at 1, or after `first`"
        );
        assert!(
            sequences.windows(2).all(|pair| pair[1] == pair[0] + 1),
            "no gap and no repeat inside a run"
        );
    }
    producer
        .append(&ledger(1), &"last".to_owned())
        .expect("the stream did not stop");
    drop(producer);
    host.producer()
        .append(&ledger(1), &"reopened".to_owned())
        .expect("the segments reopen");
}

/// WP-5.1, after the review: a reserve that cannot be allocated again after the successor opened
/// leaves the stream writing in the successor, in memory as on disk.
#[test]
fn a_rollover_whose_reserve_fails_after_the_successor_opened_writes_in_the_successor() {
    let host = Host::new("reserve-fails");
    let producer = host.producer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    let reserve = host.producer_dir(&ledger(1)).join("RESERVE");
    std::fs::remove_file(&reserve).expect("removed");
    std::fs::create_dir(&reserve).expect("a directory where the reserve was");
    let successor = producer.rollover(&ledger(1), None).expect("rolled over");
    let next = producer.append(&ledger(1), &"b".to_owned()).expect("b");
    assert_eq!((next.run_id, next.seq), (successor.run_id, 1));
    drop(producer);
    std::fs::remove_dir(&reserve).expect("the directory removed");
    let reopened = host.producer();
    assert_eq!(
        reopened.read(&ledger(1), 1, 10).expect("read").records,
        vec![(1, "b".to_owned())]
    );
}

/// WP-5.1, after the review: a stream whose last run ended without naming a successor (its STATE
/// lost mid-rollover) opens no further record after its TERMINAL.
#[test]
fn a_stream_whose_last_run_ended_without_a_successor_is_refused() {
    let host = Host::new("ended");
    let producer = host.producer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    let dir = host.producer_dir(&ledger(1));
    let end_frame = RunEnd {
        run_id: producer.open_run(&ledger(1), None).expect("the run").run_id,
        last_seq: 1,
        last_record_digest: record_digest(digest::DECISION_RECORD, b"a"),
    }
    .encode()
    .expect("encodes")
    .len()
        + 46;
    {
        let _full = fault::inject_exact(
            segment(&records_dir(&dir)),
            Fault::DiskFull {
                remaining_bytes: end_frame as u64,
            },
        );
        assert!(producer.rollover(&ledger(1), None).is_err());
    }
    drop(producer);
    std::fs::remove_file(dir.join("STATE")).expect("STATE lost");
    assert!(matches!(
        host.producer().append(&ledger(1), &"b".to_owned()),
        Err(StreamError::Corruption(_))
    ));
}

/// A codec whose records are trimmed text: a record with spaces around it is not canonical.
struct Trimmed;

impl RecordCodec for Trimmed {
    type Record = String;

    fn encode(&self, record: &String) -> Result<Vec<u8>, String> {
        Ok(record.trim().as_bytes().to_vec())
    }

    fn decode(&self, bytes: &[u8]) -> Result<String, String> {
        Ok(String::from_utf8(bytes.to_vec())
            .map_err(|error| error.to_string())?
            .trim()
            .to_owned())
    }
}

/// WP-5.1, after the review: bytes appended through the untyped path are taken only in their
/// canonical encoding.
#[test]
fn a_record_is_taken_only_in_its_canonical_encoding() {
    let host = Host::new("canonical");
    let producer = host
        .streams()
        .register_producer(SPACE, descriptor(), Trimmed)
        .expect("registered");
    assert!(matches!(
        producer.append_bytes(&ledger(1), b" a ".to_vec()),
        Err(StreamError::Invalid(_))
    ));
    assert_eq!(
        producer
            .append_bytes(&ledger(1), b"a".to_vec())
            .expect("a")
            .seq,
        1
    );
}

/// WP-6.1: a record built by `append_with` is handed the position it takes, under concurrent
/// appenders, across a reopening and across a rollover; a build that fails or a record the codec
/// refuses takes no sequence.
#[test]
fn append_with_builds_each_record_at_the_engines_position() {
    let host = Host::new("append-with");
    let producer = Arc::new(host.producer());
    // Each record names its sequence and the digest it says precedes it; two per append.
    let named = |position: Position| {
        Ok(vec![
            format!("{}|{}", position.seq, hex(&position.prev)).into_bytes(),
            format!("{}|next", position.seq + 1).into_bytes(),
        ])
    };
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let producer = Arc::clone(&producer);
            std::thread::spawn(move || {
                for _ in 0..25 {
                    producer.append_with(&ledger(1), named).expect("appended");
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("the thread");
    }
    let records = producer.read(&ledger(1), 1, 1000).expect("read").records;
    assert_eq!(records.len(), 200);
    let mut prev = [0u8; 32];
    for (seq, record) in &records {
        let (named_seq, named_prev) = record.split_once('|').expect("a named record");
        assert_eq!(named_seq, seq.to_string(), "the sequence it was handed");
        if named_prev != "next" {
            assert_eq!(named_prev, hex(&prev), "the digest of the record before it");
        }
        prev = record_digest(digest::DECISION_RECORD, record.as_bytes());
    }
    // A failing build and a record the codec refuses take nothing.
    assert!(
        producer
            .append_with(&ledger(1), |_| Err("refused".to_owned()))
            .is_err()
    );
    assert!(
        producer
            .append_with(&ledger(1), |_| Ok(Vec::new()))
            .is_err()
    );
    assert!(
        producer
            .append_with(&ledger(1), |_| Ok(vec![vec![0xff]]))
            .is_err(),
        "not text"
    );
    drop(producer);
    // Reopened, the next record is handed the digest of the last one on disk.
    let reopened = host.producer();
    let run = reopened
        .state(&ledger(1))
        .expect("state")
        .expect("a run")
        .run_id;
    let mut seen = None;
    let receipt = reopened
        .append_with(&ledger(1), |position| {
            seen = Some(position);
            Ok(vec![b"after".to_vec()])
        })
        .expect("appended");
    assert_eq!(
        seen,
        Some(Position {
            run_id: run,
            seq: 201,
            prev,
        })
    );
    assert_eq!((receipt.run_id, receipt.seq), (run, 201));
    // A successor run starts from sequence 1 and the zero digest.
    let successor = reopened.rollover(&ledger(1), None).expect("rolled over");
    reopened
        .append_with(&ledger(1), |position| {
            seen = Some(position);
            Ok(vec![b"first".to_vec()])
        })
        .expect("appended");
    assert_eq!(
        seen,
        Some(Position {
            run_id: successor.run_id,
            seq: 1,
            prev: [0; 32],
        })
    );
}

/// WP-5.1, after the review: when a flush fails with several appenders waiting, none of them is
/// answered as durable, and none of their records is there after reopening.
#[test]
fn a_failed_group_flush_answers_every_waiting_appender_with_an_error() {
    let host = Host::new("group-fails");
    let producer = Arc::new(host.producer());
    producer.open_run(&ledger(1), None).expect("the run");
    let records = records_dir(&host.producer_dir(&ledger(1)));
    let outcomes = {
        let _failing = fault::inject_exact(segment(&records), Fault::Fsync);
        let threads: Vec<_> = (0..6)
            .map(|n| {
                let producer = Arc::clone(&producer);
                std::thread::spawn(move || producer.append(&ledger(1), &format!("r{n}")).is_ok())
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().expect("a thread"))
            .collect::<Vec<_>>()
    };
    assert!(outcomes.iter().all(|ok| !ok), "{outcomes:?}");
    drop(producer);
    assert!(
        host.producer()
            .read(&ledger(1), 1, 10)
            .expect("read")
            .records
            .is_empty()
    );
}

/// WP-5.1: a journal holding another stream's runs is refused, even without a STATE to compare.
#[test]
fn a_journal_holding_another_streams_run_is_refused() {
    let host = Host::new("foreign");
    let producer = host.producer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    producer.append(&ledger(2), &"b".to_owned()).expect("b");
    drop(producer);
    let mine = host.producer_dir(&ledger(1));
    let theirs = host.producer_dir(&ledger(2));
    std::fs::remove_dir_all(records_dir(&mine)).expect("removed");
    std::fs::remove_file(mine.join("STATE")).expect("removed");
    std::fs::create_dir(records_dir(&mine)).expect("created");
    for entry in std::fs::read_dir(records_dir(&theirs)).expect("theirs") {
        let path = entry.expect("an entry").path();
        std::fs::copy(
            &path,
            records_dir(&mine).join(path.file_name().expect("a name")),
        )
        .expect("copied");
    }
    assert!(matches!(
        host.producer().append(&ledger(1), &"c".to_owned()),
        Err(StreamError::Corruption(_))
    ));
}

/// WP-5.1: a run that does not name the end of the run before it is refused at open.
#[test]
fn a_run_not_succeeding_the_one_before_is_refused() {
    use permguard_host_core::storage::journal::{Journal, Options};

    let host = Host::new("unlinked");
    let producer = host.producer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    producer.rollover(&ledger(1), None).expect("rolled over");
    drop(producer);
    let dir = host.producer_dir(&ledger(1));
    let opened = |records: &Path| {
        Journal::open(
            permguard_host_core::storage::Dir::open(records).expect("the records"),
            Options {
                claim: host.volume.generation(),
                ..Options::default()
            },
        )
        .expect("opens")
        .0
    };
    let frames = opened(&records_dir(&dir)).frames().expect("frames");
    let runs: Vec<Vec<u8>> = frames
        .iter()
        .filter(|frame| frame.kind == super::producer::RUN_OPEN)
        .map(|frame| frame.payload.clone())
        .collect();
    assert_eq!(runs.len(), 2);
    let genesis = RunStatement::decode(payload_of(&runs[0]).as_slice()).expect("the genesis");
    // The genesis ended with no record, while its successor names an end at sequence 1.
    std::fs::remove_dir_all(records_dir(&dir)).expect("removed");
    std::fs::remove_file(dir.join("STATE")).expect("removed");
    std::fs::create_dir(records_dir(&dir)).expect("created");
    let mut journal = opened(&records_dir(&dir));
    journal
        .append(super::producer::RUN_OPEN, &runs[0])
        .expect("written");
    journal
        .append(
            super::producer::TERMINAL,
            &RunEnd {
                run_id: genesis.run_id,
                last_seq: 0,
                last_record_digest: [0; 32],
            }
            .encode()
            .expect("encodes"),
        )
        .expect("written");
    journal
        .append(super::producer::RUN_OPEN, &runs[1])
        .expect("written");
    drop(journal);
    assert!(matches!(
        host.producer().append(&ledger(1), &"b".to_owned()),
        Err(StreamError::Corruption(_))
    ));
}

/// The payload of a COSE_Sign1 envelope, unverified: what a test reads a statement from.
fn payload_of(envelope: &[u8]) -> Vec<u8> {
    permguard_objects::cose::Sign1::decode(envelope)
        .expect("a COSE_Sign1")
        .payload_unverified()
        .to_vec()
}

/// A Host on a manual clock whose rings rotate every 20 seconds, and the hands of that clock.
fn manual_host(
    tag: &str,
) -> (
    Host,
    Arc<permguard_host::time::ManualClock>,
    Arc<permguard_host::time::ManualMonotonic>,
) {
    let wall = Arc::new(permguard_host::time::ManualClock::at(
        i64::try_from(permguard_core::time::unix_now()).expect("in range"),
    ));
    let mono = Arc::new(permguard_host::time::ManualMonotonic::default());
    let time = Arc::new(TimeGuard::new(
        wall.clone(),
        mono.clone(),
        Duration::from_secs(30),
    ));
    let host = Host::on(
        tag,
        time,
        Policy {
            publish_ahead: Duration::from_secs(10),
            rotate_every: Duration::from_secs(20),
            retain: Duration::from_secs(600),
        },
    );
    (host, wall, mono)
}

/// Moves the clock until `data.attest` activates another key: answers it.
fn rotate_attest(
    host: &Host,
    wall: &permguard_host::time::ManualClock,
    mono: &permguard_host::time::ManualMonotonic,
) -> String {
    use permguard_core::keys::Sign as _;
    let before = host.attest.active_key_id().expect("a key");
    for _ in 0..20 {
        wall.jump(5);
        mono.advance(Duration::from_secs(5));
        permguard_core::KeyManager::maintain(host.attest.as_ref()).expect("maintained");
        permguard_core::KeyManager::maintain(host.operations.as_ref()).expect("maintained");
        let now = host.attest.active_key_id().expect("a key");
        if now != before {
            return now.as_str().to_owned();
        }
    }
    panic!("the ring did not rotate");
}

fn sealed(sealing: Sealing) -> ([u8; 16], u64, u64, Vec<u8>) {
    match sealing {
        Sealing::Sealed {
            run,
            first,
            last,
            bytes,
        } => (run, first, last, bytes),
        other => panic!("not sealed: {other:?}"),
    }
}

/// Verifies `bytes` as a batch of the tests' descriptor under `keys`.
fn open_batch(bytes: &[u8], keys: &[permguard_core::keys::Jwk]) -> (batch::Envelope, Vec<Vec<u8>>) {
    batch::SealedBatch::decode(bytes)
        .expect("a canonical batch")
        .verify(keys, protected::DECISION_BATCH, digest::DECISION_RECORD)
        .expect("the batch verifies")
}

/// WP-5.2, F-01: a run's first batch chains to the genesis head, every later batch to the head
/// of the batch before it; a successor run starts again from genesis; a stream with nothing
/// unsealed seals nothing.
#[test]
fn a_batch_chains_to_the_one_before_and_a_run_starts_from_genesis() {
    let host = Host::new("chain");
    let producer = host.sealer();
    assert_eq!(
        producer.seal(&ledger(1), 10).expect("sealed"),
        Sealing::Nothing
    );
    for n in 0..5 {
        producer
            .append(&ledger(1), &format!("r{n}"))
            .expect("appended");
    }
    let keys = host.attest_keys();
    let mut previous = batch::GENESIS_HEAD.to_owned();
    let mut ranges = Vec::new();
    while let Sealing::Sealed {
        first, last, bytes, ..
    } = producer.seal(&ledger(1), 2).expect("sealed")
    {
        let (envelope, _) = open_batch(&bytes, &keys);
        assert_eq!(envelope.previous_head, previous);
        previous = envelope.head.clone();
        ranges.push((first, last));
    }
    assert_eq!(ranges, vec![(1, 2), (3, 4), (5, 5)]);
    assert_eq!(
        producer
            .state(&ledger(1))
            .expect("state")
            .expect("held")
            .signed_seq,
        5
    );
    producer.rollover(&ledger(1), None).expect("rolled over");
    producer
        .append(&ledger(1), &"s".to_owned())
        .expect("appended");
    let (run, first, last, bytes) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let (envelope, _) = open_batch(&bytes, &keys);
    assert_eq!((first, last), (1, 1));
    assert_eq!(envelope.previous_head, batch::GENESIS_HEAD);
    assert_eq!(envelope.run, hex(&run));
    assert_eq!(
        producer
            .state(&ledger(1))
            .expect("state")
            .expect("held")
            .run_id,
        run
    );
}

/// WP-5.2, F-01: the oldest run is sealed first: records a rollover left unsealed are sealed in
/// their own run before the successor's.
#[test]
fn an_ended_runs_unsealed_records_are_sealed_before_its_successors() {
    let host = Host::new("ended");
    let producer = host.sealer();
    let first_run = producer
        .append(&ledger(1), &"a".to_owned())
        .expect("a")
        .run_id;
    producer.rollover(&ledger(1), None).expect("rolled over");
    let second_run = producer
        .append(&ledger(1), &"b".to_owned())
        .expect("b")
        .run_id;
    let (run, ..) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    assert_eq!(run, first_run);
    let (run, ..) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    assert_eq!(run, second_run);
    assert_eq!(
        producer.seal(&ledger(1), 10).expect("sealed"),
        Sealing::Nothing
    );
}

/// WP-5.2: the envelope names the stream key, the run, its fence, the range, the count, the
/// commitments, the batch id, the time and the epoch of the ring that signed it; the batch is
/// bounded by the descriptor's `max_batch_records`.
#[test]
fn a_sealed_batch_names_its_stream_run_range_and_commitments() {
    let host = Host::new("envelope");
    let producer = host.sealer();
    let fence = Fence {
        membership_id: [7; 16],
        task_id: "decisions".to_owned(),
        epoch: 3,
    };
    producer.open_run(&ledger(2), Some(fence)).expect("opened");
    for n in 0..150 {
        producer
            .append(&ledger(2), &format!("r{n}"))
            .expect("appended");
    }
    let (run, first, last, bytes) = sealed(producer.seal(&ledger(2), 1000).expect("sealed"));
    assert_eq!((first, last), (1, 100), "bounded by max_batch_records");
    let (envelope, records) = open_batch(&bytes, &host.attest_keys());
    let key = descriptor()
        .key(&ledger(2), host.identity.host_id())
        .expect("a key");
    assert_eq!(envelope.stream_key, batch::KeyView::of(&key));
    assert_eq!(
        envelope.stream_key.producer_host_id,
        host.identity.host_id()
    );
    assert_eq!(envelope.descriptor_version, 1);
    assert_eq!(envelope.run, hex(&run));
    assert_eq!(
        envelope.membership_id.as_deref(),
        Some(Uuid::from_bytes([7; 16]).to_string().as_str())
    );
    assert_eq!(envelope.epoch, Some(3));
    assert_eq!(
        (envelope.first_seq, envelope.last_seq, envelope.count),
        (1, 100, 100)
    );
    assert_eq!(envelope.batch_id, format!("{}-1", hex(&run)));
    assert_eq!(envelope.key_set_epoch, host.attest.epoch());
    assert_eq!(
        envelope.head,
        batch::digest_string(digest::DECISION_RECORD, b"r99")
    );
    let digests: Vec<String> = records
        .iter()
        .map(|record| batch::digest_string(digest::DECISION_RECORD, record))
        .collect();
    assert_eq!(
        Some(envelope.merkle_root.clone()),
        crate::merkle::root(&digests)
    );
    assert!(
        permguard_core::time::from_rfc3339(&envelope.created_at).is_some(),
        "created_at is RFC 3339: {}",
        envelope.created_at
    );
    // Unfenced, the envelope names no membership.
    producer.append(&ledger(3), &"x".to_owned()).expect("x");
    let (.., bytes) = sealed(producer.seal(&ledger(3), 10).expect("sealed"));
    let (envelope, _) = open_batch(&bytes, &host.attest_keys());
    assert_eq!((envelope.membership_id, envelope.epoch), (None, None));
    assert!(
        !String::from_utf8(bytes)
            .expect("JSON")
            .contains("membership_id")
    );
}

/// WP-5.2: a batch verifies under the ring's published keys and carries every record's exact
/// bytes; another `typ` or record domain does not verify; a producer handed another ring than
/// its descriptor's, or none, seals nothing.
#[test]
fn a_sealed_batch_verifies_and_carries_the_exact_record_bytes() {
    let host = Host::new("exact");
    let producer = host.sealer();
    let texts = ["alpha", "", "gamma \u{1F600}"];
    for text in texts {
        producer
            .append(&ledger(1), &text.to_owned())
            .expect("appended");
    }
    let (.., bytes) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let (_, records) = open_batch(&bytes, &host.attest_keys());
    assert_eq!(
        records,
        texts
            .iter()
            .map(|text| text.as_bytes().to_vec())
            .collect::<Vec<_>>()
    );
    let batch = batch::SealedBatch::decode(&bytes).expect("decodes");
    assert_eq!(batch.encode().expect("encodes"), bytes, "canonical");
    assert!(
        batch
            .verify(
                &host.attest_keys(),
                protected::EVENT_BATCH,
                digest::DECISION_RECORD
            )
            .is_err()
    );
    assert!(
        batch
            .verify(
                &host.attest_keys(),
                protected::DECISION_BATCH,
                digest::EVENT_RECORD
            )
            .is_err()
    );
    let operations = host.operations.statement().expect("a statement").keys;
    assert!(
        batch
            .verify(
                &operations,
                protected::DECISION_BATCH,
                digest::DECISION_RECORD
            )
            .is_err(),
        "another ring's keys"
    );
    drop(producer);
    assert!(matches!(
        host.producer().with_signer(Arc::clone(&host.operations)),
        Err(StreamError::Sign(_))
    ));
    assert!(matches!(
        host.producer().seal(&ledger(1), 10),
        Err(StreamError::Sign(_))
    ));
}

/// WP-5.2: a batch whose records, envelope, header or signature were changed, or whose file is
/// not canonical, is refused.
#[test]
fn a_batch_whose_records_do_not_match_its_commitments_is_refused() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    let host = Host::new("tampered");
    let producer = host.sealer();
    for n in 0..3 {
        producer
            .append(&ledger(1), &format!("r{n}"))
            .expect("appended");
    }
    let (.., bytes) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let keys = host.attest_keys();
    let good = batch::SealedBatch::decode(&bytes).expect("decodes");
    let refused = |batch: &batch::SealedBatch| {
        batch
            .verify(&keys, protected::DECISION_BATCH, digest::DECISION_RECORD)
            .is_err()
    };
    let mut changed = good.clone();
    changed.records[1] = B64.encode(b"forged");
    assert!(refused(&changed), "a changed record");
    let mut changed = good.clone();
    changed.records.swap(0, 1);
    assert!(refused(&changed), "reordered records");
    let mut changed = good.clone();
    changed.records.pop();
    assert!(refused(&changed), "a dropped record");
    let mut changed = good.clone();
    changed.records.push(B64.encode(b"r3"));
    assert!(refused(&changed), "an added record");
    let mut changed = good.clone();
    let mut payload = B64.decode(&changed.signature.payload).expect("b64");
    let at = payload.len() - 3;
    payload[at] ^= 1;
    changed.signature.payload = B64.encode(payload);
    assert!(refused(&changed), "a changed envelope");
    let mut changed = good.clone();
    changed.signature.protected = B64.encode(br#"{"alg":"EdDSA","kid":"someone-else","typ":"x"}"#);
    assert!(refused(&changed), "a changed header");
    let mut changed = good.clone();
    let mut signature = B64.decode(&changed.signature.signature).expect("b64");
    signature[0] ^= 1;
    changed.signature.signature = B64.encode(signature);
    assert!(refused(&changed), "a changed signature");
    // A file that is not canonical JSON, or carries an unknown member, does not decode.
    let text = String::from_utf8(bytes.clone()).expect("JSON");
    assert!(batch::SealedBatch::decode(format!(" {text}").as_bytes()).is_err());
    let extra = text.replacen('{', r#"{"extra":1,"#, 1);
    assert!(batch::SealedBatch::decode(extra.as_bytes()).is_err());
    assert!(!refused(&good));
}

/// WP-5.2, F-10: a batch is durable before the seal answers it; a crash after its file and before
/// its span or STATE leaves it sealed, its span appended on the next seal, and it is never signed
/// again.
#[test]
fn a_sealed_batch_is_kept_before_it_is_answered_and_never_signed_again() {
    let host = Host::new("kept");
    let producer = host.sealer();
    for n in 0..4 {
        producer
            .append(&ledger(1), &format!("r{n}"))
            .expect("appended");
    }
    let (run, first, last, bytes) = sealed(producer.seal(&ledger(1), 2).expect("sealed"));
    let dir = host.producer_dir(&ledger(1));
    let file = dir
        .join("batches")
        .join(hex(&run))
        .join(format!("{first}-{last}.jws"));
    assert_eq!(std::fs::read(&file).expect("the batch is on disk"), bytes);
    let spans = producer.spans(&ledger(1)).expect("spans");
    drop(producer);
    // The crash: the span and STATE's watermark never written.
    std::fs::remove_file(dir.join("signers.cbor")).expect("removed");
    let reopened = host.sealer();
    let (_, next_first, next_last, _) = sealed(reopened.seal(&ledger(1), 2).expect("sealed"));
    assert_eq!((next_first, next_last), (3, 4), "1-2 is not signed again");
    assert_eq!(std::fs::read(&file).expect("kept"), bytes);
    assert_eq!(reopened.spans(&ledger(1)).expect("spans"), spans);
    assert_eq!(
        reopened
            .state(&ledger(1))
            .expect("state")
            .expect("held")
            .signed_seq,
        4
    );
    // A batch file that is not its run's next range is corruption, never overwritten.
    std::fs::write(dir.join("batches").join(hex(&run)).join("9-9.jws"), b"{}").expect("written");
    reopened
        .append(&ledger(1), &"r4".to_owned())
        .expect("appended");
    drop(reopened);
    assert!(matches!(
        host.sealer().seal(&ledger(1), 2),
        Err(StreamError::Corruption(_))
    ));
}

/// WP-5.2: a span is appended when another key seals, from the batch it first signs, and the spans
/// before it are kept as they were; every batch verifies under the key its span names, also after
/// that key left the ring.
#[test]
fn a_signer_span_is_appended_with_its_batch_and_never_amended() {
    let (host, wall, mono) = manual_host("spans");
    let producer = host.sealer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    let (run, _, _, first_batch) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let before = producer.spans(&ledger(1)).expect("spans");
    assert_eq!(before.runs.len(), 1);
    assert_eq!(before.runs[0].1.len(), 1);
    assert_eq!(before.runs[0].1[0].from_seq, 1);
    let rotated = rotate_attest(&host, &wall, &mono);
    producer.append(&ledger(1), &"b".to_owned()).expect("b");
    let (.., second_batch) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let after = producer.spans(&ledger(1)).expect("spans");
    let spans = &after.runs[0].1;
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0], before.runs[0].1[0], "the first span is kept");
    assert_eq!(
        (spans[1].from_seq, spans[1].kid.as_str()),
        (2, rotated.as_str())
    );
    assert_eq!(after.signing(&run, 1), Some(&spans[0]));
    assert_eq!(after.signing(&run, 2), Some(&spans[1]));
    // Each batch verifies under its span's key alone.
    for (batch, span) in [(&first_batch, &spans[0]), (&second_batch, &spans[1])] {
        let jwk: permguard_core::keys::Jwk = serde_json::from_str(&span.jwk).expect("a JWK");
        open_batch(batch, &[jwk]);
    }
    assert_eq!(
        Spans::decode(&after.encode().expect("encodes")).expect("decodes"),
        after
    );
    let mut unordered = after.clone();
    unordered.runs[0].1.swap(0, 1);
    assert!(Spans::decode(&unordered.encode().expect("encodes")).is_err());
}

/// WP-5.2, `req1-iam-community.md` Key registration: under a fence, a key the ring activated
/// seals the stream's next sequence at once, its span from there: what verifies it at the
/// coordinator is the space's next registration, not a cutover the coordinator journals.
#[test]
fn a_new_key_seals_a_fenced_stream_at_once() {
    let (host, wall, mono) = manual_host("rotation-fenced");
    let producer = host.sealer();
    let run = producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened")
        .run_id;
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let rotated = rotate_attest(&host, &wall, &mono);
    producer.append(&ledger(1), &"b".to_owned()).expect("b");
    let (sealed_run, first, ..) = sealed(producer.seal(&ledger(1), 10).expect("sealed at once"));
    assert_eq!((sealed_run, first), (run, 2));
    let spans = producer.spans(&ledger(1)).expect("spans");
    let span = spans.signing(&run, 2).expect("a span");
    assert_eq!((span.from_seq, span.kid.as_str()), (2, rotated.as_str()));
}

/// WP-5.2, after the review: a crash between a batch signed by a new key and its span leaves the
/// run's spans naming the old key; the next seal appends the span of the key that signed it, from
/// that batch, so every batch verifies under its span.
#[test]
fn a_span_a_crash_lost_is_appended_for_the_key_that_signed_its_batch() {
    let (host, wall, mono) = manual_host("lost-span");
    let producer = host.sealer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    let (run, ..) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let dir = host.producer_dir(&ledger(1));
    let before = std::fs::read(dir.join("signers.cbor")).expect("the spans");
    let rotated = rotate_attest(&host, &wall, &mono);
    producer.append(&ledger(1), &"b".to_owned()).expect("b");
    let (.., second) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    drop(producer);
    // The crash: the new key's span never written.
    std::fs::write(dir.join("signers.cbor"), &before).expect("restored");
    let reopened = host.sealer();
    reopened.append(&ledger(1), &"c".to_owned()).expect("c");
    sealed(reopened.seal(&ledger(1), 10).expect("sealed"));
    let spans = reopened.spans(&ledger(1)).expect("spans");
    let span = spans.signing(&run, 2).expect("a span");
    assert_eq!((span.from_seq, span.kid.as_str()), (2, rotated.as_str()));
    let jwk: permguard_core::keys::Jwk = serde_json::from_str(&span.jwk).expect("a JWK");
    open_batch(&second, &[jwk]);
}

/// A last batch a crash left without its span, signed by a key the ring does not hold: 0.4.4 sealed
/// the batches of every Data Plane of a Host under the first one's keys, and each has its own since
/// iteration 6. The stream goes on: it is sealed, measured and shipped, the batch kept as it was,
/// and no span claims a key nobody can state. The batch itself is still refused wherever it is
/// read: by the consumer, whatever keys are registered there, and by `streams verify`.
#[test]
fn a_batch_without_its_span_by_a_key_the_ring_never_held_stops_nothing() {
    let host = Host::new("foreign-span");
    let producer = host.sealer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    let (run, first, last, bytes) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let dir = host.producer_dir(&ledger(1));
    drop(producer);
    // The crash: the span never written. Then the Plane's own ring, which never held that key.
    std::fs::remove_file(dir.join("signers.cbor")).expect("removed");
    let own = host.ring(permguard_host_core::rings::in_space(
        PlaneId::from_bytes([0x02; 16]),
        DATA_ATTEST,
    ));
    let reopened = host
        .producer()
        .with_signer(Arc::clone(&own))
        .expect("the descriptor's ring");
    reopened.append(&ledger(1), &"b".to_owned()).expect("b");
    let bounds = PressureBounds {
        max_bytes: 1024 * 1024,
        max_age_secs: 3600,
    };
    assert_eq!(
        reopened.pressure(&ledger(1), bounds).expect("measured"),
        None
    );
    let (sealed_run, next, ..) = sealed(reopened.seal(&ledger(1), 10).expect("sealed"));
    assert_eq!((sealed_run, next), (run, 2), "the run goes on");
    let kept = dir
        .join("batches")
        .join(hex(&run))
        .join(format!("{first}-{last}.jws"));
    assert_eq!(std::fs::read(kept).expect("the batch"), bytes);
    let spans = reopened.spans(&ledger(1)).expect("spans");
    assert_eq!(spans.signing(&run, 1), None, "no key is claimed for it");
    let span = spans.signing(&run, 2).expect("the span of the next");
    assert!(
        own.statement()
            .expect("a statement")
            .keys
            .iter()
            .any(|key| key.kid == span.kid)
    );

    // The consumer: the Plane's key set does not state the key, so it is refused even where the
    // key is registered for another Plane, and nothing of the run is acknowledged.
    let unknown = batch::SealedBatch::decode(&bytes)
        .expect("a batch")
        .kid()
        .expect("its key");
    let consumer = consumer_on(&host);
    let everything = permguard_core::authz::Selector::exactly(ledger(1));
    let local = subscribed_by(
        permguard_host::tasks::local::LOCAL_MEMBERSHIP,
        &everything,
        1,
    );
    let registered = [keys_in(&own), keys_of(&host)].concat();
    assert_eq!(
        pump_under(&reopened, &consumer, &host, &local, registered),
        vec![Outcome::Unverifiable]
    );
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("read"),
        0
    );

    // `streams verify`, under the keys of the Plane: the batch is a finding, by its key; with the
    // keys of the ring that sealed it, the stream is sound.
    drop(reopened);
    let verified = |rings: &[&Ring]| {
        let mut keys = super::verify::Keys::default();
        for ring in rings {
            let document = ring.export_document().expect("the ring exports");
            keys.keys.extend(
                super::verify::Keys::from_document(&document, DATA_ATTEST)
                    .expect("the keys")
                    .keys,
            );
        }
        super::verify::verify_directory(&dir, &keys, &[descriptor()]).expect("checked")
    };
    let report = verified(&[&own]);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.contains(&format!("signed by the unknown key `{unknown}`"))),
        "{}",
        report.render()
    );
    let report = verified(&[&own, &host.attest]);
    assert!(report.sound(), "{}", report.render());
}

/// WP-5.2, after the review: a batch stops before its records would pass the file's bound, one
/// record at least, and the next batch goes on from there.
#[test]
fn a_batch_stops_before_its_file_would_pass_its_bound() {
    let host = Host::new("bounded");
    let producer = host.sealer();
    for n in 0..5 {
        producer
            .append(&ledger(1), &format!("{n}").repeat(3000))
            .expect("appended");
    }
    let mut ranges = Vec::new();
    while let Sealing::Sealed { first, last, .. } = producer.seal(&ledger(1), 100).expect("sealed")
    {
        ranges.push((first, last));
    }
    assert_eq!(ranges, vec![(1, 2), (3, 4), (5, 5)]);
}

/// WP-5.2, found by the rotating crash test: a run signed by a `host.operations` key the ring
/// activated after many rotations verifies on reopening: the history runs to the ring's last
/// journal entry, not to the entry its epoch numbers.
#[test]
fn a_run_signed_after_many_rotations_verifies_on_reopening() {
    let (host, wall, mono) = manual_host("operations-rotated");
    let producer = host.producer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    for _ in 0..6 {
        use permguard_core::keys::Sign as _;
        let before = host.operations.active_key_id().expect("a key");
        while host.operations.active_key_id().expect("a key") == before {
            wall.jump(5);
            mono.advance(Duration::from_secs(5));
            permguard_core::KeyManager::maintain(host.operations.as_ref()).expect("maintained");
        }
        producer.rollover(&ledger(1), None).expect("rolled over");
        producer.append(&ledger(1), &"b".to_owned()).expect("b");
    }
    drop(producer);
    assert_eq!(
        host.producer()
            .append(&ledger(1), &"c".to_owned())
            .expect("the stream reopens")
            .seq,
        2
    );
}

/// `batch` with its envelope changed by `change` and its header by `header`, signed again under
/// the test's `data.attest` ring: a forger holding the key, so only the commitments catch it.
fn resign(
    host: &Host,
    batch: &batch::SealedBatch,
    header: impl FnOnce(&mut batch::Protected),
    change: impl FnOnce(&mut batch::Envelope),
) -> batch::SealedBatch {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    let mut protected: batch::Protected =
        serde_json::from_slice(&B64.decode(&batch.signature.protected).expect("b64"))
            .expect("JSON");
    header(&mut protected);
    let mut envelope: batch::Envelope =
        serde_json::from_slice(&B64.decode(&batch.signature.payload).expect("b64")).expect("JSON");
    change(&mut envelope);
    let protected = B64.encode(
        crate::jcs::canonicalize(&serde_json::to_value(&protected).expect("JSON")).expect("JCS"),
    );
    let payload = B64.encode(envelope.signed_bytes().expect("bytes"));
    let signature = permguard_core::keys::Sign::sign(
        host.attest.as_ref(),
        format!("{protected}.{payload}").as_bytes(),
    )
    .expect("signed");
    batch::SealedBatch {
        signature: batch::Jws {
            protected,
            payload,
            signature: B64.encode(signature.bytes()),
        },
        records: batch.records.clone(),
    }
}

/// WP-5.2, after the mutants: a batch signed by the key itself is still refused when its header
/// names another algorithm, or its envelope another count, head or batch id than its records.
#[test]
fn a_batch_signed_again_over_wrong_commitments_is_refused() {
    let host = Host::new("resigned");
    let producer = host.sealer();
    for n in 0..3 {
        producer
            .append(&ledger(1), &format!("r{n}"))
            .expect("appended");
    }
    let (.., bytes) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let good = batch::SealedBatch::decode(&bytes).expect("decodes");
    let keys = host.attest_keys();
    let verdict = |batch: &batch::SealedBatch| {
        batch
            .verify(&keys, protected::DECISION_BATCH, digest::DECISION_RECORD)
            .is_ok()
    };
    assert!(
        verdict(&resign(&host, &good, |_| {}, |_| {})),
        "the same, signed again"
    );
    assert!(!verdict(&resign(
        &host,
        &good,
        |header| header.alg = "ES256".to_owned(),
        |_| {}
    )));
    assert!(!verdict(&resign(
        &host,
        &good,
        |_| {},
        |envelope| {
            envelope.count = 2;
            envelope.last_seq = 2;
        }
    )));
    assert!(!verdict(&resign(
        &host,
        &good,
        |_| {},
        |envelope| {
            envelope.head = batch::digest_string(digest::DECISION_RECORD, b"r1");
        }
    )));
    assert!(!verdict(&resign(
        &host,
        &good,
        |_| {},
        |envelope| {
            envelope.batch_id = format!("{}-2", envelope.run);
        }
    )));
}

/// WP-5.2, after the mutants: a batch file past its bound is refused before it is parsed, even
/// canonical; a signer that rotated between the key it named and the signature is refused.
#[test]
fn a_batch_past_its_bound_or_signed_by_another_key_is_refused() {
    let big = batch::SealedBatch {
        signature: batch::Jws {
            protected: "a".to_owned(),
            payload: "b".to_owned(),
            signature: "c".to_owned(),
        },
        records: vec!["A".repeat(batch::MAX_BATCH_FILE_BYTES)],
    };
    let bytes = big.encode().expect("encodes");
    assert!(bytes.len() > batch::MAX_BATCH_FILE_BYTES);
    assert!(batch::SealedBatch::decode(&bytes).is_err());
    let small = batch::SealedBatch {
        records: vec!["A".to_owned()],
        ..big
    };
    assert_eq!(
        batch::SealedBatch::decode(&small.encode().expect("encodes")).expect("decodes"),
        small
    );

    /// Signs under a key other than the one it was asked about.
    struct Rotated;
    impl permguard_core::keys::Sign for Rotated {
        fn active_key_id(&self) -> permguard_core::keys::Result<permguard_core::keys::KeyId> {
            Ok(permguard_core::keys::KeyId::new(
                "data.attest:next".to_owned(),
            ))
        }
        fn sign(&self, _: &[u8]) -> permguard_core::keys::Result<permguard_core::keys::Signature> {
            Ok(permguard_core::keys::Signature::new(
                permguard_core::keys::KeyId::new("data.attest:next".to_owned()),
                "EdDSA",
                vec![0; 64],
            ))
        }
    }
    let host = Host::new("rotated-signer");
    let jwk = host.attest_keys().remove(0);
    let envelope = batch::Envelope {
        descriptor_version: 1,
        stream_key: batch::KeyView::of(
            &descriptor()
                .key(&ledger(1), host.identity.host_id())
                .expect("a key"),
        ),
        run: "00".repeat(16),
        membership_id: None,
        epoch: None,
        first_seq: 1,
        last_seq: 1,
        count: 1,
        previous_head: batch::GENESIS_HEAD.to_owned(),
        head: batch::digest_string(digest::DECISION_RECORD, b"a"),
        merkle_root: crate::merkle::root(&[batch::digest_string(digest::DECISION_RECORD, b"a")])
            .expect("a root"),
        batch_id: format!("{}-1", "00".repeat(16)),
        created_at: "2027-01-01T00:00:00Z".to_owned(),
        key_set_epoch: 1,
    };
    assert!(matches!(
        batch::SealedBatch::seal(
            &Rotated,
            &jwk,
            protected::DECISION_BATCH,
            &envelope,
            &[b"a".to_vec()]
        ),
        Err(StreamError::Sign(_))
    ));
}

/// WP-5.2, after the mutants: a batch file sealing past the run's records is corruption; a
/// forked stream seals nothing.
#[test]
fn a_batch_past_its_runs_records_is_corruption_and_a_forked_stream_seals_nothing() {
    // A batch file sealing past the run's records.
    let other = Host::new("past-records");
    let producer = other.sealer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    let (run, ..) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    drop(producer);
    let batches = other
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run));
    std::fs::rename(batches.join("1-1.jws"), batches.join("1-5.jws")).expect("renamed");
    let producer = other.sealer();
    producer.append(&ledger(1), &"b".to_owned()).expect("b");
    assert!(matches!(
        producer.seal(&ledger(1), 10),
        Err(StreamError::Corruption(_))
    ));
    // A forked stream seals nothing.
    let forked = Host::new("forked-seal");
    let producer = forked.sealer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    producer.report_fork(&ledger(1), 1).expect("reported");
    assert!(matches!(
        producer.seal(&ledger(1), 10),
        Err(StreamError::Forked { at_seq: 1 })
    ));
}

/// WP-5.2, after the mutants: a span whose JWK names another key does not decode; a span that
/// would pass the file's bound is refused and the spans stay as they were; a stream directory
/// holding another stream's journal is refused.
#[test]
fn spans_and_stream_directories_are_checked() {
    let host = Host::new("spans-checked");
    let jwk = host.attest_keys().remove(0);
    let span = |from_seq: u64, kid: &str| Span {
        from_seq,
        kid: kid.to_owned(),
        jwk: canonical_jwk(&permguard_core::keys::Jwk {
            kid: kid.to_owned(),
            ..jwk.clone()
        })
        .expect("canonical"),
    };
    let wrong = Spans {
        runs: vec![(
            [1; 16],
            vec![Span {
                jwk: span(1, "data.attest:b").jwk,
                ..span(1, "data.attest:a")
            }],
        )],
    };
    assert!(Spans::decode(&wrong.encode().expect("encodes")).is_err());
    // Spans close to their bound, then a seal whose run needs one more.
    let mut full = Spans {
        runs: vec![([1; 16], Vec::new())],
    };
    let mut n = 1;
    while full.encode().expect("encodes").len() < MAX_SIGNERS_BYTES - 300 {
        full.runs[0].1.push(span(n, &format!("data.attest:k{n}")));
        n += 1;
    }
    let producer = host.sealer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    let dir = host.producer_dir(&ledger(1));
    permguard_host_core::storage::write::replace_view(
        &permguard_host_core::storage::Dir::open(&dir).expect("the directory"),
        "signers.cbor",
        format::VIEW,
        &full.encode().expect("encodes"),
    )
    .expect("written");
    drop(producer);
    let producer = host.sealer();
    assert!(matches!(
        producer.seal(&ledger(1), 10),
        Err(StreamError::Invalid(_))
    ));
    assert_eq!(producer.spans(&ledger(1)).expect("spans"), full);
    // A stream directory moved under another resource's digest.
    let moved = Host::new("moved-stream");
    let producer = moved.sealer();
    producer.append(&ledger(1), &"a".to_owned()).expect("a");
    drop(producer);
    let from = moved.producer_dir(&ledger(1));
    let parent = from
        .parent()
        .expect("a host directory")
        .parent()
        .expect("a resource directory");
    std::fs::rename(
        from.parent().expect("a host directory"),
        parent.join("ab".repeat(32)),
    )
    .expect("moved");
    assert!(matches!(
        permguard_host::streams::Inspect::view(&moved.sealer()),
        Err(why) if why.starts_with("the stream is corrupt: ")
    ));
}

// ---- WP-5.3: the ingest ----

use super::ingest::{Answer, Forked, Outcome, Ship, Shipping};

/// The membership the tests' streams are fenced by.
const MEMBERSHIP: [u8; 16] = [5; 16];

fn fence(epoch: u64) -> Fence {
    Fence {
        membership_id: MEMBERSHIP,
        task_id: "decisions".to_owned(),
        epoch,
    }
}

/// The keys of the member's `data.attest` set as it stands, as its registration at the
/// coordinator registers them.
fn keys_of(host: &Host) -> Vec<Vec<u8>> {
    keys_in(&host.attest)
}

/// The public keys `ring` states.
fn keys_in(ring: &Ring) -> Vec<Vec<u8>> {
    permguard_host::keys::ring::statement_of(ring)
        .expect("a statement")
        .keys
        .iter()
        .filter_map(|text| serde_json::from_str::<permguard_core::keys::Jwk>(text).ok())
        .filter_map(|jwk| permguard_host::keys::bundle::public_of(&jwk))
        .map(|(_, public)| public)
        .collect()
}

/// The keys the members registered at the coordinator, as a test fixes them: `keys` for every
/// space.
struct Registered(Vec<Vec<u8>>);

impl permguard_host::composition::MemberKeys for Registered {
    fn check(&self, _plane_id: &[u8; 16], _purpose: &str, public: &[u8]) -> Result<(), String> {
        if self.0.iter().any(|key| key.as_slice() == public) {
            Ok(())
        } else {
            Err("not registered".to_owned())
        }
    }

    fn identity(
        &self,
        _host_id: &HostId,
    ) -> Result<permguard_host_core::published::Verified, String> {
        Err("no Host enrolled".to_owned())
    }

    fn keys(&self, _plane_id: &[u8; 16], _purpose: &str) -> Result<Vec<Vec<u8>>, String> {
        Ok(self.0.clone())
    }
}

/// The ship message of `batch` with the member's statement.
fn ship_of(host: &Host, batch: &[u8]) -> Vec<u8> {
    Ship {
        batch: batch.to_vec(),
        statement: permguard_host::keys::ring::statement_of(&host.attest)
            .expect("a statement")
            .encode()
            .expect("encodes"),
    }
    .encode()
    .expect("encodes")
}

thread_local! {
    /// Whether the consumers of this thread's tests open their runs for each hold, as on a
    /// backend any instance may write (iteration 03, WP-27.4).
    static REOPENING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The coordinator's consumer of the tests' descriptor, on `host`.
fn consumer_on(host: &Host) -> Consumer<Text> {
    let consumer = host
        .streams()
        .register_consumer(SPACE, descriptor(), Text)
        .expect("registered");
    if REOPENING.with(std::cell::Cell::get) {
        consumer.reopening()
    } else {
        consumer
    }
}

/// Ships `body` from `member` at epoch 1 of the test membership, the member's keys registered.
fn ingest(
    consumer: &Consumer<Text>,
    member: &Host,
    body: &[u8],
) -> Result<(Answer, Option<Forked>), StreamError> {
    ingest_at(consumer, member, body, 1, keys_of(member))
}

fn ingest_at(
    consumer: &Consumer<Text>,
    member: &Host,
    body: &[u8],
    epoch: u64,
    keys: Vec<Vec<u8>>,
) -> Result<(Answer, Option<Forked>), StreamError> {
    let registered = move |public: &[u8]| keys.iter().any(|key| key.as_slice() == public);
    let resource = ledger(1).to_string();
    consumer.ingest(
        &Shipping {
            membership_id: MEMBERSHIP,
            epoch,
            member: member.identity.host_id(),
            resource: &resource,
            registered: &registered,
        },
        body,
    )
}

/// A member streaming `n` records on `ledger(1)` under the test fence, sealed `per` a batch:
/// the producer, its run and the batches' bytes.
fn shipped(host: &Host, n: usize, per: u64) -> (Producer<Text>, [u8; 16], Vec<Vec<u8>>) {
    let producer = host.sealer();
    let run = producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened")
        .run_id;
    for at in 0..n {
        producer
            .append(&ledger(1), &format!("r{at}"))
            .expect("appended");
    }
    let mut batches = Vec::new();
    while let Sealing::Sealed { bytes, .. } = producer.seal(&ledger(1), per).expect("sealed") {
        batches.push(bytes);
    }
    (producer, run, batches)
}

/// A batch of `records` from `first_seq` of the run `run`, after `previous`, signed by the
/// member's active key: what a forking member could sign.
fn forge(
    host: &Host,
    run: [u8; 16],
    first_seq: u64,
    previous: String,
    records: &[&str],
    epoch: u64,
) -> Vec<u8> {
    forge_with(
        host.attest.as_ref(),
        host,
        run,
        first_seq,
        previous,
        records
            .iter()
            .map(|text| text.as_bytes().to_vec())
            .collect(),
        epoch,
        |_| {},
    )
}

/// [`forge`] under `ring`, of any record bytes, the envelope changed by `tweak` before it is
/// signed.
#[allow(clippy::too_many_arguments)]
fn forge_with(
    ring: &Ring,
    host: &Host,
    run: [u8; 16],
    first_seq: u64,
    previous: String,
    records: Vec<Vec<u8>>,
    epoch: u64,
    tweak: impl FnOnce(&mut batch::Envelope),
) -> Vec<u8> {
    use permguard_core::keys::Sign as _;
    let digests: Vec<String> = records
        .iter()
        .map(|record| batch::digest_string(digest::DECISION_RECORD, record))
        .collect();
    let kid = ring.active_key_id().expect("a key");
    let jwk = ring
        .statement()
        .expect("a statement")
        .keys
        .into_iter()
        .find(|jwk| jwk.kid == kid.as_str())
        .expect("the active key");
    let key = descriptor()
        .key(&ledger(1), host.identity.host_id())
        .expect("a key");
    let mut envelope = batch::Envelope {
        descriptor_version: 1,
        stream_key: batch::KeyView::of(&key),
        run: hex(&run),
        membership_id: Some(Uuid::from_bytes(MEMBERSHIP).to_string()),
        epoch: Some(epoch),
        first_seq,
        last_seq: first_seq + records.len() as u64 - 1,
        count: records.len() as u64,
        previous_head: previous,
        head: digests.last().cloned().expect("a record"),
        merkle_root: crate::merkle::root(&digests).expect("a root"),
        batch_id: format!("{}-{first_seq}", hex(&run)),
        created_at: "2027-01-01T00:00:00Z".to_owned(),
        key_set_epoch: ring.epoch(),
    };
    tweak(&mut envelope);
    batch::SealedBatch::seal(ring, &jwk, protected::DECISION_BATCH, &envelope, &records)
        .expect("sealed")
        .encode()
        .expect("encoded")
}

fn record_digest_of(text: &str) -> String {
    batch::digest_string(digest::DECISION_RECORD, text.as_bytes())
}

/// The consumer directory of `member`'s run `run` on `host`.
fn consumer_run_dir(host: &Host, member: &Host, run: &[u8; 16]) -> PathBuf {
    let key = descriptor()
        .key(&ledger(1), member.identity.host_id())
        .expect("a key");
    host.root
        .join("spaces")
        .join(SPACE.to_string())
        .join(STREAMS)
        .join("decisions")
        .join("1")
        .join("consumer")
        .join(key.consumer_component())
        .join(member.identity.host_id().hex())
        .join(hex(run))
}

/// WP-5.3: a batch continuing what is held is acknowledged through its last sequence, after its
/// batch file, its span, its records and STATE are on disk.
#[test]
fn an_acknowledgement_follows_every_durable_write() {
    let host = Host::new("ingest-ok");
    let consumer = consumer_on(&host);
    let (_producer, run, batches) = shipped(&host, 5, 3);
    assert_eq!(batches.len(), 2);
    let (answer, forked) =
        ingest(&consumer, &host, &ship_of(&host, &batches[0])).expect("ingested");
    assert_eq!((answer, forked), (Answer::of(Outcome::Ok, 3), None));
    let dir = consumer_run_dir(&host, &host, &run);
    assert_eq!(
        std::fs::read(dir.join("batches").join("1-3.jws")).expect("the batch file"),
        batches[0]
    );
    let spans = consumer
        .spans(&ledger(1), host.identity.host_id(), run)
        .expect("spans");
    assert_eq!(spans.signing(&run, 1).map(|span| span.from_seq), Some(1));
    let state = ConsumerState::decode(
        &permguard_host_core::storage::write::read_view(
            &permguard_host_core::storage::Dir::open(&dir).expect("the run"),
            "STATE",
            format::VIEW,
        )
        .expect("read")
        .expect("a STATE"),
    )
    .expect("decodes");
    assert_eq!((state.acked, state.oldest_retained), (3, 1));
    assert!(state.opened.is_some(), "the first admission dates the run");
    let (answer, _) = ingest(&consumer, &host, &ship_of(&host, &batches[1])).expect("ingested");
    assert_eq!(answer, Answer::of(Outcome::Ok, 5));
    let records: Vec<String> = consumer
        .read(&ledger(1), host.identity.host_id(), run, 1, 10)
        .expect("read")
        .records
        .into_iter()
        .map(|(_, text)| text)
        .collect();
    assert_eq!(records, ["r0", "r1", "r2", "r3", "r4"]);
    // A reopened consumer holds the same, from its records.
    drop(consumer);
    assert_eq!(
        consumer_on(&host)
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        5
    );
}

/// A Plane's admission (the decision store's ceiling): a batch adding a record it refuses is
/// answered `unverifiable` before anything is written; a replay of what is held is not judged
/// again; nothing refused is held.
#[test]
fn a_record_the_plane_does_not_admit_refuses_its_batch_before_any_write() {
    let host = Host::new("ingest-admission");
    let (_producer, run, batches) = shipped(&host, 5, 3);
    let admits_r0_to_r2: std::sync::Arc<super::Admission> =
        std::sync::Arc::new(|record: &[u8]| match record {
            b"r0" | b"r1" | b"r2" => Ok(()),
            _ => Err("beyond the ceiling".to_owned()),
        });
    let consumer = consumer_on(&host).with_admission(admits_r0_to_r2);
    let (answer, _) = ingest(&consumer, &host, &ship_of(&host, &batches[0])).expect("ingested");
    assert_eq!(answer, Answer::of(Outcome::Ok, 3));
    // Held already: acknowledged again, whatever the admission says of later records.
    let (answer, _) = ingest(&consumer, &host, &ship_of(&host, &batches[0])).expect("ingested");
    assert_eq!(answer, Answer::of(Outcome::Ok, 3));
    // `r3` is refused: the batch is unverifiable, and the run stays at 3, its batch file unwritten.
    let (answer, forked) =
        ingest(&consumer, &host, &ship_of(&host, &batches[1])).expect("answered");
    assert_eq!(
        (answer, forked),
        (Answer::of(Outcome::Unverifiable, 3), None)
    );
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        3
    );
    let dir = consumer_run_dir(&host, &host, &run);
    assert!(!dir.join("batches").join("4-5.jws").exists());
    // Without the admission, the same batch is admitted: nothing of the refusal was kept.
    drop(consumer);
    let (answer, _) =
        ingest(&consumer_on(&host), &host, &ship_of(&host, &batches[1])).expect("ingested");
    assert_eq!(answer, Answer::of(Outcome::Ok, 5));
}

/// WP-5.3: a batch already held is acknowledged again, the records unchanged; the same range
/// with another record is a fork, which marks the producer: every later batch is `fork`.
#[test]
fn an_exact_replay_is_ok_and_a_differing_one_a_fork() {
    let host = Host::new("ingest-replay");
    let consumer = consumer_on(&host);
    let (_producer, run, batches) = shipped(&host, 3, 3);
    let body = ship_of(&host, &batches[0]);
    assert_eq!(
        ingest(&consumer, &host, &body).expect("ok").0,
        Answer::of(Outcome::Ok, 3)
    );
    assert_eq!(
        ingest(&consumer, &host, &body).expect("ok").0,
        Answer::of(Outcome::Ok, 3)
    );
    // Another batching of the records held: the same records, an exact replay.
    let rebatched = forge(&host, run, 2, record_digest_of("r0"), &["r1", "r2"], 1);
    assert_eq!(
        ingest(&consumer, &host, &ship_of(&host, &rebatched))
            .expect("ok")
            .0,
        Answer::of(Outcome::Ok, 3)
    );
    let differing = forge(&host, run, 2, record_digest_of("r0"), &["r1", "x2"], 1);
    let (answer, forked) = ingest(&consumer, &host, &ship_of(&host, &differing)).expect("fork");
    assert_eq!(answer.outcome, Outcome::Fork);
    let key = descriptor()
        .key(&ledger(1), host.identity.host_id())
        .expect("a key");
    assert_eq!(
        forked,
        Some(Forked {
            stream: format!("data/decisions/{}/{}", key.resource_component(), hex(&run)),
            at_seq: 3,
        })
    );
    assert_eq!(
        consumer
            .forked(&ledger(1), host.identity.host_id())
            .expect("read"),
        Some(ForkMark { run, at_seq: 3 })
    );
    // Marked: even the exact replay is `fork` now, the incident reported again until the
    // membership is suspended.
    assert_eq!(
        ingest(&consumer, &host, &body).expect("fork"),
        (
            Answer::of(Outcome::Fork, 0),
            Some(Forked {
                stream: format!("data/decisions/{}/{}", key.resource_component(), hex(&run)),
                at_seq: 3,
            })
        )
    );
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        3,
        "nothing the fork carried was kept"
    );
}

/// WP-5.3: a batch whose previous head is not the record before it is a fork; a range held,
/// signed again, is an exact replay when it commits to the same records (WP-7.7), a fork when its
/// records differ (the overlap's comparison; a file differing in its commitments alone is
/// `a_range_whose_held_file_commits_to_other_records_is_a_fork`).
#[test]
fn a_batch_that_does_not_chain_or_signs_a_range_again_over_other_records_is_a_fork() {
    let host = Host::new("ingest-chain");
    let consumer = consumer_on(&host);
    let (_producer, run, batches) = shipped(&host, 3, 2);
    ingest(&consumer, &host, &ship_of(&host, &batches[0])).expect("ok");
    let unchained = forge(&host, run, 3, record_digest_of("other"), &["r2"], 1);
    assert_eq!(
        ingest(&consumer, &host, &ship_of(&host, &unchained))
            .expect("fork")
            .0
            .outcome,
        Outcome::Fork
    );
    let other = Host::new("ingest-twice");
    let consumer = consumer_on(&other);
    let (_producer, run, batches) = shipped(&other, 2, 2);
    ingest(&consumer, &other, &ship_of(&other, &batches[0])).expect("ok");
    let twice = forge(
        &other,
        run,
        1,
        batch::GENESIS_HEAD.to_owned(),
        &["r0", "r1"],
        1,
    );
    assert_ne!(twice, batches[0]);
    // Signed again with the same records and commitments, as a restored producer seals what its
    // snapshot held unsealed (WP-7.7): an exact replay, the first file kept.
    assert_eq!(
        ingest(&consumer, &other, &ship_of(&other, &twice))
            .expect("ok")
            .0,
        Answer::of(Outcome::Ok, 2)
    );
    let held = consumer_run_dir(&other, &other, &run)
        .join("batches")
        .join("1-2.jws");
    assert_eq!(std::fs::read(&held).expect("held"), batches[0]);
    // Signed again over other records: a fork.
    let differing = forge(
        &other,
        run,
        1,
        batch::GENESIS_HEAD.to_owned(),
        &["r0", "x1"],
        1,
    );
    assert_eq!(
        ingest(&consumer, &other, &ship_of(&other, &differing))
            .expect("fork")
            .0
            .outcome,
        Outcome::Fork
    );
}

/// WP-7.7: a batch file a crash left before its records were admitted is not taken for the range's
/// records: a batch of that range over other records, signed again, is a fork.
#[test]
fn a_range_whose_held_file_commits_to_other_records_is_a_fork() {
    let host = Host::new("ingest-crash-file");
    let consumer = consumer_on(&host);
    let (_producer, run, batches) = shipped(&host, 2, 2);
    // A crash between the batch file and its records: the file of another batching is there,
    // nothing of it admitted.
    let left = forge(
        &host,
        run,
        1,
        batch::GENESIS_HEAD.to_owned(),
        &["r0", "x1"],
        1,
    );
    let dir = consumer_run_dir(&host, &host, &run).join("batches");
    std::fs::create_dir_all(&dir).expect("the batches directory");
    std::fs::write(dir.join("1-2.jws"), &left).expect("the file a crash left");
    assert_eq!(
        ingest(&consumer, &host, &ship_of(&host, &batches[0]))
            .expect("fork")
            .0
            .outcome,
        Outcome::Fork
    );
}

/// WP-7.7, after the review: a range held, signed again over the same records by another key of
/// the ring, is a conflicting transition, not an exact replay; its span is never added beside a
/// kept file another key signed.
#[test]
fn a_range_signed_again_by_another_key_is_a_fork() {
    let (host, wall, mono) = manual_host("ingest-other-key");
    let consumer = consumer_on(&host);
    let (producer, run, batches) = shipped(&host, 4, 2);
    drop(producer);
    for body in &batches {
        ingest(&consumer, &host, &ship_of(&host, body)).expect("ingested");
    }
    rotate_attest(&host, &wall, &mono);
    let original = batch::SealedBatch::decode(&batches[1])
        .expect("decoded")
        .envelope_unverified()
        .expect("an envelope");
    let resigned = forge_with(
        host.attest.as_ref(),
        &host,
        run,
        3,
        original.previous_head.clone(),
        vec![b"r2".to_vec(), b"r3".to_vec()],
        1,
        |envelope| *envelope = original.clone(),
    );
    assert_eq!(
        ingest(&consumer, &host, &ship_of(&host, &resigned))
            .expect("answered")
            .0
            .outcome,
        Outcome::Fork
    );
}

/// WP-7.7, after the review: a held batch file that does not read is the store's corruption, never
/// a fork the producer is blamed for.
#[test]
fn an_unreadable_held_file_is_corruption_not_a_fork() {
    let host = Host::new("ingest-unreadable-file");
    let consumer = consumer_on(&host);
    let (_producer, run, batches) = shipped(&host, 2, 2);
    let dir = consumer_run_dir(&host, &host, &run).join("batches");
    std::fs::create_dir_all(&dir).expect("the batches directory");
    std::fs::write(dir.join("1-2.jws"), b"not a batch").expect("a damaged file");
    assert!(matches!(
        ingest(&consumer, &host, &ship_of(&host, &batches[0])),
        Err(StreamError::Corruption(_))
    ));
    assert_eq!(
        consumer
            .forked(&ledger(1), host.identity.host_id())
            .expect("read"),
        None,
        "nothing is blamed on the producer"
    );
}

/// WP-5.3: a batch overlapping what is held keeps only its suffix.
#[test]
fn an_overlap_appends_only_its_suffix() {
    let host = Host::new("ingest-overlap");
    let consumer = consumer_on(&host);
    let (_producer, run, batches) = shipped(&host, 2, 2);
    ingest(&consumer, &host, &ship_of(&host, &batches[0])).expect("ok");
    let overlapping = forge(
        &host,
        run,
        2,
        record_digest_of("r0"),
        &["r1", "r2", "r3"],
        1,
    );
    assert_eq!(
        ingest(&consumer, &host, &ship_of(&host, &overlapping))
            .expect("ok")
            .0,
        Answer::of(Outcome::Ok, 4)
    );
    let records: Vec<(u64, String)> = consumer
        .read(&ledger(1), host.identity.host_id(), run, 1, 10)
        .expect("read")
        .records;
    assert_eq!(
        records,
        vec![
            (1, "r0".to_owned()),
            (2, "r1".to_owned()),
            (3, "r2".to_owned()),
            (4, "r3".to_owned())
        ]
    );
}

/// WP-5.3: a batch beyond the next sequence is `out_of_order` with the sequence to resend from,
/// and nothing of it is kept.
#[test]
fn a_batch_ahead_is_out_of_order_and_stores_nothing() {
    let host = Host::new("ingest-ahead");
    let consumer = consumer_on(&host);
    let (_producer, run, batches) = shipped(&host, 4, 2);
    let (answer, _) = ingest(&consumer, &host, &ship_of(&host, &batches[1])).expect("answered");
    assert_eq!(
        answer,
        Answer {
            outcome: Outcome::OutOfOrder,
            acked: 0,
            expected_seq: Some(1)
        }
    );
    let dir = consumer_run_dir(&host, &host, &run);
    assert!(!dir.join("batches").join("3-4.jws").exists());
    assert!(!dir.join("signers.cbor").exists());
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        0
    );
}

/// WP-5.3: a range below the oldest sequence retained is `gone`, never an exact replay.
#[test]
fn a_range_below_the_oldest_retained_is_gone() {
    let host = Host::new("ingest-gone");
    let consumer = consumer_on(&host);
    let (_producer, run, batches) = shipped(&host, 4, 2);
    ingest(&consumer, &host, &ship_of(&host, &batches[0])).expect("ok");
    ingest(&consumer, &host, &ship_of(&host, &batches[1])).expect("ok");
    drop(consumer);
    // What retention (WP-5.6) leaves: the bytes from 3 on.
    let dir = consumer_run_dir(&host, &host, &run);
    permguard_host_core::storage::write::replace_view(
        &permguard_host_core::storage::Dir::open(&dir).expect("the run"),
        "STATE",
        format::VIEW,
        &ConsumerState {
            acked: 4,
            oldest_retained: 3,
            opened: None,
        }
        .encode()
        .expect("encodes"),
    )
    .expect("written");
    let consumer = consumer_on(&host);
    assert_eq!(
        ingest(&consumer, &host, &ship_of(&host, &batches[0]))
            .expect("gone")
            .0,
        Answer::of(Outcome::Gone, 4)
    );
    assert_eq!(
        ingest(&consumer, &host, &ship_of(&host, &batches[1]))
            .expect("ok")
            .0,
        Answer::of(Outcome::Ok, 4)
    );
}

/// WP-5.3: a batch signed by a key the member's space did not register at the coordinator, or
/// whose statement does not hold its key, whose signature, membership, producer or resource is not
/// the task's, or whose epoch is above the lease's, is `unverifiable`; below it, `closed`; nothing
/// of any is kept.
#[test]
fn an_unverifiable_batch_stores_nothing() {
    let host = Host::new("ingest-unverifiable");
    let consumer = consumer_on(&host);
    let (producer, run, batches) = shipped(&host, 2, 2);
    let body = ship_of(&host, &batches[0]);
    let outcome =
        |answer: Result<(Answer, Option<Forked>), StreamError>| answer.expect("answered").0.outcome;
    // No key registered, or only another key.
    assert_eq!(
        outcome(ingest_at(&consumer, &host, &body, 1, Vec::new())),
        Outcome::Unverifiable
    );
    assert_eq!(
        outcome(ingest_at(&consumer, &host, &body, 1, vec![vec![9; 32]])),
        Outcome::Unverifiable
    );
    // Another member's statement, or a member shipping another's batch.
    let other = Host::new("ingest-other-member");
    assert_eq!(
        outcome(ingest_at(&consumer, &other, &body, 1, keys_of(&other))),
        Outcome::Unverifiable
    );
    let foreign = Ship {
        batch: batches[0].clone(),
        statement: permguard_host::keys::ring::statement_of(&other.attest)
            .expect("a statement")
            .encode()
            .expect("encodes"),
    }
    .encode()
    .expect("encodes");
    assert_eq!(
        outcome(ingest_at(&consumer, &host, &foreign, 1, keys_of(&host))),
        Outcome::Unverifiable
    );
    // A changed signature.
    let mut tampered = batch::SealedBatch::decode(&batches[0]).expect("decodes");
    // One character in the middle, always changed: a random signature may hold no given letter.
    let mut chars: Vec<char> = tampered.signature.signature.chars().collect();
    let middle = chars.len() / 2;
    chars[middle] = if chars[middle] == 'A' { 'B' } else { 'A' };
    tampered.signature.signature = chars.into_iter().collect();
    let tampered = ship_of(&host, &tampered.encode().expect("encodes"));
    assert_eq!(
        outcome(ingest(&consumer, &host, &tampered)),
        Outcome::Unverifiable
    );
    // Not a message, or a message of no batch.
    assert_eq!(
        outcome(ingest(&consumer, &host, b"not cbor")),
        Outcome::Unverifiable
    );
    // Another membership's batch.
    drop(producer);
    let other_membership = {
        let producer = host.sealer();
        producer
            .open_run(
                &ledger(2),
                Some(Fence {
                    membership_id: [6; 16],
                    ..fence(1)
                }),
            )
            .expect("opened");
        producer.append(&ledger(2), &"a".to_owned()).expect("a");
        match producer.seal(&ledger(2), 10).expect("sealed") {
            Sealing::Sealed { bytes, .. } => bytes,
            other => panic!("{other:?}"),
        }
    };
    let resource = ledger(2).to_string();
    let keys = keys_of(&host);
    let registered = move |public: &[u8]| keys.iter().any(|key| key.as_slice() == public);
    let shipping = Shipping {
        membership_id: MEMBERSHIP,
        epoch: 1,
        member: host.identity.host_id(),
        resource: &resource,
        registered: &registered,
    };
    assert_eq!(
        consumer
            .ingest(&shipping, &ship_of(&host, &other_membership))
            .expect("answered")
            .0
            .outcome,
        Outcome::Unverifiable
    );
    // Another resource than the task's.
    let shipping = Shipping {
        resource: "plane/data/tenant/platform/profile/native/zone/0a0a0a0a-0a0a-0a0a-0a0a-0a0a0a0a0a0a/ledger/09090909-0909-0909-0909-090909090909",
        ..shipping
    };
    assert_eq!(
        consumer
            .ingest(&shipping, &body)
            .expect("answered")
            .0
            .outcome,
        Outcome::Unverifiable
    );
    // A batch's epoch above the lease's is `unverifiable`.
    let ahead = forge(&host, run, 1, batch::GENESIS_HEAD.to_owned(), &["r0"], 3);
    assert_eq!(
        outcome(ingest_at(
            &consumer,
            &host,
            &ship_of(&host, &ahead),
            2,
            keys_of(&host)
        )),
        Outcome::Unverifiable
    );
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        0
    );
    assert!(
        !consumer_run_dir(&host, &host, &run)
            .join("batches")
            .exists()
    );
}

/// WP-5.3: the checks run in the documented order: a forked producer is `fork` before its batch
/// is read; a batch that does not verify is `unverifiable` before its epoch, range or retention
/// is judged.
#[test]
fn each_check_refuses_in_the_documented_order() {
    let host = Host::new("ingest-order");
    let consumer = consumer_on(&host);
    let (_producer, run, batches) = shipped(&host, 4, 2);
    // Ahead and stale, but not verifiable: `unverifiable`, not `out_of_order` nor `closed`.
    let mut tampered = batch::SealedBatch::decode(&batches[1]).expect("decodes");
    tampered.records.swap(0, 1);
    let tampered = ship_of(&host, &tampered.encode().expect("encodes"));
    assert_eq!(
        ingest_at(&consumer, &host, &tampered, 2, keys_of(&host))
            .expect("answered")
            .0
            .outcome,
        Outcome::Unverifiable
    );
    // Ahead and of an epoch no lease issued: `unverifiable` before `out_of_order`.
    assert_eq!(
        ingest_at(
            &consumer,
            &host,
            &ship_of(&host, &batches[1]),
            0,
            keys_of(&host)
        )
        .expect("answered")
        .0
        .outcome,
        Outcome::Unverifiable
    );
    // A forked producer: `fork`, even for a message that does not read.
    ingest(&consumer, &host, &ship_of(&host, &batches[0])).expect("ok");
    let differing = forge(
        &host,
        run,
        1,
        batch::GENESIS_HEAD.to_owned(),
        &["x0", "r1"],
        1,
    );
    ingest(&consumer, &host, &ship_of(&host, &differing)).expect("fork");
    assert_eq!(
        ingest(&consumer, &host, &ship_of(&host, b"garbage"))
            .expect("answered")
            .0
            .outcome,
        Outcome::Fork
    );
}

/// WP-5.3: a store that cannot keep a batch is an error, the handler's `deferred`; the retry,
/// the store back, is acknowledged.
#[test]
fn a_store_failure_is_deferred() {
    let host = Host::new("ingest-deferred");
    let consumer = consumer_on(&host);
    let (_producer, run, batches) = shipped(&host, 4, 2);
    ingest(&consumer, &host, &ship_of(&host, &batches[0])).expect("ok");
    let records = records_dir(&consumer_run_dir(&host, &host, &run));
    {
        let _failing = fault::inject_exact(segment(&records), Fault::Fsync);
        assert!(matches!(
            ingest(&consumer, &host, &ship_of(&host, &batches[1])),
            Err(StreamError::Storage(_))
        ));
    }
    // The same consumer: the failed run is opened again, its journal recovered.
    assert_eq!(
        ingest(&consumer, &host, &ship_of(&host, &batches[1]))
            .expect("ok")
            .0,
        Answer::of(Outcome::Ok, 4)
    );
    // The batch file and span the failed delivery left are the retry's: one span.
    let spans = consumer
        .spans(&ledger(1), host.identity.host_id(), run)
        .expect("spans");
    assert_eq!(spans.runs.len(), 1);
    assert_eq!(spans.runs[0].1.len(), 1);
}

/// WP-5.3: every outcome travels as its stable code; `expected_seq` comes with `out_of_order`
/// only; the message reads back as it was written.
#[test]
fn the_answers_carry_the_stable_codes() {
    use permguard_core::codes::stream;
    for (outcome, code) in [
        (Outcome::Ok, super::ingest::OK),
        (Outcome::OutOfOrder, stream::OUT_OF_ORDER),
        (Outcome::Fork, stream::FORK),
        (Outcome::Unverifiable, stream::UNVERIFIABLE),
        (Outcome::Gone, stream::GONE),
        (Outcome::Closed, stream::CLOSED),
    ] {
        assert_eq!(outcome.code(), code);
        let answer = Answer {
            outcome,
            acked: 7,
            expected_seq: (outcome == Outcome::OutOfOrder).then_some(8),
        };
        assert_eq!(
            Answer::decode(&answer.encode().expect("encodes")).expect("decodes"),
            answer
        );
    }
    let wrong = Answer {
        outcome: Outcome::Ok,
        acked: 1,
        expected_seq: Some(2),
    };
    assert!(Answer::decode(&wrong.encode().expect("encodes")).is_err());
    let ship = Ship {
        batch: b"batch".to_vec(),
        statement: b"statement".to_vec(),
    };
    assert_eq!(
        Ship::decode(&ship.encode().expect("encodes")).expect("decodes"),
        ship
    );
    assert!(Ship::decode(&vec![0u8; permguard_host::tasks::MAX_BODY_BYTES + 1]).is_err());
}

/// SEC-024, SEC-038: a batch the receiving Plane refuses on receipt, `ledger_not_held` for a zone
/// or a ledger it does not hold or a tenant fenced `deleting`, `tenant_fenced` under `suspended`,
/// is refused with that code and nothing of it is kept; one it takes is kept (Tenants on the
/// volume, Filed on receipt).
#[test]
fn sec_024_a_batch_the_receiving_plane_does_not_hold_is_refused_and_kept_nowhere() {
    use permguard_host::tasks::handler::{TaskContext, TaskHandler as _};
    struct Answering(Option<&'static str>);
    impl permguard_host::composition::RunReceipt for Answering {
        fn receives(
            &self,
            resource: &permguard_core::authz::Resource,
        ) -> Result<(), permguard_host::refusal::Refusal> {
            assert_eq!(
                resource.to_string(),
                ledger(1).to_string(),
                "the lease's resource"
            );
            match self.0 {
                None => Ok(()),
                Some(code) => Err(permguard_host::refusal::Refusal {
                    code,
                    reason: "refused".to_owned(),
                }),
            }
        }
    }
    let host = Host::new("ingest-unknown-zone");
    let (_producer, run, batches) = shipped(&host, 2, 2);
    let context = TaskContext {
        selector: permguard_core::authz::Selector::under(permguard_core::authz::Resource::host()),
        membership_id: MEMBERSHIP,
        task_id: "decisions".to_owned(),
        task_type: DECISIONS_SHIP.task_type,
        version: permguard_host::membership::contracts::DECISIONS_SHIP.version,
        epoch: 1,
        resource: ledger(1).to_string(),
        member: host.identity.host_id(),
        member_plane_id: [0x5a; 16],
        request_id: "r".to_owned(),
        limits: Limits {
            max_body_bytes: 1 << 20,
            max_concurrency: 1,
            max_rate_per_minute: 60,
            max_batch_records: 100,
            retention_seconds: 3600,
        },
        channel_binding: [0; 32],
    };
    let consumer = Arc::new(consumer_on(&host));
    let handler = |refused: Option<&'static str>| super::ingest::Ingest {
        receipt: Some(
            Arc::new(Answering(refused)) as Arc<dyn permguard_host::composition::RunReceipt>
        ),
        consumer: Arc::clone(&consumer),
        keys: Arc::new(Registered(keys_of(&host))),
    };
    for code in [
        permguard_core::codes::stream::LEDGER_NOT_HELD,
        permguard_core::codes::iam::TENANT_FENCED,
    ] {
        let refusal = handler(Some(code))
            .handle(&context, &ship_of(&host, &batches[0]))
            .expect_err("refused on receipt");
        assert_eq!(refusal.code, code);
        assert!(
            !consumer_run_dir(&host, &host, &run).exists(),
            "nothing of a batch refused {code} is kept"
        );
    }
    let answer = Answer::decode(
        &handler(None)
            .handle(&context, &ship_of(&host, &batches[0]))
            .expect("answered"),
    )
    .expect("decodes");
    assert_eq!(answer, Answer::of(Outcome::Ok, 2));
}

/// BUG-0399: a coordinator refuses `batch_rejected` a batch carrying more records than the
/// task's signed `max_batch_records`, keeping nothing of it; one within the bound is taken.
#[test]
fn a_batch_over_the_tasks_signed_record_bound_is_refused() {
    use permguard_host::tasks::handler::{TaskContext, TaskHandler as _};
    let host = Host::new("ingest-record-bound");
    let (_producer, run, batches) = shipped(&host, 2, 2);
    let context = |max_batch_records| TaskContext {
        selector: permguard_core::authz::Selector::under(permguard_core::authz::Resource::host()),
        membership_id: MEMBERSHIP,
        task_id: "decisions".to_owned(),
        task_type: DECISIONS_SHIP.task_type,
        version: permguard_host::membership::contracts::DECISIONS_SHIP.version,
        epoch: 1,
        resource: ledger(1).to_string(),
        member: host.identity.host_id(),
        member_plane_id: [0x5a; 16],
        request_id: "r".to_owned(),
        limits: Limits {
            max_body_bytes: 1 << 20,
            max_concurrency: 1,
            max_rate_per_minute: 60,
            max_batch_records,
            retention_seconds: 3600,
        },
        channel_binding: [0; 32],
    };
    let consumer = Arc::new(consumer_on(&host));
    let handler = super::ingest::Ingest {
        receipt: None,
        consumer: Arc::clone(&consumer),
        keys: Arc::new(Registered(keys_of(&host))),
    };
    let body = ship_of(&host, &batches[0]);
    let refused = handler
        .handle(&context(1), &body)
        .expect_err("over the bound");
    assert_eq!(refused.code, permguard_core::codes::stream::BATCH_REJECTED);
    assert!(
        refused.reason.contains("2 records") && refused.reason.contains("of 1"),
        "{}",
        refused.reason
    );
    assert!(
        !consumer_run_dir(&host, &host, &run).exists(),
        "nothing of a refused batch is kept"
    );
    assert_eq!(
        Answer::decode(
            &handler
                .handle(&context(2), &body)
                .expect("within the bound")
        )
        .expect("decodes"),
        Answer::of(Outcome::Ok, 2)
    );
}

/// WP-5.3: the handler answers through the session's incidents: a fork is reported with its
/// stream and sequence, and again on the next delivery; a store that cannot keep a batch is the
/// refusal `store_unavailable`.
#[test]
fn the_handler_reports_a_fork_and_defers_a_store_failure() {
    use permguard_host::tasks::handler::{Incidents, TaskContext, TaskHandler};
    struct Reported(Mutex<Vec<(String, u64)>>);
    impl Incidents for Reported {
        fn stream_forked(&self, stream: &str, at_seq: u64) -> Result<(), String> {
            self.0
                .lock()
                .expect("lock")
                .push((stream.to_owned(), at_seq));
            Ok(())
        }
    }
    let host = Host::new("ingest-handler");
    let (_producer, run, batches) = shipped(&host, 4, 2);
    let handler = super::ingest::Ingest {
        receipt: None,
        consumer: Arc::new(consumer_on(&host)),
        keys: Arc::new(Registered(keys_of(&host))),
    };
    let context = TaskContext {
        selector: permguard_core::authz::Selector::under(permguard_core::authz::Resource::host()),
        membership_id: MEMBERSHIP,
        task_id: "decisions".to_owned(),
        task_type: DECISIONS_SHIP.task_type,
        version: permguard_host::membership::contracts::DECISIONS_SHIP.version,
        epoch: 1,
        resource: ledger(1).to_string(),
        member: host.identity.host_id(),
        member_plane_id: [0x5a; 16],
        request_id: "r".to_owned(),
        limits: Limits {
            max_body_bytes: 1 << 20,
            max_concurrency: 1,
            max_rate_per_minute: 60,
            max_batch_records: 100,
            retention_seconds: 3600,
        },
        channel_binding: [0; 32],
    };
    let reported = Reported(Mutex::new(Vec::new()));
    let answer = |body: &[u8]| {
        Answer::decode(
            &handler
                .handle_with(&context, body, &reported)
                .expect("answered"),
        )
        .expect("decodes")
    };
    assert_eq!(
        answer(&ship_of(&host, &batches[0])),
        Answer::of(Outcome::Ok, 2)
    );
    // A store that cannot keep the next batch.
    let records = records_dir(&consumer_run_dir(&host, &host, &run));
    {
        let _failing = fault::inject_exact(segment(&records), Fault::Fsync);
        let refused = handler
            .handle_with(&context, &ship_of(&host, &batches[1]), &reported)
            .expect_err("deferred");
        assert_eq!(
            refused.code,
            permguard_core::codes::stream::STORE_UNAVAILABLE
        );
    }
    assert_eq!(
        answer(&ship_of(&host, &batches[1])),
        Answer::of(Outcome::Ok, 4)
    );
    // A fork: answered, reported; reported again on the next delivery.
    let differing = forge(&host, run, 3, record_digest_of("r1"), &["r2", "x3"], 1);
    assert_eq!(answer(&ship_of(&host, &differing)).outcome, Outcome::Fork);
    assert_eq!(answer(&ship_of(&host, &batches[0])).outcome, Outcome::Fork);
    let key = descriptor()
        .key(&ledger(1), host.identity.host_id())
        .expect("a key");
    let stream = format!("data/decisions/{}/{}", key.resource_component(), hex(&run));
    assert_eq!(
        reported.0.lock().expect("lock").clone(),
        vec![(stream.clone(), 4), (stream, 4)]
    );
    // Without a session's incidents, the fork is still answered.
    assert_eq!(
        Answer::decode(
            &handler
                .handle(&context, &ship_of(&host, &batches[0]))
                .expect("answered")
        )
        .expect("decodes")
        .outcome,
        Outcome::Fork
    );
}

/// WP-5.3, `req1-iam-community.md` Key registration ("Key rotation: the next registration in the
/// chain"): a run opened under an earlier epoch of the membership ships on after a rotation: its
/// batches under the replaced key verify as that key's registration registered it, those under
/// the new key as the next registration does, each with its span.
#[test]
fn a_run_ships_on_after_a_rotation_under_both_registered_keys() {
    let (host, wall, mono) = manual_host("ingest-rotation");
    let consumer = consumer_on(&host);
    let producer = host.sealer();
    let run = producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened")
        .run_id;
    for n in 0..4 {
        producer
            .append(&ledger(1), &format!("r{n}"))
            .expect("appended");
    }
    let old_keys = keys_of(&host);
    let old_statement = ship_of(&host, b"");
    let (.., first) = sealed(producer.seal(&ledger(1), 2).expect("sealed"));
    let (.., second) = sealed(producer.seal(&ledger(1), 2).expect("sealed"));
    rotate_attest(&host, &wall, &mono);
    producer
        .append(&ledger(1), &"r4".to_owned())
        .expect("appended");
    // The next registration's keys, beside the ones the replaced registration registered.
    let mut keys = keys_of(&host);
    assert_ne!(keys, old_keys);
    keys.extend(old_keys.iter().cloned());
    let with_old = |batch: &[u8]| {
        let mut ship = Ship::decode(&old_statement).expect("decodes");
        ship.batch = batch.to_vec();
        ship.encode().expect("encodes")
    };
    // The lease is at epoch 2 now; the run's fence is epoch 1.
    assert_eq!(
        ingest_at(&consumer, &host, &with_old(&first), 2, keys.clone())
            .expect("ok")
            .0,
        Answer::of(Outcome::Ok, 2)
    );
    assert_eq!(
        ingest_at(&consumer, &host, &with_old(&second), 2, keys.clone())
            .expect("ok")
            .0,
        Answer::of(Outcome::Ok, 4)
    );
    // The new key's batch, sealed at once, under the next registration's key.
    let (.., third) = sealed(producer.seal(&ledger(1), 2).expect("sealed"));
    assert_eq!(
        ingest_at(&consumer, &host, &ship_of(&host, &third), 2, keys.clone())
            .expect("ok")
            .0,
        Answer::of(Outcome::Ok, 5)
    );
    let spans = consumer
        .spans(&ledger(1), host.identity.host_id(), run)
        .expect("spans");
    assert_eq!(
        spans.runs[0]
            .1
            .iter()
            .map(|span| span.from_seq)
            .collect::<Vec<_>>(),
        vec![1, 5]
    );
    // The new key over a range the replaced one covers: a conflicting transition, a fork,
    // decided before any file of it is written.
    let conflicting = forge(&host, run, 3, record_digest_of("r1"), &["r2", "r3"], 1);
    let (answer, forked) =
        ingest_at(&consumer, &host, &ship_of(&host, &conflicting), 2, keys).expect("fork");
    assert_eq!(answer.outcome, Outcome::Fork);
    assert_eq!(forked.map(|forked| forked.at_seq), Some(3));
    assert_eq!(
        std::fs::read(
            consumer_run_dir(&host, &host, &run)
                .join("batches")
                .join("3-4.jws")
        )
        .expect("the first delivery's file"),
        second
    );
}

/// WP-5.3: frames written under a later claim of the volume are refused when the consumer opens
/// the run: a restored volume never answers for records it did not write.
#[test]
fn a_consumer_journal_of_a_later_claim_is_refused() {
    let host = Host::new("ingest-claim");
    let (_producer, run, batches) = shipped(&host, 2, 2);
    let at = |claim: u64| {
        Consumer::new(
            Arc::new(super::consumer::store::FileRuns::new(
                permguard_host_core::storage::Dir::open(
                    &host
                        .root
                        .join("spaces")
                        .join(SPACE.to_string())
                        .join(STREAMS)
                        .join("decisions")
                        .join("1")
                        .join("consumer"),
                )
                .expect("the consumer directory"),
                claim,
                permguard_host_core::storage::journal::DEFAULT_SEGMENT_BYTES,
            )),
            descriptor(),
            Text,
            Arc::clone(&host.time),
        )
    };
    std::fs::create_dir_all(
        host.root
            .join("spaces")
            .join(SPACE.to_string())
            .join(STREAMS)
            .join("decisions")
            .join("1")
            .join("consumer"),
    )
    .expect("the consumer directory");
    // Written under claim 7.
    let later = at(7);
    ingest(&later, &host, &ship_of(&host, &batches[0])).expect("ok");
    drop(later);
    // Opened under claim 3: the frames are ahead of the claim, refused.
    let refused = at(3).acked(&ledger(1), host.identity.host_id(), run);
    assert!(
        matches!(
            refused,
            Err(StreamError::Storage(
                permguard_host_core::storage::StorageError::ClaimBehindData { .. }
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(
        at(7)
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        2
    );
}

/// WP-5.3, after the mutants: a batch of another descriptor version, of a record the codec does
/// not read, or signed under another of the member's rings with that ring's statement and keys, is
/// `unverifiable`; below the oldest retained sequence no chain is compared; a span conflict over a
/// range with no batch file yet is still a fork.
#[test]
fn the_ingest_refuses_what_its_task_is_not_signed_with() {
    let (host, wall, mono) = manual_host("ingest-mutants");
    let consumer = consumer_on(&host);
    let producer = host.sealer();
    let run = producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened")
        .run_id;
    let genesis = batch::GENESIS_HEAD.to_owned();
    let outcome = |body: &[u8], keys: Vec<Vec<u8>>| {
        ingest_at(&consumer, &host, body, 1, keys)
            .expect("answered")
            .0
            .outcome
    };
    let version = forge_with(
        host.attest.as_ref(),
        &host,
        run,
        1,
        genesis.clone(),
        vec![b"r0".to_vec()],
        1,
        |envelope| envelope.descriptor_version = 2,
    );
    assert_eq!(
        outcome(&ship_of(&host, &version), keys_of(&host)),
        Outcome::Unverifiable
    );
    let unreadable = forge_with(
        host.attest.as_ref(),
        &host,
        run,
        1,
        genesis.clone(),
        vec![vec![0xff, 0xfe]],
        1,
        |_| {},
    );
    assert_eq!(
        outcome(&ship_of(&host, &unreadable), keys_of(&host)),
        Outcome::Unverifiable
    );
    // Signed under `host.operations`, with that ring's own statement and keys.
    let operations = forge_with(
        host.operations.as_ref(),
        &host,
        run,
        1,
        genesis.clone(),
        vec![b"r0".to_vec()],
        1,
        |_| {},
    );
    let operations_statement =
        permguard_host::keys::ring::statement_of(&host.operations).expect("a statement");
    let operations_keys = operations_statement
        .keys
        .iter()
        .filter_map(|text| serde_json::from_str::<permguard_core::keys::Jwk>(text).ok())
        .filter_map(|jwk| permguard_host::keys::bundle::public_of(&jwk))
        .map(|(_, public)| public)
        .collect();
    let body = Ship {
        batch: operations,
        statement: permguard_host::keys::ring::statement_of(&host.operations)
            .expect("a statement")
            .encode()
            .expect("encodes"),
    }
    .encode()
    .expect("encodes");
    assert_eq!(outcome(&body, operations_keys), Outcome::Unverifiable);
    producer.append(&ledger(1), &"r0".to_owned()).expect("r0");
    producer.append(&ledger(1), &"r1".to_owned()).expect("r1");
    let (.., first) = sealed(producer.seal(&ledger(1), 2).expect("sealed"));
    assert_eq!(
        outcome(&ship_of(&host, &first), keys_of(&host)),
        Outcome::Ok
    );
    // A span conflict over a range with no batch file yet: the new key over the old key's.
    for n in 2..4 {
        producer
            .append(&ledger(1), &format!("r{n}"))
            .expect("appended");
    }
    let (.., second) = sealed(producer.seal(&ledger(1), 2).expect("sealed"));
    assert_eq!(
        outcome(&ship_of(&host, &second), keys_of(&host)),
        Outcome::Ok
    );
    let mut keys = keys_of(&host);
    rotate_attest(&host, &wall, &mono);
    keys.extend(keys_of(&host));
    // The new key from 5, then over 3 alone, which the old key's span covers.
    let late = forge(&host, run, 5, record_digest_of("r3"), &["r4"], 1);
    assert_eq!(outcome(&ship_of(&host, &late), keys.clone()), Outcome::Ok);
    let conflicting = forge(&host, run, 3, record_digest_of("r1"), &["r2"], 1);
    assert_eq!(outcome(&ship_of(&host, &conflicting), keys), Outcome::Fork);
    assert!(
        !consumer_run_dir(&host, &host, &run)
            .join("batches")
            .join("3-3.jws")
            .exists()
    );
    // Below the oldest retained sequence, no chain is compared: a replay there answers `gone`,
    // one starting at it, whatever head it names, is compared record by record.
    let fresh = Host::new("ingest-retained");
    let consumer = consumer_on(&fresh);
    let (_producer, run, batches) = shipped(&fresh, 4, 2);
    ingest(&consumer, &fresh, &ship_of(&fresh, &batches[0])).expect("ok");
    ingest(&consumer, &fresh, &ship_of(&fresh, &batches[1])).expect("ok");
    drop(consumer);
    permguard_host_core::storage::write::replace_view(
        &permguard_host_core::storage::Dir::open(&consumer_run_dir(&fresh, &fresh, &run))
            .expect("the run"),
        "STATE",
        format::VIEW,
        &ConsumerState {
            acked: 4,
            oldest_retained: 3,
            opened: None,
        }
        .encode()
        .expect("encodes"),
    )
    .expect("written");
    let consumer = consumer_on(&fresh);
    let unanchored = forge(&fresh, run, 3, record_digest_of("not-r1"), &["r2"], 1);
    assert_eq!(
        ingest(&consumer, &fresh, &ship_of(&fresh, &unanchored))
            .expect("answered")
            .0,
        Answer::of(Outcome::Ok, 4)
    );
}

// ---- WP-5.4: fan-out acknowledgements ----

use permguard_host::composition::{StreamShipping, Subscribed};

/// A selector covering no stream: the tests' runs are fenced where they open, and a subscription
/// rolls none over (WP-6.1).
static NO_STREAM: std::sync::LazyLock<permguard_core::authz::Selector> =
    std::sync::LazyLock::new(|| permguard_core::authz::Selector::exactly(Resource::host()));

fn subscribed(task_id: &str, required: bool, epoch: u64) -> Subscribed<'_> {
    Subscribed {
        membership_id: MEMBERSHIP,
        task_type: DECISIONS_SHIP.task_type,
        task_id,
        required,
        epoch,
        selector: &NO_STREAM,
        coordinator_boot_id: None,
    }
}

/// Ships `subscription`'s due batches of `ledger(1)` into `consumer` as a coordinator would, the
/// member's registered keys `keys`, at the lease's `epoch`: answers the outcomes, in order.
fn pump(
    producer: &Producer<Text>,
    consumer: &Consumer<Text>,
    member: &Host,
    subscription: &Subscribed<'_>,
    keys: Vec<Vec<u8>>,
    epoch: u64,
) -> Vec<Outcome> {
    let mut outcomes = Vec::new();
    let resource = ledger(1).to_string();
    let due = producer.due(subscription).expect("due");
    if !due.contains(&resource) {
        return outcomes;
    }
    while let Some(shipment) = producer
        .next(subscription, &resource, 448 * 1024, u64::MAX)
        .expect("next")
    {
        let (answer, _) =
            ingest_at(consumer, member, &shipment.body, epoch, keys.clone()).expect("ingested");
        outcomes.push(answer.outcome);
        if !producer
            .answered(
                subscription,
                &resource,
                &shipment,
                &answer.encode().expect("encodes"),
            )
            .expect("answered")
        {
            break;
        }
    }
    outcomes
}

/// A member streaming `n` records on `ledger(1)` under the test fence, nothing sealed yet.
fn streaming(host: &Host, n: usize) -> (Producer<Text>, [u8; 16]) {
    let producer = host.sealer();
    let run = producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened")
        .run_id;
    for at in 0..n {
        producer
            .append(&ledger(1), &format!("r{at}"))
            .expect("appended");
    }
    (producer, run)
}

/// WP-5.4: each subscription keeps its own acknowledgement; `truncate_safe` is the least of the
/// required ones; the batch files at or below it are deleted, never one beyond; sealing goes on
/// after them.
#[test]
fn each_subscription_keeps_its_own_ack_and_truncate_safe_is_the_least_required() {
    let host = Host::new("fanout");
    let consumer = consumer_on(&host);
    let (producer, run) = streaming(&host, 4);
    let first = subscribed("decisions", true, 1);
    let second = subscribed("decisions-copy", true, 1);
    let optional = subscribed("decisions-tail", false, 1);
    producer.due(&second).expect("due");
    producer.due(&optional).expect("due");
    // The first ships everything; the second and the optional nothing yet.
    assert!(
        pump(&producer, &consumer, &host, &first, keys_of(&host), 1)
            .iter()
            .all(|outcome| *outcome == Outcome::Ok)
    );
    let ack = |task: &str| {
        producer
            .subscription(&ledger(1), &MEMBERSHIP, task)
            .expect("read")
            .expect("held")
            .acked(&run)
    };
    assert_eq!(
        (
            ack("decisions"),
            ack("decisions-copy"),
            ack("decisions-tail")
        ),
        (4, 0, 0)
    );
    assert_eq!(
        producer.truncate_safe(&ledger(1), &run).expect("safe"),
        Some(0)
    );
    let batches = host
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run));
    gc(&producer);
    assert!(
        batches.join("1-4.jws").exists(),
        "nothing is deleted beyond truncate_safe"
    );
    // The second catches up: everything is acknowledged by every required one.
    assert!(!pump(&producer, &consumer, &host, &second, keys_of(&host), 1).is_empty());
    assert_eq!(
        producer.truncate_safe(&ledger(1), &run).expect("safe"),
        Some(4)
    );
    gc(&producer);
    assert!(
        !batches.join("1-4.jws").exists(),
        "acknowledged by every required one"
    );
    assert_eq!(
        producer
            .state(&ledger(1))
            .expect("state")
            .expect("held")
            .acknowledged_seq,
        4
    );
    // The optional one, behind, never blocked it, and now cannot be served what is deleted.
    assert_eq!(ack("decisions-tail"), 0);
    let resource = ledger(1).to_string();
    assert!(
        producer
            .next(&optional, &resource, 448 * 1024, u64::MAX)
            .is_err()
    );
    // Sealing goes on after the deleted files.
    producer
        .append(&ledger(1), &"r4".to_owned())
        .expect("appended");
    assert_eq!(
        pump(&producer, &consumer, &host, &first, keys_of(&host), 1),
        vec![Outcome::Ok]
    );
    assert_eq!(ack("decisions"), 5);
}

/// WP-5.4: a required subscription that stays silent still blocks deletion; it is dropped only
/// when its task leaves the manifest.
#[test]
fn a_silent_required_subscription_still_blocks_until_its_task_leaves_the_manifest() {
    let host = Host::new("fanout-silent");
    let consumer = consumer_on(&host);
    let (producer, run) = streaming(&host, 2);
    let shipping = subscribed("decisions", true, 1);
    let silent = subscribed("decisions-copy", true, 1);
    producer.due(&silent).expect("due");
    pump(&producer, &consumer, &host, &shipping, keys_of(&host), 1);
    assert_eq!(
        producer.truncate_safe(&ledger(1), &run).expect("safe"),
        Some(0)
    );
    producer
        .retain(&MEMBERSHIP, &["decisions".to_owned()])
        .expect("retained");
    assert_eq!(
        producer
            .subscription(&ledger(1), &MEMBERSHIP, "decisions-copy")
            .expect("read"),
        None
    );
    assert_eq!(
        producer.truncate_safe(&ledger(1), &run).expect("safe"),
        Some(2)
    );
}

/// A subscription whose next batch its coordinator cannot verify is shown `paused`, with why, until
/// another answer comes (iteration 6, WP-04). One that waits for a rotation's registration ships by
/// itself; one sealed by a key the ring never held, as 0.4.4 left on a Host of several Data Planes,
/// is on no registration to come, and is named on the Host's health with its key, until its
/// membership ends and the next one takes what waited.
#[test]
fn a_subscription_that_waits_with_a_batch_nobody_verifies_is_shown_paused() {
    use permguard_host::composition::StreamAppender as _;
    use permguard_host::streams::Inspect as _;
    let (host, wall, mono) = manual_host("fanout-paused");
    let consumer = consumer_on(&host);
    let resource = ledger(1).to_string();
    let ship = subscribed("decisions", true, 1);
    let shown = |producer: &Producer<Text>| {
        let shown = producer.subscriptions(&resource).expect("read");
        assert_eq!(shown.len(), 1, "{shown:?}");
        (shown[0].state.clone(), shown[0].reason.clone())
    };
    let paused = (
        "paused".to_owned(),
        Some(permguard_core::codes::stream::UNVERIFIABLE.to_owned()),
    );
    let due = |producer: &Producer<Text>| {
        while producer.due(&ship).expect("due").is_empty() {
            wall.jump(1);
            mono.advance(Duration::from_secs(1));
        }
    };

    // Its own key, not registered there yet.
    let (producer, run) = streaming(&host, 1);
    assert_eq!(
        pump(&producer, &consumer, &host, &ship, Vec::new(), 1),
        vec![Outcome::Unverifiable]
    );
    assert_eq!(shown(&producer), paused);
    assert_eq!(
        producer.refused().expect("read"),
        Vec::new(),
        "it ships by itself once registered"
    );
    due(&producer);
    assert_eq!(
        pump(&producer, &consumer, &host, &ship, keys_of(&host), 2),
        vec![Outcome::Ok]
    );
    assert_eq!(shown(&producer), ("active".to_owned(), None));

    // Sealed under this ring, then opened again by a Plane whose own ring never held its key.
    producer
        .append(&ledger(1), &"next".to_owned())
        .expect("appended");
    let (_, first, last, bytes) = sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let kid = batch::SealedBatch::decode(&bytes)
        .expect("a batch")
        .kid()
        .expect("its key");
    drop(producer);
    let own = host.ring(permguard_host_core::rings::in_space(
        PlaneId::from_bytes([0x02; 16]),
        DATA_ATTEST,
    ));
    let producer = host
        .producer()
        .with_signer(Arc::clone(&own))
        .expect("the descriptor's ring");
    producer.due(&ship).expect("due");
    assert_eq!(
        shown(&producer),
        ("active".to_owned(), None),
        "learned at the next answer"
    );
    assert_eq!(
        pump(&producer, &consumer, &host, &ship, keys_in(&own), 3),
        vec![Outcome::Unverifiable]
    );
    assert_eq!(shown(&producer), paused);
    let refused = producer.refused().expect("read");
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0].membership_id, MEMBERSHIP);
    for part in [
        format!("batch {first}-{last} of run {}", hex(&run)),
        kid,
        permguard_core::codes::stream::UNVERIFIABLE.to_owned(),
        "its other tasks stop in between, and decisions are refused".to_owned(),
    ] {
        assert!(refused[0].state.contains(&part), "{part} in {refused:?}");
    }
    // The way out: the membership ends, and what it never acknowledged is carried into the run of
    // the next one, sealed again under this Plane's own ring.
    producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
    producer.retain(&MEMBERSHIP, &[]).expect("retained");
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let next = subscribed_by([6; 16], &covering, 4);
    assert_eq!(
        pump_under(&producer, &consumer, &host, &next, keys_in(&own)),
        vec![Outcome::Ok]
    );
    assert_eq!(shown(&producer), ("active".to_owned(), None));
    assert_eq!(producer.refused().expect("read"), Vec::new());
    let taken = producer
        .produced_runs(&ledger(1))
        .expect("read")
        .into_iter()
        .map(|taken| taken.run)
        .find(|taken| *taken != run)
        .expect("the run of the next membership");
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), taken)
            .expect("acked"),
        1,
        "the record that waited, and it alone"
    );
}

/// WP-5.4, F-08: a producer the coordinator refuses (`unverifiable`: its key is not registered
/// there yet) backs off; once its registration carries the key it ships by itself at a later
/// pass, no restart (`req1-iam-community.md` Key registration: a rotation's key verifies once its
/// registration is acknowledged); `fork` and `gone` stop it, an acknowledgement beyond what it
/// holds stops it as `ack_ahead`, a deferral backs it off.
#[test]
fn a_refused_producer_ships_once_approved_without_restart() {
    let (host, wall, mono) = manual_host("fanout-f08");
    let consumer = consumer_on(&host);
    let (producer, run) = streaming(&host, 3);
    let resource = ledger(1).to_string();
    let refused = subscribed("decisions", true, 1);
    // The other subscriptions exist from the start: a required one keeps every batch until it has
    // it.
    producer
        .due(&subscribed("decisions-copy", true, 2))
        .expect("due");
    producer
        .due(&subscribed("decisions-resend", true, 2))
        .expect("due");
    assert_eq!(
        pump(&producer, &consumer, &host, &refused, Vec::new(), 1),
        vec![Outcome::Unverifiable]
    );
    let held = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(held.state, SubscriptionState::Active, "never stopped");
    // Backed off: not due until its wait passes.
    assert!(producer.due(&refused).expect("due").is_empty());
    while producer.due(&refused).expect("due").is_empty() {
        wall.jump(1);
        mono.advance(Duration::from_secs(1));
    }
    // Registered: the key verifies, and the next pass ships.
    let approved = subscribed("decisions", true, 2);
    assert_eq!(
        pump(&producer, &consumer, &host, &approved, keys_of(&host), 2),
        vec![Outcome::Ok]
    );
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        3
    );
    assert!(
        producer.refused().expect("read").is_empty(),
        "approved, it ships and nothing is named"
    );
    // A deferral backs the subscription off: not due until its wait passes.
    producer
        .append(&ledger(1), &"r3".to_owned())
        .expect("appended");
    producer.deferred(&approved, &resource).expect("deferred");
    producer.deferred(&approved, &resource).expect("deferred");
    let mut waited = 0;
    while producer.due(&approved).expect("due").is_empty() {
        wall.jump(1);
        mono.advance(Duration::from_secs(1));
        waited += 1;
        assert!(waited <= 2, "a second deferral waits at most two seconds");
    }
    // An acknowledgement beyond what the producer holds stops it as `ack_ahead`.
    let shipment = producer
        .next(&approved, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let ahead = Answer::of(Outcome::Ok, 99).encode().expect("encodes");
    assert!(
        !producer
            .answered(&approved, &resource, &shipment, &ahead)
            .expect("answered")
    );
    assert_eq!(
        producer
            .subscription(&ledger(1), &MEMBERSHIP, "decisions")
            .expect("read")
            .expect("held")
            .state,
        SubscriptionState::Stopped {
            reason: permguard_core::codes::stream::ACK_AHEAD.to_owned()
        }
    );
    assert!(
        producer
            .refused()
            .expect("read")
            .iter()
            .any(|held| held.task_id == "decisions"
                && held.state == format!("stopped: {}", permguard_core::codes::stream::ACK_AHEAD)),
        "a stopped subscription is named until an operator acts"
    );
    // Stopped: never due again, whatever the epoch.
    assert!(
        producer
            .due(&subscribed("decisions", true, 9))
            .expect("due")
            .is_empty()
    );
    // A fork stops another subscription.
    let other = subscribed("decisions-copy", true, 2);
    producer.due(&other).expect("due");
    let shipment = producer
        .next(&other, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let fork = Answer::of(Outcome::Fork, 0).encode().expect("encodes");
    assert!(
        !producer
            .answered(&other, &resource, &shipment, &fork)
            .expect("answered")
    );
    assert_eq!(
        producer
            .subscription(&ledger(1), &MEMBERSHIP, "decisions-copy")
            .expect("read")
            .expect("held")
            .state,
        SubscriptionState::Stopped {
            reason: permguard_core::codes::stream::FORK.to_owned()
        }
    );
    // `out_of_order` resends from the consumer's next sequence.
    let resend = subscribed("decisions-resend", true, 2);
    producer.due(&resend).expect("due");
    let shipment = producer
        .next(&resend, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let behind = Answer {
        outcome: Outcome::OutOfOrder,
        acked: 0,
        expected_seq: Some(1),
    }
    .encode()
    .expect("encodes");
    assert!(
        producer
            .answered(&resend, &resource, &shipment, &behind)
            .expect("answered")
    );
    let again = producer
        .next(&resend, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    assert_eq!(again.first_seq, 1);
    assert_ne!(again.request_id, shipment.request_id, "a fresh request id");
}

/// WP-6.1 (owner decision of 2026-10-13): a subscription rolls a stream its task covers over to a
/// run carrying its fence, once per epoch; a stream it does not cover, a run another membership
/// fences and an older epoch are left alone.
#[test]
fn a_subscription_fences_the_streams_its_task_covers() {
    let host = Host::new("fence-on-ship");
    let producer = host.sealer();
    for n in [1, 2] {
        producer
            .append(&ledger(n), &"genesis".to_owned())
            .expect("appended");
    }
    let genesis = producer.open_run(&ledger(1), None).expect("a run");
    assert_eq!(
        genesis.fence, None,
        "a standalone Host opens its genesis run unfenced"
    );
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let shipping = Subscribed {
        selector: &covering,
        ..subscribed("decisions", true, 1)
    };
    assert!(
        producer.due(&shipping).expect("due").is_empty(),
        "the fenced successor holds nothing yet"
    );
    let fenced = producer.open_run(&ledger(1), None).expect("a run");
    assert_eq!(fenced.fence, Some(fence(1)));
    assert_eq!(
        fenced.predecessor.map(|end| end.run_id),
        Some(genesis.run_id),
        "a successor of the genesis run"
    );
    assert_eq!(
        producer.open_run(&ledger(2), None).expect("a run").fence,
        None,
        "a stream the task does not cover"
    );
    producer
        .append(&ledger(1), &"shipped".to_owned())
        .expect("appended");
    assert_eq!(
        producer.due(&shipping).expect("due"),
        vec![ledger(1).to_string()]
    );
    assert_eq!(
        producer.open_run(&ledger(1), None).expect("a run").run_id,
        fenced.run_id,
        "once per epoch"
    );
    // Another membership, and an older epoch of this one, leave the run alone.
    // Another membership's task of the same name, at a later epoch, still leaves it alone.
    let foreign = Subscribed {
        membership_id: [6; 16],
        epoch: 9,
        ..shipping
    };
    producer.due(&foreign).expect("due");
    let older = Subscribed {
        epoch: 0,
        ..shipping
    };
    producer.due(&older).expect("due");
    assert_eq!(
        producer.open_run(&ledger(1), None).expect("a run").run_id,
        fenced.run_id
    );
    // A new epoch of the same task: a successor naming it.
    let renewed = Subscribed {
        epoch: 2,
        ..shipping
    };
    producer.due(&renewed).expect("due");
    let successor = producer.open_run(&ledger(1), None).expect("a run");
    assert_eq!(successor.fence, Some(fence(2)));
    assert_ne!(successor.run_id, fenced.run_id);
    // A forked stream the task covers is left to its operator, and the others still ship.
    producer.report_fork(&ledger(2), 1).expect("reported");
    let forked = producer.open_run(&ledger(2), None).expect("a run");
    let everything = permguard_core::authz::Selector::under(Resource::plane("data"));
    let wide = Subscribed {
        selector: &everything,
        epoch: 3,
        ..shipping
    };
    producer
        .due(&wide)
        .expect("a forked stream does not stop the others");
    assert_eq!(
        producer.open_run(&ledger(1), None).expect("a run").fence,
        Some(fence(3))
    );
    assert_eq!(
        producer.open_run(&ledger(2), None).expect("a run"),
        forked,
        "not rolled over"
    );
    // A stream a subscription seen shipping covers opens its genesis run under its fence, so its
    // first records ship too (after the review).
    producer
        .append(&ledger(5), &"first".to_owned())
        .expect("appended");
    assert_eq!(
        producer.open_run(&ledger(5), None).expect("a run").fence,
        Some(fence(3))
    );
    assert!(
        producer
            .due(&wide)
            .expect("due")
            .contains(&ledger(5).to_string()),
        "the genesis run's record is due at once"
    );
    // A producer handed no ring seals nothing, so its pressure is unknown, never `None`.
    drop(producer);
    let unsealed = host.producer();
    unsealed
        .append(&ledger(3), &"r".to_owned())
        .expect("appended");
    assert!(
        permguard_host::composition::StreamAppender::pressure(&unsealed, &ledger(3), 1 << 30, 3600)
            .is_err()
    );
}

/// WP-6.1b: what a Plane reads of the consumer: its runs over a resource in the order they
/// opened, their records, the batch file covering a sequence, and where a run is held.
#[test]
fn the_consumer_answers_its_runs_records_and_batches() {
    use permguard_host::composition::StreamConsumerReads as _;

    let host = Host::new("consumer-reads");
    let consumer = consumer_on(&host);
    let (producer, first_run) = streaming(&host, 3);
    let shipping = subscribed("decisions", true, 1);
    assert!(
        pump(&producer, &consumer, &host, &shipping, keys_of(&host), 1)
            .iter()
            .all(|outcome| *outcome == Outcome::Ok)
    );
    // A second run of the same producer, shipped after the first.
    let second_run = producer
        .rollover(&ledger(1), Some(fence(1)))
        .expect("rolled over")
        .run_id;
    for at in 0..2 {
        producer
            .append(&ledger(1), &format!("s{at}"))
            .expect("appended");
    }
    assert!(
        pump(&producer, &consumer, &host, &shipping, keys_of(&host), 1)
            .iter()
            .all(|outcome| *outcome == Outcome::Ok)
    );
    let runs = consumer.runs(&ledger(1)).expect("runs");
    assert_eq!(
        runs.iter()
            .map(|run| (run.run, run.acked))
            .collect::<Vec<_>>(),
        vec![(first_run, 3), (second_run, 2)],
        "in the order they opened"
    );
    assert!(
        runs.iter()
            .all(|run| run.producer == host.identity.host_id())
    );
    assert!(consumer.runs(&ledger(2)).expect("runs").is_empty());
    let page = consumer
        .records(&ledger(1), &host.identity.host_id(), &first_run, 2, 10)
        .expect("records");
    assert_eq!(page.records, vec![(2, b"r1".to_vec()), (3, b"r2".to_vec())]);
    assert_eq!(page.low_watermark, None);
    // By position, as an index names them: each held sequence once, in order, and none past what
    // the run acknowledged.
    assert_eq!(
        consumer
            .records_at(
                &ledger(1),
                &host.identity.host_id(),
                &first_run,
                &[3, 1, 3, 9]
            )
            .expect("records"),
        vec![(1, b"r0".to_vec()), (3, b"r2".to_vec())]
    );
    let batch = consumer
        .batch(&ledger(1), &host.identity.host_id(), &second_run, 2)
        .expect("read")
        .expect("a batch covers it");
    let sealed = batch::SealedBatch::decode(&batch).expect("a batch file");
    let envelope = sealed.envelope_unverified().expect("an envelope");
    assert!((envelope.first_seq..=envelope.last_seq).contains(&2));
    assert_eq!(
        consumer
            .batch(&ledger(1), &host.identity.host_id(), &second_run, 9)
            .expect("read"),
        None
    );
    let platform = permguard_core::identifier::Tenant::Platform;
    assert_eq!(
        consumer
            .locate(platform, &host.identity.host_id(), &second_run)
            .expect("located"),
        Some(ledger(1))
    );
    // A run is located in its resource's tenant alone: another tenant holds none of it.
    assert_eq!(
        consumer
            .locate(
                permguard_core::identifier::Tenant::parse("2000000000000099").expect("a tenant"),
                &host.identity.host_id(),
                &second_run
            )
            .expect("read"),
        None,
        "the run of another tenant"
    );
    assert_eq!(
        consumer
            .locate(platform, &host.identity.host_id(), &[9; 16])
            .expect("read"),
        None
    );
    assert_eq!(
        consumer
            .locate(platform, &HostId::from_bytes([7; 16]), &second_run)
            .expect("read"),
        None,
        "the run of another producer"
    );
    // WP-6.2b: each run's signers, with what was acknowledged and the key that sealed them.
    let mut signers = consumer.signers(&ledger(1)).expect("signers");
    signers.sort_by_key(|run| run.run);
    let mut expected = vec![(first_run, 3), (second_run, 2)];
    expected.sort();
    assert_eq!(
        signers
            .iter()
            .map(|run| (run.run, run.acked))
            .collect::<Vec<_>>(),
        expected
    );
    for run in &signers {
        assert_eq!(run.producer, host.identity.host_id());
        assert_eq!(run.spans.len(), 1, "one key sealed the run");
        assert_eq!(run.spans[0].0, 1, "from its first sequence");
        assert_eq!(run.spans[0].1, envelope_kid(&sealed));
        assert!(run.spans[0].2.contains("\"kty\""), "the key itself");
    }
    assert!(consumer.signers(&ledger(2)).expect("signers").is_empty());
    // WP-6.2c1: the statement each batch was verified under, kept verbatim, and when the last
    // batch was admitted.
    let kid = envelope_kid(&sealed);
    let kept = consumer
        .statement(&ledger(1), &host.identity.host_id(), &first_run, &kid)
        .expect("read")
        .expect("the statement the batches were verified under");
    let statement =
        permguard_host_core::statement::RingStatement::decode(&kept).expect("a statement");
    assert!(statement.keys.iter().any(|text| text.contains(&kid)));
    assert_eq!(
        consumer
            .statement(
                &ledger(1),
                &host.identity.host_id(),
                &first_run,
                "no-such-key"
            )
            .expect("read"),
        None
    );
    assert_eq!(
        consumer
            .statement(&ledger(1), &host.identity.host_id(), &[9; 16], &kid)
            .expect("read"),
        None,
        "a run not held"
    );
    assert!(
        consumer
            .admitted_at(&ledger(1), &host.identity.host_id(), &second_run)
            .expect("read")
            .is_some()
    );
    assert_eq!(
        consumer
            .admitted_at(&ledger(1), &host.identity.host_id(), &[9; 16])
            .expect("read"),
        None
    );
    // After the review: a statement a crash left half-published is skipped, and of two naming the
    // key, the later epoch's is answered.
    let dir = statements_dir(&host.root, &first_run);
    std::fs::write(dir.join(".tmp-0123456789abcdef"), b"half").expect("planted");
    let mut later = statement.clone();
    later.epoch += 1;
    let bytes = later.encode().expect("encodes");
    // Named to list before the first, so the epoch decides and not the order.
    std::fs::write(dir.join("0000-later.cbor"), &bytes).expect("planted");
    assert_eq!(
        consumer
            .statement(&ledger(1), &host.identity.host_id(), &first_run, &kid)
            .expect("read"),
        Some(bytes)
    );
}

/// The `statements/` directory of the consumer run `run`, found below `root`.
fn statements_dir(root: &std::path::Path, run: &[u8; 16]) -> PathBuf {
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("a directory").flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if path.file_name().is_some_and(|name| name == "statements")
                && path
                    .parent()
                    .and_then(|parent| parent.file_name())
                    .is_some_and(|name| name.to_string_lossy() == hex(run))
            {
                return path;
            }
            pending.push(path);
        }
    }
    panic!("no statements directory for the run");
}

/// The key a sealed batch names.
fn envelope_kid(sealed: &batch::SealedBatch) -> String {
    sealed.kid().expect("a kid")
}

/// WP-5.4, F-11: pressure counts only what no required subscription acknowledged: a stream
/// whose subscriptions acknowledged everything is neither full nor expired after 48 hours; one
/// behind is full past its byte bound and expired past its age bound.
#[test]
fn pressure_counts_only_the_unacknowledged() {
    let (host, wall, mono) = manual_host("fanout-f11");
    let consumer = consumer_on(&host);
    let (producer, _run) = streaming(&host, 3);
    let bounds = PressureBounds {
        max_bytes: 6,
        max_age_secs: 3600,
    };
    // No subscription yet: nothing is owed.
    assert_eq!(
        producer.pressure(&ledger(1), bounds).expect("pressure"),
        None
    );
    let shipping = subscribed("decisions", true, 1);
    producer.due(&shipping).expect("due");
    assert_eq!(
        producer.pressure(&ledger(1), bounds).expect("pressure"),
        Some(permguard_core::codes::stream::SPOOL_FULL)
    );
    let loose = PressureBounds {
        max_bytes: 1 << 20,
        max_age_secs: 3600,
    };
    sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    assert_eq!(
        producer.pressure(&ledger(1), loose).expect("pressure"),
        None
    );
    // BUG-0119: the measure says what it counted, so a writer can add what it appends since.
    let measured = producer
        .measure_pressure(&ledger(1), loose)
        .expect("measured");
    assert_eq!(measured.verdict, None);
    assert!(
        measured.unacknowledged_bytes.is_some_and(|bytes| bytes > 0),
        "{measured:?}"
    );
    assert!(measured.oldest_unacknowledged_at.is_some(), "{measured:?}");
    wall.jump(3601);
    mono.advance(Duration::from_secs(3601));
    assert_eq!(
        producer.pressure(&ledger(1), loose).expect("pressure"),
        Some(permguard_core::codes::stream::AGE_EXPIRY)
    );
    // Shipped and acknowledged: then idle for 48 hours.
    assert_eq!(
        pump(&producer, &consumer, &host, &shipping, keys_of(&host), 1),
        vec![Outcome::Ok]
    );
    wall.jump(48 * 3600);
    mono.advance(Duration::from_secs(48 * 3600));
    assert_eq!(
        producer.pressure(&ledger(1), bounds).expect("pressure"),
        None
    );
    assert_eq!(
        producer.pressure(&ledger(1), loose).expect("pressure"),
        None
    );
}

/// WP-5.4, after the review: a crash between the pruned mark and the deletion of the files below
/// it leaves files every reader skips, sealing and shipping go on, and the next truncation
/// deletes them.
#[test]
fn files_a_crash_left_below_the_pruned_mark_are_skipped_then_deleted() {
    let host = Host::new("fanout-crash");
    let consumer = consumer_on(&host);
    let (producer, run) = streaming(&host, 2);
    let shipping = subscribed("decisions", true, 1);
    producer.due(&shipping).expect("due");
    let batches = host
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run));
    // Seal and keep a copy of the batch the truncation will delete.
    sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let copy = std::fs::read(batches.join("1-2.jws")).expect("the batch");
    assert_eq!(
        pump(&producer, &consumer, &host, &shipping, keys_of(&host), 1),
        vec![Outcome::Ok]
    );
    assert!(
        batches.join("1-2.jws").exists(),
        "shipping deletes nothing (WP-5.6b)"
    );
    gc(&producer);
    assert!(!batches.join("1-2.jws").exists());
    // The crash: the mark written, the file not yet deleted.
    std::fs::write(batches.join("1-2.jws"), &copy).expect("restored");
    drop(producer);
    let producer = host.sealer();
    producer
        .append(&ledger(1), &"r2".to_owned())
        .expect("appended");
    assert_eq!(
        pump(&producer, &consumer, &host, &shipping, keys_of(&host), 1),
        vec![Outcome::Ok]
    );
    gc(&producer);
    assert!(
        !batches.join("1-2.jws").exists(),
        "the next pass deleted it"
    );
    // A file straddling the mark is refused.
    drop(producer);
    std::fs::write(batches.join("3-4.jws"), &copy).expect("written");
    assert!(matches!(
        host.sealer().seal(&ledger(1), 10),
        Err(StreamError::Corruption(_))
    ));
}

/// WP-5.4, after the review: a run is blocked only by the required subscriptions of the membership
/// fencing it, the only ones it is ever shipped to.
#[test]
fn only_the_fencing_memberships_subscriptions_block_a_run() {
    let host = Host::new("fanout-fence");
    let consumer = consumer_on(&host);
    let (producer, first_run) = streaming(&host, 2);
    let first = subscribed("decisions", true, 1);
    producer.due(&first).expect("due");
    pump(&producer, &consumer, &host, &first, keys_of(&host), 1);
    // The stream moves to another membership, whose required subscription never sees the first
    // run.
    let other_membership = [6; 16];
    producer
        .rollover(
            &ledger(1),
            Some(Fence {
                membership_id: other_membership,
                ..fence(1)
            }),
        )
        .expect("rolled over");
    producer
        .append(&ledger(1), &"s0".to_owned())
        .expect("appended");
    let other = Subscribed {
        membership_id: other_membership,
        ..subscribed("decisions", true, 1)
    };
    producer.due(&other).expect("due");
    assert_eq!(
        producer
            .truncate_safe(&ledger(1), &first_run)
            .expect("safe"),
        Some(2)
    );
}

/// WP-5.4, after the review: an acknowledgement below the one recorded stops the subscription as
/// `ack_behind` and moves nothing back; one beyond what was sealed is `ack_ahead`; one short of
/// the batch sent ships no further this pass.
#[test]
fn an_acknowledgement_never_moves_back_nor_past_what_was_sealed() {
    let host = Host::new("fanout-backwards");
    let consumer = consumer_on(&host);
    let (producer, run) = streaming(&host, 4);
    let resource = ledger(1).to_string();
    let shipping = subscribed("decisions", true, 1);
    producer.due(&shipping).expect("due");
    pump(&producer, &consumer, &host, &shipping, keys_of(&host), 1);
    assert_eq!(
        producer
            .state(&ledger(1))
            .expect("state")
            .expect("held")
            .acknowledged_seq,
        4
    );
    producer
        .append(&ledger(1), &"r4".to_owned())
        .expect("appended");
    let shipment = producer
        .next(&shipping, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let behind = Answer {
        outcome: Outcome::OutOfOrder,
        acked: 1,
        expected_seq: Some(2),
    }
    .encode()
    .expect("encodes");
    assert!(
        !producer
            .answered(&shipping, &resource, &shipment, &behind)
            .expect("answered")
    );
    let held = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(
        held.state,
        SubscriptionState::Stopped {
            reason: permguard_core::codes::stream::ACK_BEHIND.to_owned()
        }
    );
    assert_eq!(held.acked(&run), 4);
    assert_eq!(
        producer
            .state(&ledger(1))
            .expect("state")
            .expect("held")
            .acknowledged_seq,
        4
    );
    // Beyond what was sealed, though within the records: `ack_ahead`.
    let ahead = subscribed("decisions-ahead", true, 1);
    let fresh = Host::new("fanout-ahead");
    let (producer, _run) = streaming(&fresh, 4);
    producer.due(&ahead).expect("due");
    sealed(producer.seal(&ledger(1), 2).expect("sealed"));
    let shipment = producer
        .next(&ahead, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let past = Answer::of(Outcome::Ok, 3).encode().expect("encodes");
    assert!(
        !producer
            .answered(&ahead, &resource, &shipment, &past)
            .expect("answered")
    );
    assert_eq!(
        producer
            .subscription(&ledger(1), &MEMBERSHIP, "decisions-ahead")
            .expect("read")
            .expect("held")
            .state,
        SubscriptionState::Stopped {
            reason: permguard_core::codes::stream::ACK_AHEAD.to_owned()
        }
    );
    // Short of the batch sent: no further this pass, the ack kept.
    let short = subscribed("decisions-short", true, 1);
    producer.due(&short).expect("due");
    let shipment = producer
        .next(&short, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    assert_eq!((shipment.first_seq, shipment.last_seq), (1, 2));
    let partial = Answer::of(Outcome::Ok, 1).encode().expect("encodes");
    assert!(
        !producer
            .answered(&short, &resource, &shipment, &partial)
            .expect("answered")
    );
}

/// WP-5.4, after the review: an immutable batch sealed for a wider bound than a subscription's
/// task allows stops that subscription as `unshippable` instead of failing every pass.
#[test]
fn a_batch_over_a_subscriptions_bound_stops_it_as_unshippable() {
    let host = Host::new("fanout-oversized");
    let producer = host.sealer();
    producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened");
    for n in 0..3 {
        producer
            .append(&ledger(1), &format!("{n}").repeat(3000))
            .expect("appended");
    }
    let narrow = subscribed("decisions", true, 1);
    producer.due(&narrow).expect("due");
    sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    let resource = ledger(1).to_string();
    assert_eq!(
        producer
            .next(&narrow, &resource, 8 * 1024, u64::MAX)
            .expect("next"),
        None
    );
    assert_eq!(
        producer
            .subscription(&ledger(1), &MEMBERSHIP, "decisions")
            .expect("read")
            .expect("held")
            .state,
        SubscriptionState::Stopped {
            reason: permguard_core::codes::stream::UNSHIPPABLE.to_owned()
        }
    );
    // BUG-0441: the status says this member stopped it, not the coordinator.
    use permguard_host::composition::StreamShipping as _;
    let refused = producer.refused().expect("read");
    assert!(
        refused.iter().any(|held| held
            .state
            .starts_with("stopped: unshippable, by this member")),
        "{refused:?}"
    );
}

/// BUG-0441: a ship task whose `max_body_bytes` is the floor its invitation, join and approval
/// hold it to carries a batch of one record at the decision stream's bound with the ring
/// statement it travels with.
#[test]
fn a_ship_task_at_its_floor_carries_a_batch_of_one_record_at_the_streams_bound() {
    let host = Host::new("ship-floor");
    let cap = usize::try_from(permguard_core::config::DECISIONS_STREAM_MAX_RECORD_BYTES)
        .expect("in range");
    let mut capped = descriptor();
    capped.max_record_bytes = u32::try_from(cap).expect("in range");
    let producer = host
        .streams()
        .register_producer(SPACE, capped, Text)
        .expect("registered")
        .with_signer(Arc::clone(&host.attest))
        .expect("the descriptor's ring");
    producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened");
    producer
        .append(&ledger(1), &"x".repeat(cap))
        .expect("a record at the stream's bound");
    let floor = permguard_host::tasks::shipping::ship_floor(
        permguard_host_core::rings::DATA_ATTEST,
        permguard_core::config::DECISIONS_STREAM_MAX_RECORD_BYTES,
    );
    assert!(
        floor <= permguard_host::tasks::MAX_BODY_BYTES as u64,
        "{floor}: a frame carries it"
    );
    let resource = ledger(1).to_string();
    let task = subscribed("decisions", true, 1);
    producer.due(&task).expect("due");
    let shipment = producer
        .next(&task, &resource, floor, u64::MAX)
        .expect("next")
        .expect("shipped at the floor");
    assert_eq!((shipment.first_seq, shipment.last_seq), (1, 1));
    assert!(
        shipment.body.len() as u64 <= floor,
        "{} over {floor}",
        shipment.body.len()
    );
}

/// BUG-0399: the task's signed `max_batch_records` bounds the batches sealed for it, and a batch
/// already sealed over it stops the subscription as one over its bytes does.
#[test]
fn a_subscriptions_signed_record_bound_sizes_its_batches() {
    let host = Host::new("fanout-records");
    let producer = host.sealer();
    producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened");
    for n in 0..5 {
        producer
            .append(&ledger(1), &format!("r{n}"))
            .expect("appended");
    }
    let resource = ledger(1).to_string();
    let bounded = subscribed("decisions", true, 1);
    producer.due(&bounded).expect("due");
    let mut spans = Vec::new();
    while let Some(shipment) = producer
        .next(&bounded, &resource, 448 * 1024, 2)
        .expect("next")
    {
        spans.push((shipment.first_seq, shipment.last_seq));
        let ok = Answer::of(Outcome::Ok, shipment.last_seq)
            .encode()
            .expect("encodes");
        if !producer
            .answered(&bounded, &resource, &shipment, &ok)
            .expect("answered")
        {
            break;
        }
    }
    assert_eq!(spans, vec![(1, 2), (3, 4), (5, 5)]);

    // A batch sealed for a wider bound is never sent to this one.
    let host = Host::new("fanout-records-wide");
    let producer = host.sealer();
    producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened");
    for n in 0..3 {
        producer
            .append(&ledger(1), &format!("r{n}"))
            .expect("appended");
    }
    let narrow = subscribed("decisions", true, 1);
    producer.due(&narrow).expect("due");
    sealed(producer.seal(&ledger(1), 10).expect("sealed"));
    assert_eq!(
        producer
            .next(&narrow, &resource, 448 * 1024, 2)
            .expect("next"),
        None
    );
    assert_eq!(
        producer
            .subscription(&ledger(1), &MEMBERSHIP, "decisions")
            .expect("read")
            .expect("held")
            .state,
        SubscriptionState::Stopped {
            reason: permguard_core::codes::stream::UNSHIPPABLE.to_owned()
        }
    );
}

/// WP-5.4, after the mutants: deletion stops at `truncate_safe` exactly; STATE's acknowledgement
/// never moves back when a required subscription joins; a subscription held off is not due; a
/// stream fenced by another membership is not due.
#[test]
fn the_bounds_of_what_is_due_and_deleted_are_exact() {
    let (host, wall, mono) = manual_host("fanout-exact");
    let consumer = consumer_on(&host);
    let (producer, run) = streaming(&host, 3);
    let resource = ledger(1).to_string();
    let first = subscribed("decisions", true, 1);
    let second = subscribed("decisions-copy", true, 1);
    producer.due(&first).expect("due");
    producer.due(&second).expect("due");
    sealed(producer.seal(&ledger(1), 2).expect("sealed"));
    sealed(producer.seal(&ledger(1), 2).expect("sealed"));
    pump(&producer, &consumer, &host, &first, keys_of(&host), 1);
    // The second takes only the first batch: `truncate_safe` is 2, and 3-3 stays.
    let shipment = producer
        .next(&second, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    assert_eq!(shipment.last_seq, 2);
    let ok = Answer::of(Outcome::Ok, 2).encode().expect("encodes");
    producer
        .answered(&second, &resource, &shipment, &ok)
        .expect("answered");
    let batches = host
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run));
    gc(&producer);
    assert!(!batches.join("1-2.jws").exists());
    assert!(
        batches.join("3-3.jws").exists(),
        "one past truncate_safe stays"
    );
    assert_eq!(
        producer
            .state(&ledger(1))
            .expect("state")
            .expect("held")
            .acknowledged_seq,
        2
    );
    // A required subscription joins: nothing moves back.
    producer
        .due(&subscribed("decisions-late", true, 1))
        .expect("due");
    producer
        .append(&ledger(1), &"r3".to_owned())
        .expect("appended");
    pump(&producer, &consumer, &host, &first, keys_of(&host), 1);
    assert_eq!(
        producer
            .state(&ledger(1))
            .expect("state")
            .expect("held")
            .acknowledged_seq,
        2
    );
    // Held off: not due until the wait passes.
    let now = host.time.now_secs();
    producer.hold_off(&resource, &second, now + 10);
    assert!(producer.due(&second).expect("due").is_empty());
    wall.jump(11);
    mono.advance(Duration::from_secs(11));
    assert_eq!(producer.due(&second).expect("due"), vec![resource.clone()]);
    // Another membership's subscription: the stream is not fenced by it.
    let foreign = Subscribed {
        membership_id: [6; 16],
        ..subscribed("decisions", true, 1)
    };
    assert!(producer.due(&foreign).expect("due").is_empty());
}

/// WP-5.8: STATE's `unshipped` mark round-trips under label 10, and a mark whose tail is
/// acknowledged is refused.
#[test]
fn a_state_carries_its_unshipped_mark_and_refuses_a_shipped_one() {
    let state = |unshipped| state::State {
        run_id: [1; 16],
        run_statement_digest: [2; 32],
        next_seq: 9,
        durable_seq: 8,
        signed_seq: 8,
        acknowledged_seq: 3,
        oldest_retained_seq: 1,
        pending_successor: None,
        forked_at_seq: None,
        unshipped,
        base: None,
    };
    let marked = state(Some(state::Unshipped {
        tail: 8,
        truncate_safe: 3,
        run: [1; 16],
    }));
    let bytes = marked.encode().expect("encodes");
    assert_eq!(state::State::decode(&bytes).expect("decodes"), marked);
    let unmarked = state(None).encode().expect("encodes");
    assert_eq!(
        state::State::decode(&unmarked).expect("decodes").unshipped,
        None,
        "a STATE written before the mark existed reads without one"
    );
    let shipped = state(Some(state::Unshipped {
        tail: 3,
        truncate_safe: 3,
        run: [1; 16],
    }))
    .encode()
    .expect("encodes");
    assert!(matches!(
        state::State::decode(&shipped),
        Err(StreamError::Invalid(_))
    ));
}

/// WP-5.8: a stream behind its required subscription is marked `unshipped` as an incomplete
/// drain leaves it; the mark survives a reopen and a rollover, stays while the drain's tail is
/// not acknowledged, reports what is, and goes once the tail is shipped. An optional
/// subscription marks nothing.
#[test]
fn an_incomplete_drain_marks_the_streams_behind_and_shipping_settles_them() {
    let host = Host::new("unshipped");
    let consumer = consumer_on(&host);
    let (producer, run) = streaming(&host, 3);
    let resource = ledger(1).to_string();
    let optional = subscribed("decisions-optional", false, 1);
    producer.due(&optional).expect("due");
    assert!(
        producer.behind().expect("behind").is_empty(),
        "an optional subscription owes nothing"
    );
    let shipping = subscribed("decisions", true, 1);
    producer.due(&shipping).expect("due");
    let behind = producer.behind().expect("behind");
    let expected = permguard_host::composition::Unshipped {
        stream: "data/decisions".to_owned(),
        resource: resource.clone(),
        tail: 3,
        truncate_safe: 0,
    };
    assert_eq!(behind, vec![expected.clone()]);
    assert!(
        producer.settle_unshipped().expect("settled").is_empty(),
        "behind but not marked: no drain left it"
    );
    assert_eq!(
        producer.mark_unshipped().expect("marked"),
        vec![expected.clone()]
    );

    // Reopened: the mark is STATE's, and records appended since do not move its tail.
    drop(producer);
    let producer = host.sealer();
    producer
        .append(&ledger(1), &"r3".to_owned())
        .expect("appended");
    assert_eq!(
        producer.unshipped_on(&shipping, &resource).expect("read"),
        Some(expected.clone())
    );
    assert_eq!(
        producer.unshipped_on(&optional, &resource).expect("read"),
        Some(expected.clone()),
        "the mark is the stream's, whichever task asks"
    );

    // Acknowledged short of the tail: the mark stays and reports what is acknowledged.
    producer.due(&shipping).expect("due");
    let shipment = producer
        .next(&shipping, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let short = Answer {
        outcome: Outcome::Ok,
        acked: 2,
        expected_seq: None,
    }
    .encode()
    .expect("encodes");
    producer
        .answered(&shipping, &resource, &shipment, &short)
        .expect("answered");
    assert_eq!(
        producer.settle_unshipped().expect("settled"),
        vec![permguard_host::composition::Unshipped {
            truncate_safe: 2,
            ..expected.clone()
        }]
    );

    // A rollover keeps it: the old run is still behind.
    producer
        .rollover(&ledger(1), Some(fence(1)))
        .expect("rolled over");
    assert_eq!(producer.settle_unshipped().expect("settled").len(), 1);
    assert_eq!(
        producer.truncate_safe(&ledger(1), &run).expect("safe"),
        Some(2)
    );

    // Shipped through the tail: the mark goes, and STATE no longer holds it.
    let outcomes = pump(&producer, &consumer, &host, &shipping, keys_of(&host), 1);
    assert!(
        outcomes.iter().all(|outcome| *outcome == Outcome::Ok),
        "{outcomes:?}"
    );
    assert!(producer.settle_unshipped().expect("settled").is_empty());
    assert!(
        producer.behind().expect("behind").is_empty(),
        "a stream acknowledged through its end is behind nothing"
    );
    assert_eq!(
        producer_state(&host).unshipped,
        None,
        "the settle removed the mark from STATE itself"
    );
    drop(producer);
    let producer = host.sealer();
    assert_eq!(
        producer.unshipped_on(&shipping, &resource).expect("read"),
        None
    );
}

/// The producer STATE of `ledger(1)`, as the volume holds it.
fn producer_state(host: &Host) -> state::State {
    state::State::decode(
        &permguard_host_core::storage::write::read_view(
            &permguard_host_core::storage::Dir::open(&host.producer_dir(&ledger(1)))
                .expect("the stream"),
            "STATE",
            format::VIEW,
        )
        .expect("read")
        .expect("a STATE"),
    )
    .expect("decodes")
}

/// WP-5.8, after the review: the marked run owes only the drain's tail, never the records
/// appended to it since.
#[test]
fn a_mark_goes_once_its_tail_is_acknowledged_whatever_was_appended_since() {
    let host = Host::new("unshipped-tail");
    let (producer, _run) = streaming(&host, 3);
    let resource = ledger(1).to_string();
    let shipping = subscribed("decisions", true, 1);
    producer.due(&shipping).expect("due");
    producer.mark_unshipped().expect("marked");
    producer
        .append(&ledger(1), &"r3".to_owned())
        .expect("appended");
    producer.due(&shipping).expect("due");
    let shipment = producer
        .next(&shipping, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let through_tail = Answer {
        outcome: Outcome::Ok,
        acked: 3,
        expected_seq: None,
    }
    .encode()
    .expect("encodes");
    producer
        .answered(&shipping, &resource, &shipment, &through_tail)
        .expect("answered");
    assert_eq!(
        producer.behind().expect("behind").len(),
        1,
        "record 4 is owed"
    );
    assert!(
        producer.settle_unshipped().expect("settled").is_empty(),
        "the drain's tail is shipped"
    );
}

/// WP-5.8, after the review: a mark holds every run before its own to that run's end, whatever
/// membership fences it: the newest run shipped does not clear it while an older one, fenced to
/// another membership, is behind; runs opened after the drain owe it nothing.
#[test]
fn a_mark_waits_for_every_older_run_whichever_membership_fences_it() {
    let host = Host::new("unshipped-runs");
    let consumer = consumer_on(&host);
    let (producer, first_run) = streaming(&host, 3);
    let resource = ledger(1).to_string();
    let first = subscribed("decisions", true, 1);
    producer.due(&first).expect("due");
    // The stream moves to another membership before the first is shipped.
    let other_membership = [6; 16];
    producer
        .rollover(
            &ledger(1),
            Some(Fence {
                membership_id: other_membership,
                ..fence(1)
            }),
        )
        .expect("rolled over");
    producer
        .append(&ledger(1), &"s0".to_owned())
        .expect("appended");
    let other = Subscribed {
        membership_id: other_membership,
        ..subscribed("decisions", true, 1)
    };
    producer.due(&other).expect("due");
    let marked = producer.mark_unshipped().expect("marked");
    assert_eq!(marked.len(), 1);
    assert_eq!(marked[0].tail, 1, "the newest run behind: one record");

    // The newest run is shipped to its membership: the older run still owes the first.
    let shipment = producer
        .next(&other, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let all = Answer {
        outcome: Outcome::Ok,
        acked: shipment.last_seq,
        expected_seq: None,
    }
    .encode()
    .expect("encodes");
    producer
        .answered(&other, &resource, &shipment, &all)
        .expect("answered");
    assert_eq!(
        producer.settle_unshipped().expect("settled").len(),
        1,
        "the first membership's run is still behind"
    );

    // The older run acknowledged past the mark's tail but short of its own end still holds it.
    let shipment = producer
        .next(&first, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let partly = Answer {
        outcome: Outcome::Ok,
        acked: 2,
        expected_seq: None,
    }
    .encode()
    .expect("encodes");
    producer
        .answered(&first, &resource, &shipment, &partly)
        .expect("answered");
    assert_eq!(
        producer.settle_unshipped().expect("settled").len(),
        1,
        "two of the first run's three records are acknowledged"
    );

    // A run opened after the drain, behind its own membership, owes the drain nothing.
    let third_membership = [7; 16];
    producer
        .rollover(
            &ledger(1),
            Some(Fence {
                membership_id: third_membership,
                ..fence(1)
            }),
        )
        .expect("rolled over");
    producer
        .append(&ledger(1), &"t0".to_owned())
        .expect("appended");
    producer
        .due(&Subscribed {
            membership_id: third_membership,
            ..subscribed("decisions", true, 1)
        })
        .expect("due");

    // The first run shipped too: the mark goes, the later run still behind notwithstanding.
    let outcomes = pump(&producer, &consumer, &host, &first, keys_of(&host), 1);
    assert!(
        outcomes.iter().all(|outcome| *outcome == Outcome::Ok),
        "{outcomes:?}"
    );
    assert_eq!(
        producer
            .truncate_safe(&ledger(1), &first_run)
            .expect("safe"),
        Some(3)
    );
    assert!(producer.settle_unshipped().expect("settled").is_empty());
}

/// A retention that answers one thing of every stream.
struct Kept(Option<u64>);

impl permguard_host::streams::Retention for Kept {
    fn seconds(&self, _: TaskType, _: &str, _: &HostId) -> Option<u64> {
        self.0
    }

    fn receives(&self, _: TaskType, _: &str) -> bool {
        false
    }
}

/// One garbage collection pass over `handle`, every record accepted (WP-5.6b).
fn gc(handle: &dyn permguard_host::streams::Pass) -> Vec<permguard_host::streams::Passed> {
    handle
        .run(u64::MAX / 4, &|_| Ok(()))
        .expect("a pass")
        .expect("no pass running")
}

/// A producer on 256-byte journal segments, sealing under `data.attest`: a prefix deletion has
/// segments to remove (WP-5.6b).
fn small_sealer(host: &Host, descriptor: Descriptor) -> Producer<Text> {
    host.streams()
        .with_segment_bytes(256)
        .register_producer(SPACE, descriptor, Text)
        .expect("registered")
        .with_signer(Arc::clone(&host.attest))
        .expect("the descriptor's ring")
}

/// `n` records on `ledger(1)` under the test fence, sealed two a batch and shipped to `consumer`
/// by the one required subscription: the producer's run.
fn acknowledged(
    producer: &Producer<Text>,
    consumer: &Consumer<Text>,
    host: &Host,
    n: usize,
) -> [u8; 16] {
    let run = producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened")
        .run_id;
    for at in 0..n {
        producer
            .append(&ledger(1), &format!("r{at}"))
            .expect("appended");
    }
    while let Sealing::Sealed { .. } = producer.seal(&ledger(1), 2).expect("sealed") {}
    let shipping = subscribed("decisions", true, 1);
    producer.due(&shipping).expect("due");
    assert!(
        pump(producer, consumer, host, &shipping, keys_of(host), 1)
            .iter()
            .all(|outcome| *outcome == Outcome::Ok)
    );
    run
}

/// WP-5.6b: a pass writes the run's anchor, then the audit record, then deletes the batch files
/// every required subscription acknowledged and the journal segments that held only them; the
/// producer reopens from STATE's base and goes on at the next sequence.
#[test]
fn a_pass_anchors_audits_then_deletes_what_was_acknowledged() {
    let host = Host::new("prune-producer");
    let consumer = consumer_on(&host);
    let producer = small_sealer(&host, descriptor());
    let run = acknowledged(&producer, &consumer, &host, 12);
    let dir = host.producer_dir(&ledger(1));
    let batches = dir.join("batches").join(hex(&run));
    let last = std::fs::read(batches.join("11-12.jws")).expect("the last batch");
    let segments_before = std::fs::read_dir(dir.join("records"))
        .expect("records")
        .count();
    assert!(segments_before > 2, "{segments_before} segments");

    let audited = std::sync::Mutex::new(Vec::new());
    let pruned = permguard_host::streams::Pass::run(&producer, 0, &|record| {
        // The anchor first, every batch file still there.
        assert!(batches.join(super::anchor::ANCHOR).exists());
        assert!(batches.join("1-2.jws").exists());
        audited.lock().expect("held").push(record.clone());
        Ok(())
    })
    .expect("a pass")
    .expect("no pass running");
    assert_eq!(pruned, audited.into_inner().expect("held"));
    assert_eq!(pruned.len(), 1);
    assert_eq!(
        (pruned[0].run, pruned[0].through, pruned[0].batches),
        (Some(run), 12, 6)
    );
    assert_eq!(pruned[0].role, "producer");
    for at in (1..=11).step_by(2) {
        assert!(!batches.join(format!("{at}-{}.jws", at + 1)).exists());
    }
    let anchor = super::anchor::Anchor::decode(
        &permguard_host_core::storage::write::read_view(
            &permguard_host_core::storage::Dir::open(&batches).expect("dir"),
            super::anchor::ANCHOR,
            permguard_host_core::storage::format::VIEW,
        )
        .expect("read")
        .expect("held"),
    )
    .expect("decoded");
    let envelope = batch::SealedBatch::decode(&last)
        .expect("decoded")
        .envelope_unverified()
        .expect("an envelope");
    assert_eq!(
        (anchor.through, anchor.low_watermark, anchor.covering.len()),
        (12, 13, 6)
    );
    assert_eq!(anchor.resource, ledger(1).to_string());
    assert_eq!(anchor.run, run);
    assert_eq!(anchor.checkpoint, last);
    assert_eq!(anchor.terminal_head, envelope.head);
    assert_eq!(
        anchor.covering.last(),
        Some(&format!(
            "sha256:{}",
            hex(&<sha2::Sha256 as sha2::Digest>::digest(
                envelope.signed_bytes().expect("signed bytes")
            ))
        ))
    );
    assert_eq!(anchor.signers.first().map(|span| span.from_seq), Some(1));
    // The journal lost its prefix, and STATE names what it gave the open.
    let state = producer.state(&ledger(1)).expect("state").expect("held");
    let base = state.base.expect("a base");
    assert!(base.first_index > 0);
    let segments_after = std::fs::read_dir(dir.join("records"))
        .expect("records")
        .count();
    assert!(segments_after < segments_before, "{segments_after}");

    // Reopened from the base: the run goes on, sealed and shipped.
    drop(producer);
    let producer = small_sealer(&host, descriptor());
    let receipt = producer
        .append(&ledger(1), &"r12".to_owned())
        .expect("appended");
    assert_eq!((receipt.run_id, receipt.seq), (run, 13));
    assert!(matches!(
        producer.seal(&ledger(1), 2).expect("sealed"),
        Sealing::Sealed { .. }
    ));
    assert_eq!(
        pump(
            &producer,
            &consumer,
            &host,
            &subscribed("decisions", true, 1),
            keys_of(&host),
            1
        ),
        vec![Outcome::Ok]
    );
    // A read from the start answers from the low watermark, with the gap and the anchor.
    let page = producer.read(&ledger(1), 1, 100).expect("read");
    assert_eq!(
        page.records.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
        vec![13]
    );
    let gap = page.gap.expect("a gap");
    assert_eq!((gap.low_watermark, gap.anchor.through), (13, 12));
    assert!(base.last_seq <= 12);
    assert_eq!(producer.read(&ledger(1), 13, 100).expect("read").gap, None);
    let limited = producer.read(&ledger(1), 1, 1).expect("read");
    assert_eq!((limited.records.len(), limited.gap.is_some()), (1, true));

    // Nothing left to delete: audited all the same.
    let again = gc(&producer);
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].run, Some(run), "13 was acknowledged");
    let nothing = gc(&producer);
    assert_eq!(
        nothing,
        vec![permguard_host::streams::Passed::nothing(
            nothing[0].stream.clone(),
            "producer"
        )]
    );
}

/// WP-5.6b: a record that cannot be written deletes nothing, and a later pass deletes; a pass
/// never overlaps another of the same handle; a plan changes nothing.
#[test]
fn an_unaudited_pass_deletes_nothing_and_passes_never_overlap() {
    let host = Host::new("prune-refused");
    let consumer = consumer_on(&host);
    let producer = small_sealer(&host, descriptor());
    let run = acknowledged(&producer, &consumer, &host, 4);
    let batches = host
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run));
    let records = host.producer_dir(&ledger(1)).join("records");
    let before = std::fs::read_dir(&records).expect("records").count();

    let planned = permguard_host::streams::Pass::plan(&producer, 0).expect("planned");
    assert_eq!((planned[0].through, planned[0].batches), (4, 2));
    assert!(batches.join("1-2.jws").exists(), "a plan deletes nothing");

    let refused = permguard_host::streams::Pass::run(&producer, 0, &|_| Err("full".to_owned()));
    assert_eq!(refused.expect("the pass goes on"), Some(Vec::new()));
    assert!(batches.join("1-2.jws").exists() && batches.join("3-4.jws").exists());
    assert_eq!(
        std::fs::read_dir(&records).expect("records").count(),
        before
    );
    assert!(!batches.join("PRUNED").exists(), "no mark moved");

    {
        let _held = producer.lease.take().expect("free");
        assert_eq!(
            permguard_host::streams::Pass::run(&producer, 0, &|_| Ok(())).expect("a pass"),
            None
        );
    }
    assert_eq!(gc(&producer)[0].through, 4);
    assert!(!batches.join("1-2.jws").exists());
}

/// WP-5.6b: a `history` stream is kept above the floor its Plane registered, and without one is
/// bounded by `truncate_safe` alone.
#[test]
fn a_history_stream_is_kept_above_its_floor() {
    struct Floor(u64);
    impl super::retention::RetentionFloor for Floor {
        fn retention_safe(&self, _: &str, _: &[u8; 16]) -> Option<u64> {
            Some(self.0)
        }
    }
    let history = Descriptor {
        retention: Retention::History,
        ..descriptor()
    };
    let host = Host::new("prune-history");
    let consumer = host
        .streams()
        .register_consumer(SPACE, history.clone(), Text)
        .expect("registered");
    let producer = small_sealer(&host, history.clone()).with_retention_floor(Arc::new(Floor(5)));
    acknowledged(&producer, &consumer, &host, 8);
    assert_eq!(
        gc(&producer)[0].through,
        4,
        "the last whole batch at or below 5"
    );

    let host = Host::new("prune-history-unbounded");
    let consumer = host
        .streams()
        .register_consumer(SPACE, history.clone(), Text)
        .expect("registered");
    let producer = small_sealer(&host, history);
    acknowledged(&producer, &consumer, &host, 8);
    assert_eq!(gc(&producer)[0].through, 8);
}

/// The `.jws` batch files left in `dir`.
fn batch_files_in(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .expect("the run's batches")
        .filter(|entry| {
            entry
                .as_ref()
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .ends_with(".jws")
        })
        .count()
}

/// BUG-0412: one pass deletes every acknowledged batch, in steps of at most the bound (here 4,
/// [`super::retention::MAX_PRUNE_BATCHES`] in a build), each audited before it deletes: a stream
/// that made more batches than a step deletes keeps none.
#[test]
fn a_producer_pass_deletes_more_than_one_step_of_acknowledged_batches() {
    let bound = 4;
    super::retention::TEST_PRUNE_BOUND.with(|held| held.set(Some(4)));
    let host = Host::new("prune-producer-steps");
    let consumer = consumer_on(&host);
    let producer = host.sealer();
    let run = acknowledged(&producer, &consumer, &host, 2 * (bound as usize + 3));
    let audited = std::sync::Mutex::new(Vec::new());
    let pruned = permguard_host::streams::Pass::run(&producer, 0, &|record| {
        audited.lock().expect("held").push(record.clone());
        Ok(())
    })
    .expect("a pass")
    .expect("no pass running");
    let steps: Vec<_> = pruned
        .iter()
        .map(|step| (step.run, step.through, step.batches))
        .collect();
    assert_eq!(
        steps,
        vec![
            (Some(run), 2 * bound, bound),
            (Some(run), 2 * (bound + 3), 3)
        ]
    );
    assert_eq!(pruned, audited.into_inner().expect("held"));
    let batches = host
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run));
    assert_eq!(batch_files_in(&batches), 0);
}

/// BUG-0412: a consumer's pass, as a producer's, steps until every batch past its retention went.
#[test]
fn a_consumer_pass_deletes_more_than_one_step_past_its_retention() {
    let bound = 4;
    super::retention::TEST_PRUNE_BOUND.with(|held| held.set(Some(4)));
    let (host, wall, mono) = manual_host("prune-consumer-steps");
    let (producer, run, batches) = shipped(&host, bound as usize + 3, 1);
    drop(producer);
    let consumer = consumer_on(&host).with_retention(Arc::new(Kept(Some(60))));
    for body in &batches {
        ingest(&consumer, &host, &ship_of(&host, body)).expect("ingested");
    }
    let now = host.time.now_secs();
    wall.jump(61);
    mono.advance(Duration::from_secs(61));
    let pruned = gc_at(&consumer, now + 61);
    let steps: Vec<_> = pruned
        .iter()
        .map(|step| (step.run, step.through, step.batches))
        .collect();
    assert_eq!(
        steps,
        vec![(Some(run), bound, bound), (Some(run), bound + 3, 3)]
    );
    assert_eq!(batch_files_in(&run_dir_of(&host, run).join("batches")), 0);
}

/// BUG-0413: a page's batches in one lookup: those covering the sequences asked, each once, by
/// first sequence, whatever order the sequences came in; a sequence nothing held covers has none.
#[test]
fn a_consumer_answers_the_batches_covering_a_page_at_once() {
    use permguard_host::composition::StreamConsumerReads as _;
    let host = Host::new("consumer-batches");
    let consumer = consumer_on(&host);
    let (_producer, run, batches) = shipped(&host, 7, 2);
    for body in &batches {
        ingest(&consumer, &host, &ship_of(&host, body)).expect("ingested");
    }
    let producer = host.identity.host_id();
    let spans = |seqs: &[u64]| -> Vec<(u64, u64)> {
        consumer
            .batches(&ledger(1), &producer, &run, seqs)
            .expect("read")
            .iter()
            .map(|bytes| {
                let envelope = batch::SealedBatch::decode(bytes)
                    .expect("a batch file")
                    .envelope_unverified()
                    .expect("an envelope");
                (envelope.first_seq, envelope.last_seq)
            })
            .collect()
    };
    assert_eq!(spans(&[3, 4, 5]), vec![(3, 4), (5, 6)]);
    assert_eq!(spans(&[6, 1, 9]), vec![(1, 2), (5, 6)]);
    assert_eq!(spans(&[7]), vec![(7, 7)]);
    assert!(spans(&[]).is_empty());
    assert!(
        consumer
            .batches(&ledger(1), &producer, &[9; 16], &[1])
            .expect("read")
            .is_empty()
    );
    let one = consumer
        .batch(&ledger(1), &producer, &run, 5)
        .expect("read")
        .expect("a batch covers it");
    assert_eq!(
        consumer
            .batches(&ledger(1), &producer, &run, &[5])
            .expect("read"),
        vec![one]
    );
}

/// WP-5.6b: a consumer deletes the batches admitted at least its task's retention ago, after
/// its anchor and the record; below them a batch is `gone`; reopened, it holds what it kept.
#[test]
fn a_consumer_deletes_what_its_retention_passed() {
    let (host, wall, mono) = manual_host("prune-consumer");
    let small = |source: Option<u64>| {
        host.streams()
            .with_segment_bytes(256)
            .register_consumer(SPACE, descriptor(), Text)
            .expect("registered")
            .with_retention(Arc::new(Kept(source)))
    };
    let (producer, run, batches) = shipped(&host, 8, 2);
    drop(producer);
    let consumer = small(Some(60));
    for body in &batches[..2] {
        ingest(&consumer, &host, &ship_of(&host, body)).expect("ingested");
    }
    let now = host.time.now_secs();
    // Not yet past the retention: nothing, audited.
    let early = permguard_host::streams::Pass::run(&consumer, now + 59, &|_| Ok(()))
        .expect("a pass")
        .expect("free");
    assert_eq!(early.len(), 1);
    assert_eq!(early[0].run, None);
    // Without a task, nothing either.
    drop(consumer);
    let unknown = small(None);
    assert_eq!(gc(&unknown)[0].run, None);
    drop(unknown);

    wall.jump(61);
    mono.advance(Duration::from_secs(61));
    let consumer = small(Some(60));
    for body in &batches[2..] {
        ingest(&consumer, &host, &ship_of(&host, body)).expect("ingested");
    }
    let pruned = permguard_host::streams::Pass::run(&consumer, now + 61, &|_| Ok(()))
        .expect("a pass")
        .expect("free");
    assert_eq!(
        (pruned[0].run, pruned[0].through, pruned[0].batches),
        (Some(run), 4, 2)
    );
    assert_eq!(pruned[0].role, "consumer");
    // The run's journal lost the segments that held only what went.
    let records = host
        .root
        .join("spaces")
        .join(SPACE.to_string())
        .join(STREAMS)
        .join("decisions")
        .join("1")
        .join("consumer")
        .join(
            descriptor()
                .key(&ledger(1), host.identity.host_id())
                .expect("a key")
                .consumer_component(),
        )
        .join(host.identity.host_id().hex())
        .join(hex(&run))
        .join("records");
    assert!(!records.join("seg-00000000000000000000.pgj").exists());
    assert!(records.join("BASE").exists());
    // Below what is kept (WP-5.6c): the batch that went is proved equal by the anchor and
    // answered `ok`, nothing written; another batch of that range, or one straddling the low
    // watermark, is `gone`.
    let state_before = std::fs::read(run_dir_of(&host, run).join("STATE")).expect("STATE");
    let (answer, _) = ingest(&consumer, &host, &ship_of(&host, &batches[0])).expect("answered");
    assert_eq!((answer.outcome, answer.acked), (Outcome::Ok, 8));
    assert!(
        !run_dir_of(&host, run)
            .join("batches")
            .join("1-2.jws")
            .exists(),
        "nothing written"
    );
    assert_eq!(
        std::fs::read(run_dir_of(&host, run).join("STATE")).expect("STATE"),
        state_before
    );
    let other = forge(
        &host,
        run,
        1,
        batch::GENESIS_HEAD.to_owned(),
        &["x", "y"],
        1,
    );
    let (answer, _) = ingest(&consumer, &host, &ship_of(&host, &other)).expect("answered");
    assert_eq!(answer.outcome, Outcome::Gone);
    let straddling = forge(
        &host,
        run,
        3,
        batch::GENESIS_HEAD.to_owned(),
        &["r2", "r3", "r4"],
        1,
    );
    let (answer, _) = ingest(&consumer, &host, &ship_of(&host, &straddling)).expect("answered");
    assert_eq!(answer.outcome, Outcome::Gone);
    // A read below what is kept answers from the low watermark, with the gap and the anchor.
    let page = consumer
        .read(&ledger(1), host.identity.host_id(), run, 1, 10)
        .expect("read");
    assert_eq!(
        page.records.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
        vec![5, 6, 7, 8]
    );
    let gap = page.gap.expect("a gap");
    assert_eq!(
        (gap.low_watermark, gap.anchor.through, gap.anchor.run),
        (5, 4, run)
    );
    let page = consumer
        .read(&ledger(1), host.identity.host_id(), run, 5, 2)
        .expect("read");
    assert_eq!((page.records.len(), page.gap), (2, None));
    drop(consumer);
    let reopened = small(Some(60));
    assert_eq!(
        reopened
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        8
    );
}

/// The anchor of a run's batches directory, decoded.
fn anchor_in(dir: &Path) -> super::anchor::Anchor {
    super::anchor::Anchor::decode(
        &permguard_host_core::storage::write::read_view(
            &permguard_host_core::storage::Dir::open(dir).expect("dir"),
            super::anchor::ANCHOR,
            permguard_host_core::storage::format::VIEW,
        )
        .expect("read")
        .expect("an anchor"),
    )
    .expect("decoded")
}

/// WP-5.6b: a pass a crash stopped after its anchor, before its mark (here: its record
/// refused), is finished by the next without covering a batch twice; a crash after STATE's base
/// and before the journal's `BASE` is finished by the open.
#[test]
fn a_pass_stopped_after_its_anchor_or_its_base_is_finished() {
    let host = Host::new("prune-crashed");
    let consumer = consumer_on(&host);
    let producer = small_sealer(&host, descriptor());
    let run = acknowledged(&producer, &consumer, &host, 8);
    let dir = host.producer_dir(&ledger(1));
    let batches = dir.join("batches").join(hex(&run));
    // The stream whose record is refused is skipped, logged, and nothing of it goes.
    assert_eq!(
        permguard_host::streams::Pass::run(&producer, 0, &|_| Err("down".to_owned()))
            .expect("the pass goes on"),
        Some(Vec::new())
    );
    assert_eq!(anchor_in(&batches).through, 8, "the anchor went first");
    assert!(batches.join("1-2.jws").exists());
    let pruned = gc(&producer);
    assert_eq!((pruned[0].through, pruned[0].batches), (8, 4));
    let anchor = anchor_in(&batches);
    assert_eq!(
        (anchor.through, anchor.covering.len()),
        (8, 4),
        "no batch covered twice"
    );

    // STATE's base written, the journal's BASE and segments not yet: the next open finishes.
    let host = Host::new("prune-crashed-base");
    let consumer = consumer_on(&host);
    let producer = small_sealer(&host, descriptor());
    let run = acknowledged(&producer, &consumer, &host, 8);
    let records = host.producer_dir(&ledger(1)).join("records");
    let saved: Vec<(PathBuf, Vec<u8>)> = std::fs::read_dir(&records)
        .expect("records")
        .map(|entry| {
            let path = entry.expect("entry").path();
            let bytes = std::fs::read(&path).expect("read");
            (path, bytes)
        })
        .collect();
    gc(&producer);
    drop(producer);
    std::fs::remove_file(records.join("BASE")).expect("BASE removed");
    for (path, bytes) in &saved {
        std::fs::write(path, bytes).expect("restored");
    }
    let producer = small_sealer(&host, descriptor());
    let receipt = producer
        .append(&ledger(1), &"r8".to_owned())
        .expect("the open finished the deletion");
    assert_eq!((receipt.run_id, receipt.seq), (run, 9));
    assert!(records.join("BASE").exists());
    assert!(!records.join("seg-00000000000000000000.pgj").exists());

    // A journal starting after frame 0 where STATE names no base is refused.
    drop(producer);
    let state = host.producer_dir(&ledger(1)).join("STATE");
    let mut held = State::decode(
        &permguard_host_core::storage::write::read_view(
            &permguard_host_core::storage::Dir::open(&host.producer_dir(&ledger(1))).expect("dir"),
            "STATE",
            permguard_host_core::storage::format::VIEW,
        )
        .expect("read")
        .expect("held"),
    )
    .expect("decoded");
    held.base = None;
    permguard_host_core::storage::write::replace_view(
        &permguard_host_core::storage::Dir::open(&host.producer_dir(&ledger(1))).expect("dir"),
        "STATE",
        permguard_host_core::storage::format::VIEW,
        &held.encode().expect("encodes"),
    )
    .expect("rewritten");
    assert!(state.exists());
    assert!(matches!(
        small_sealer(&host, descriptor()).append(&ledger(1), &"r9".to_owned()),
        Err(StreamError::Corruption(_))
    ));
}

/// WP-5.6b: a consumer's pass stopped after its anchor (its record refused) is finished by the
/// next without covering a batch twice; once every record went, the reopened run takes its
/// head from the anchor.
#[test]
fn a_consumer_pass_stopped_after_its_anchor_is_finished() {
    let host = Host::new("prune-consumer-crashed");
    // One frame a segment: once everything held went, no RECORDS frame is left.
    let small = || {
        host.streams()
            .with_segment_bytes(1)
            .register_consumer(SPACE, descriptor(), Text)
            .expect("registered")
            .with_retention(Arc::new(Kept(Some(1))))
    };
    let (producer, run, batches) = shipped(&host, 10, 2);
    drop(producer);
    let consumer = small();
    for body in &batches[..4] {
        ingest(&consumer, &host, &ship_of(&host, body)).expect("ingested");
    }
    let later = host.time.now_secs() + 10;
    // The stream whose record is refused is skipped, logged, and nothing of it goes.
    assert_eq!(
        permguard_host::streams::Pass::run(&consumer, later, &|_| Err("down".to_owned()))
            .expect("the pass goes on"),
        Some(Vec::new())
    );
    let pruned = permguard_host::streams::Pass::run(&consumer, later, &|_| Ok(()))
        .expect("a pass")
        .expect("free");
    assert_eq!((pruned[0].through, pruned[0].batches), (8, 4));
    let run_dir = host
        .root
        .join("spaces")
        .join(SPACE.to_string())
        .join(STREAMS)
        .join("decisions")
        .join("1")
        .join("consumer")
        .join(
            descriptor()
                .key(&ledger(1), host.identity.host_id())
                .expect("a key")
                .consumer_component(),
        )
        .join(host.identity.host_id().hex())
        .join(hex(&run));
    let anchor = anchor_in(&run_dir);
    assert_eq!(
        (anchor.through, anchor.covering.len()),
        (8, 4),
        "no batch covered twice"
    );
    drop(consumer);
    let reopened = small();
    assert_eq!(
        reopened
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        8
    );
    // The last batch again is proved equal by the anchor: `ok`, nothing written.
    let (answer, _) = ingest(&reopened, &host, &ship_of(&host, &batches[3])).expect("answered");
    assert_eq!((answer.outcome, answer.acked), (Outcome::Ok, 8));
    // The next continues from the anchor's head.
    let (answer, _) = ingest(&reopened, &host, &ship_of(&host, &batches[4])).expect("answered");
    assert_eq!((answer.outcome, answer.acked), (Outcome::Ok, 10));
}

/// WP-5.6b, after the review: records not yet sealed that start a kept segment are sealed and
/// shipped after a reopen from STATE's base; a run ended and succeeded below the base reopens
/// into its successor.
#[test]
fn a_reopened_stream_seals_what_follows_its_base() {
    let host = Host::new("prune-base-seal");
    let consumer = consumer_on(&host);
    let tiny = || {
        host.streams()
            .with_segment_bytes(1)
            .register_producer(SPACE, descriptor(), Text)
            .expect("registered")
            .with_signer(Arc::clone(&host.attest))
            .expect("the descriptor's ring")
    };
    let producer = tiny();
    let run = acknowledged(&producer, &consumer, &host, 6);
    for at in 6..8 {
        producer
            .append(&ledger(1), &format!("r{at}"))
            .expect("appended");
    }
    assert_eq!(gc(&producer)[0].through, 6);
    drop(producer);
    let producer = tiny();
    assert!(matches!(
        producer.seal(&ledger(1), 10).expect("sealed"),
        Sealing::Sealed { first: 7, .. }
    ));
    let shipping = subscribed("decisions", true, 1);
    assert_eq!(
        pump(&producer, &consumer, &host, &shipping, keys_of(&host), 1),
        vec![Outcome::Ok]
    );
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        8
    );

    // The run ends and a successor opens; the whole first run goes, its TERMINAL with it.
    // The successor holds nothing yet: the kept segment is its RUN_OPEN, and the base is the
    // first run, ended.
    let successor = producer
        .rollover(&ledger(1), Some(fence(1)))
        .expect("rolled over")
        .run_id;
    let pruned = gc(&producer);
    assert_eq!((pruned[0].run, pruned[0].through), (Some(run), 8));
    let base = producer
        .state(&ledger(1))
        .expect("state")
        .expect("held")
        .base
        .expect("a base");
    assert!(base.ended && base.last_seq == 8, "{base:?}");
    drop(producer);
    let producer = tiny();
    let receipt = producer
        .append(&ledger(1), &"s0".to_owned())
        .expect("the successor goes on");
    assert_eq!((receipt.run_id, receipt.seq), (successor, 1));
    assert!(matches!(
        producer.seal(&ledger(1), 10).expect("sealed"),
        Sealing::Sealed { .. }
    ));
}

/// WP-5.6b, after the review: a registered floor answering `None` keeps the run whole.
#[test]
fn a_floor_answering_none_keeps_the_run() {
    struct Keep;
    impl super::retention::RetentionFloor for Keep {
        fn retention_safe(&self, _: &str, _: &[u8; 16]) -> Option<u64> {
            None
        }
    }
    let history = Descriptor {
        retention: Retention::History,
        ..descriptor()
    };
    let host = Host::new("prune-floor-none");
    let consumer = host
        .streams()
        .register_consumer(SPACE, history.clone(), Text)
        .expect("registered");
    let producer = small_sealer(&host, history).with_retention_floor(Arc::new(Keep));
    acknowledged(&producer, &consumer, &host, 4);
    assert_eq!(gc(&producer)[0].run, None, "nothing goes");
}

/// WP-5.6b, after the mutants: a run the WP-5.4 shipping loop truncated, its mark written and no
/// anchor, is anchored from its mark on; a pass with nothing new still catches the journal up.
#[test]
fn a_pre_anchor_mark_is_anchored_and_the_journal_is_caught_up() {
    let host = Host::new("prune-pre-anchor");
    let consumer = consumer_on(&host);
    let producer = small_sealer(&host, descriptor());
    let run = acknowledged(&producer, &consumer, &host, 4);
    let dir = host.producer_dir(&ledger(1));
    let batches = dir.join("batches").join(hex(&run));
    // What WP-5.4 left: the mark through 2, the file below it gone, no anchor.
    permguard_host_core::storage::write::replace_view(
        &permguard_host_core::storage::Dir::open(&batches).expect("dir"),
        "PRUNED",
        permguard_host_core::storage::format::VIEW,
        &[0xa1, 0x01, 0x02],
    )
    .expect("marked");
    std::fs::remove_file(batches.join("1-2.jws")).expect("deleted");
    let pruned = gc(&producer);
    assert_eq!((pruned[0].through, pruned[0].batches), (4, 1));
    assert_eq!(
        anchor_in(&batches).covering.len(),
        1,
        "covered from the mark on"
    );

    // A pass stopped after its marks and files, before STATE's base and the journal.
    let records = dir.join("records");
    let host = Host::new("prune-catch-up");
    let consumer = consumer_on(&host);
    let producer = small_sealer(&host, descriptor());
    acknowledged(&producer, &consumer, &host, 8);
    let dir = host.producer_dir(&ledger(1));
    let records = {
        let _ = records;
        dir.join("records")
    };
    let snapshot = |path: &Path| -> Vec<(PathBuf, Vec<u8>)> {
        std::fs::read_dir(path)
            .expect("listed")
            .map(|entry| {
                let path = entry.expect("entry").path();
                let bytes = std::fs::read(&path).expect("read");
                (path, bytes)
            })
            .collect()
    };
    let saved = snapshot(&records);
    let state = std::fs::read(dir.join("STATE")).expect("STATE");
    gc(&producer);
    drop(producer);
    std::fs::remove_file(records.join("BASE")).expect("BASE removed");
    for (path, bytes) in &saved {
        std::fs::write(path, bytes).expect("restored");
    }
    std::fs::write(dir.join("STATE"), &state).expect("STATE restored");
    let producer = small_sealer(&host, descriptor());
    assert_eq!(gc(&producer)[0].run, None, "nothing new to delete");
    assert!(records.join("BASE").exists(), "the journal caught up");
    assert!(!records.join("seg-00000000000000000000.pgj").exists());
}

/// WP-5.6b, after the mutants: records a crash left without their admission are dated by the
/// open and written by the next pass, which may then delete them; a batch file straddling what
/// a run retains is corruption, and that run's pass fails alone.
#[test]
fn an_undated_admission_is_written_by_the_pass_and_a_straddle_is_refused() {
    let host = Host::new("prune-undated");
    let small = || {
        host.streams()
            .with_segment_bytes(256)
            .register_consumer(SPACE, descriptor(), Text)
            .expect("registered")
            .with_retention(Arc::new(Kept(Some(1))))
    };
    let (producer, run, batches) = shipped(&host, 6, 2);
    drop(producer);
    let consumer = small();
    ingest(&consumer, &host, &ship_of(&host, &batches[0])).expect("ingested");
    drop(consumer);
    let run_dir = host
        .root
        .join("spaces")
        .join(SPACE.to_string())
        .join(STREAMS)
        .join("decisions")
        .join("1")
        .join("consumer")
        .join(
            descriptor()
                .key(&ledger(1), host.identity.host_id())
                .expect("a key")
                .consumer_component(),
        )
        .join(host.identity.host_id().hex())
        .join(hex(&run));
    // The second batch's records and file, without its admission: a crash between them.
    let (mut journal, _) = permguard_host_core::storage::journal::Journal::open(
        permguard_host_core::storage::Dir::open(&run_dir.join("records")).expect("dir"),
        permguard_host_core::storage::journal::Options {
            segment_bytes: 256,
            ..Default::default()
        },
    )
    .expect("opened");
    journal
        .append(
            super::producer::RECORDS,
            &encode_group(3, [b"r2".as_slice(), b"r3".as_slice()]).expect("a group"),
        )
        .expect("appended");
    drop(journal);
    std::fs::write(run_dir.join("batches").join("3-4.jws"), &batches[1]).expect("the file");
    let consumer = small();
    let later = host.time.now_secs() + 10;
    let pruned = permguard_host::streams::Pass::run(&consumer, later, &|_| Ok(()))
        .expect("a pass")
        .expect("free");
    assert_eq!(pruned[0].through, 4, "the undated records went too");

    // A file straddling what the run retains: that run's pass fails, nothing else.
    std::fs::write(run_dir.join("batches").join("3-6.jws"), &batches[2]).expect("a straddle");
    let pruned = permguard_host::streams::Pass::run(&consumer, later, &|_| Ok(()))
        .expect("a pass")
        .expect("free");
    assert!(pruned.is_empty(), "{pruned:?}");
}

/// The directory of `run` on the test consumer, as `host`'s member.
fn run_dir_of(host: &Host, run: [u8; 16]) -> PathBuf {
    host.root
        .join("spaces")
        .join(SPACE.to_string())
        .join(STREAMS)
        .join("decisions")
        .join("1")
        .join("consumer")
        .join(
            descriptor()
                .key(&ledger(1), host.identity.host_id())
                .expect("a key")
                .consumer_component(),
        )
        .join(host.identity.host_id().hex())
        .join(hex(&run))
}

/// WP-5.6c, after the review: a run never pruned reads from the start with no gap, sequence 0
/// included.
#[test]
fn a_run_never_pruned_reads_without_a_gap() {
    let host = Host::new("read-no-gap");
    let consumer = consumer_on(&host);
    let (producer, run, batches) = shipped(&host, 4, 2);
    for body in &batches {
        ingest(&consumer, &host, &ship_of(&host, body)).expect("ingested");
    }
    for from in [0, 1] {
        let page = consumer
            .read(&ledger(1), host.identity.host_id(), run, from, 10)
            .expect("read");
        assert_eq!((page.records.len(), page.gap), (4, None), "from {from}");
        let page = producer.read(&ledger(1), from, 10).expect("read");
        assert_eq!((page.records.len(), page.gap), (4, None), "from {from}");
    }
}

/// WP-5.6c, after the review: a replay below the low watermark is equal only under the key the
/// anchor names for its range: the same envelope signed by another key of the ring is `gone`.
#[test]
fn a_replay_signed_by_another_key_is_gone() {
    let (host, wall, mono) = manual_host("replay-key");
    let consumer = host
        .streams()
        .register_consumer(SPACE, descriptor(), Text)
        .expect("registered")
        .with_retention(Arc::new(Kept(Some(1))));
    let (producer, run, batches) = shipped(&host, 4, 2);
    drop(producer);
    for body in &batches {
        ingest(&consumer, &host, &ship_of(&host, body)).expect("ingested");
    }
    let later = host.time.now_secs() + 10;
    assert_eq!(gc_at(&consumer, later)[0].through, 4);
    let (answer, _) = ingest(&consumer, &host, &ship_of(&host, &batches[0])).expect("answered");
    assert_eq!(answer.outcome, Outcome::Ok, "under its own key, equal");
    rotate_attest(&host, &wall, &mono);
    let original = batch::SealedBatch::decode(&batches[0])
        .expect("decoded")
        .envelope_unverified()
        .expect("an envelope");
    let resigned = forge_with(
        host.attest.as_ref(),
        &host,
        run,
        1,
        original.previous_head.clone(),
        vec![b"r0".to_vec(), b"r1".to_vec()],
        1,
        |envelope| *envelope = original.clone(),
    );
    let (answer, _) = ingest(&consumer, &host, &ship_of(&host, &resigned)).expect("answered");
    assert_eq!(answer.outcome, Outcome::Gone);
}

/// One garbage collection pass over `handle` at `now`, every record accepted.
fn gc_at(
    handle: &dyn permguard_host::streams::Pass,
    now: u64,
) -> Vec<permguard_host::streams::Passed> {
    handle
        .run(now, &|_| Ok(()))
        .expect("a pass")
        .expect("no pass running")
}

/// WP-5.7a: the Operations API's reads over a real producer and consumer: the list, the frontier of
/// both roles, a page with its gap and anchor after a prefix went, the signers, subscriptions,
/// gaps and anchors; a resource the engine does not hold is read without creating anything.
#[test]
fn the_operations_api_reads_what_the_engine_holds() {
    use permguard_host::api::streams::StreamReads as _;
    let host = Host::new("reads");
    let consumer = Arc::new(
        host.streams()
            .register_consumer(SPACE, descriptor(), Text)
            .expect("registered")
            .with_retention(Arc::new(Kept(Some(1)))),
    );
    let producer = Arc::new(small_sealer(&host, descriptor()));
    let run = acknowledged(&producer, &consumer, &host, 6);
    gc(producer.as_ref());
    gc_at(consumer.as_ref(), host.time.now_secs() + 10);
    let reads = permguard_host::streams::Reads::default()
        .with(Arc::clone(&producer) as Arc<dyn permguard_host::streams::Inspect>)
        .with(Arc::clone(&consumer) as Arc<dyn permguard_host::streams::Inspect>);
    let resource = ledger(1).to_string();
    let me = host.identity.host_id();

    let list = reads.list().expect("listed");
    assert_eq!(
        list.iter()
            .map(|stream| (stream.role.as_str(), stream.resources.len()))
            .collect::<Vec<_>>(),
        vec![("producer", 1), ("consumer", 1)]
    );
    assert_eq!(list[0].retention, "evidence");
    assert_eq!(list[0].task.as_deref(), Some("decisions.ship"));
    assert_eq!(list[0].resources[0].state, "open");
    assert_eq!(list[1].resources[0].state, "held");

    let frontier = reads
        .frontier("data", "decisions", &resource)
        .expect("read")
        .expect("served");
    assert_eq!(frontier.producer.len(), 1);
    let produced = &frontier.producer[0];
    assert_eq!(
        (
            produced.run.as_str(),
            produced.ended,
            produced.last_seq,
            produced.sealed
        ),
        (hex(&run).as_str(), false, 6, 6)
    );
    assert_eq!(
        (produced.acknowledged, produced.low_watermark),
        (Some(6), 7)
    );
    assert_eq!(frontier.consumer.len(), 1);
    let consumed = &frontier.consumer[0];
    assert_eq!(
        (consumed.producer, consumed.acked, consumed.oldest_retained),
        (me, 6, 7)
    );

    // Everything went: a page from the start is empty and states the gap and its anchor.
    let page = reads
        .records("data", "decisions", &resource, None, 1, 10)
        .expect("read")
        .expect("served");
    assert!(page.records.is_empty());
    let gap = page.gap.expect("a gap");
    assert_eq!(
        (
            gap.low_watermark,
            gap.anchor.through,
            gap.anchor.role.as_str()
        ),
        (7, 6, "producer")
    );
    // The producer goes on: a page of what follows, its digests, and the next sequence.
    for at in 6..9 {
        producer
            .append(&ledger(1), &format!("r{at}"))
            .expect("appended");
    }
    let page = reads
        .records("data", "decisions", &resource, None, 7, 2)
        .expect("read")
        .expect("served");
    assert_eq!(
        page.records
            .iter()
            .map(|record| record.seq)
            .collect::<Vec<_>>(),
        vec![7, 8]
    );
    assert_eq!(page.next, Some(9));
    // A full last page names no next one.
    let last = reads
        .records("data", "decisions", &resource, None, 8, 2)
        .expect("read")
        .expect("served");
    assert_eq!(
        (last.records.len(), last.next),
        (2, None),
        "8 and 9, and nothing after"
    );
    // Sealed from the batch files still held.
    assert!(matches!(
        producer.seal(&ledger(1), 10).expect("sealed"),
        Sealing::Sealed { .. }
    ));
    let sealed = reads
        .frontier("data", "decisions", &resource)
        .expect("read")
        .expect("served");
    assert_eq!(sealed.producer[0].sealed, 9);
    // A consumer run asked under another producer is not this one.
    let other = reads
        .records(
            "data",
            "decisions",
            &resource,
            Some((&HostId::from_bytes([9; 16]), &run)),
            1,
            10,
        )
        .expect("read")
        .expect("served");
    assert!(other.records.is_empty() && other.gap.is_none());
    assert_eq!(
        page.records[0].digest,
        batch::digest_string(digest::DECISION_RECORD, b"r6")
    );
    let consumer_page = reads
        .records(
            "data",
            "decisions",
            &resource,
            Some((&host.identity.host_id(), &run)),
            1,
            10,
        )
        .expect("read")
        .expect("served");
    assert_eq!(consumer_page.gap.expect("a gap").anchor.role, "consumer");

    let signers = reads
        .signers("data", "decisions", &resource)
        .expect("read")
        .expect("served");
    assert_eq!(
        signers
            .iter()
            .map(|run| run.role.as_str())
            .collect::<Vec<_>>(),
        vec!["producer", "consumer"]
    );
    assert!(
        signers
            .iter()
            .all(|run| run.spans.first().map(|span| span.from_seq) == Some(1))
    );
    let subscriptions = reads
        .subscriptions("data", "decisions", &resource)
        .expect("read")
        .expect("served");
    assert_eq!(subscriptions.len(), 1);
    assert_eq!(
        (
            subscriptions[0].task.as_str(),
            subscriptions[0].required,
            subscriptions[0].state.as_str()
        ),
        ("decisions", true, "active")
    );
    assert_eq!(subscriptions[0].acked[0].acked, 6);
    let gaps = reads
        .gaps("data", "decisions", &resource)
        .expect("read")
        .expect("served");
    assert_eq!(
        gaps.iter()
            .map(|gap| (gap.role.as_str(), gap.low_watermark))
            .collect::<Vec<_>>(),
        vec![("producer", 7), ("consumer", 7)]
    );
    let anchors = reads
        .anchors("data", "decisions", &resource)
        .expect("read")
        .expect("served");
    assert_eq!(anchors.len(), 2);
    assert_eq!((anchors[0].through, anchors[0].covering), (6, 3));
    use base64::Engine as _;
    let decoded = super::anchor::Anchor::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&anchors[0].anchor)
            .expect("base64url"),
    )
    .expect("the anchor's CBOR");
    assert_eq!(decoded.through, 6);

    // Not served, and not held: nothing answered, nothing created.
    assert!(
        reads
            .frontier("data", "nothing", &resource)
            .expect("read")
            .is_none()
    );
    let before = std::fs::read_dir(
        host.producer_dir(&ledger(1))
            .parent()
            .expect("a parent")
            .parent()
            .expect("the producer root"),
    )
    .expect("listed")
    .count();
    let other = ledger(2).to_string();
    let empty = reads
        .frontier("data", "decisions", &other)
        .expect("read")
        .expect("served");
    assert!(empty.producer.is_empty() && empty.consumer.is_empty());
    assert!(
        reads
            .records("data", "decisions", &other, None, 1, 10)
            .expect("read")
            .expect("served")
            .records
            .is_empty()
    );
    let after = std::fs::read_dir(
        host.producer_dir(&ledger(1))
            .parent()
            .expect("a parent")
            .parent()
            .expect("the producer root"),
    )
    .expect("listed")
    .count();
    assert_eq!(before, after, "a read creates no stream");
}

/// WP-5.7a, after the review: the frontier of a stream that never sealed creates nothing and
/// answers its run, and a forked stream's frontier still answers its runs.
#[test]
fn a_frontier_read_writes_nothing_and_answers_a_forked_stream() {
    use permguard_host::api::streams::StreamReads as _;
    let host = Host::new("reads-unsealed");
    let producer = Arc::new(host.sealer());
    let run = producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened")
        .run_id;
    producer
        .append(&ledger(1), &"r0".to_owned())
        .expect("appended");
    let reads = permguard_host::streams::Reads::default()
        .with(Arc::clone(&producer) as Arc<dyn permguard_host::streams::Inspect>);
    let dir = host.producer_dir(&ledger(1));
    let listing = || {
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    };
    let before = listing();
    let state = std::fs::read(dir.join("STATE")).expect("STATE");
    let frontier = reads
        .frontier("data", "decisions", &ledger(1).to_string())
        .expect("read")
        .expect("served");
    assert_eq!(frontier.producer.len(), 1);
    assert_eq!(
        (
            frontier.producer[0].last_seq,
            frontier.producer[0].sealed,
            frontier.producer[0].ended
        ),
        (1, 0, false)
    );
    for what in ["signers", "anchors", "subscriptions"] {
        let resource = ledger(1).to_string();
        match what {
            "signers" => drop(reads.signers("data", "decisions", &resource).expect("read")),
            "anchors" => drop(reads.anchors("data", "decisions", &resource).expect("read")),
            _ => drop(
                reads
                    .subscriptions("data", "decisions", &resource)
                    .expect("read"),
            ),
        }
    }
    assert_eq!(listing(), before, "no batches directory, nothing else");
    assert!(!dir.join("batches").exists());
    assert_eq!(
        std::fs::read(dir.join("STATE")).expect("STATE"),
        state,
        "STATE untouched"
    );

    // A rollover ends the first run.
    let successor = producer
        .rollover(&ledger(1), Some(fence(1)))
        .expect("rolled over")
        .run_id;
    let frontier = reads
        .frontier("data", "decisions", &ledger(1).to_string())
        .expect("read")
        .expect("served");
    assert_eq!(
        frontier
            .producer
            .iter()
            .map(|run| (run.run.clone(), run.ended))
            .collect::<Vec<_>>(),
        vec![(hex(&run), true), (hex(&successor), false)]
    );
    // Forked: the runs are still answered.
    producer.report_fork(&ledger(1), 1).expect("reported");
    let frontier = reads
        .frontier("data", "decisions", &ledger(1).to_string())
        .expect("a forked stream answers")
        .expect("served");
    assert_eq!(frontier.producer[0].run, hex(&run));
    assert_eq!(
        reads.list().expect("listed")[0].resources[0].state,
        "forked"
    );
}

/// WP-5.7c: a stream directory copied off the volume verifies offline under its ring's keys,
/// before and after a prefix went; an altered record, in a batch file or in the journal, is a
/// finding; keys of another ring are refused.
#[test]
fn an_altered_record_fails_the_offline_check() {
    let host = Host::new("verify-offline");
    let consumer = host
        .streams()
        .with_segment_bytes(256)
        .register_consumer(SPACE, descriptor(), Text)
        .expect("registered")
        .with_retention(Arc::new(Kept(Some(1))));
    let producer = small_sealer(&host, descriptor());
    let run = acknowledged(&producer, &consumer, &host, 6);
    for at in 6..8 {
        producer
            .append(&ledger(1), &format!("r{at}"))
            .expect("appended");
    }
    let keys = super::verify::Keys::from_document(
        &host.attest.export_document().expect("the ring exports"),
        DATA_ATTEST,
    )
    .expect("the keys");
    let descriptors = [descriptor()];
    // Under the name it has on the volume, which says whose stream it is.
    let copy = |from: &Path, tag: &str| -> PathBuf {
        let to = scratch(tag);
        let _ = std::fs::remove_dir_all(&to);
        let to = to.join(from.file_name().expect("a name"));
        copy_tree(from, &to);
        to
    };
    let producer_dir = host.producer_dir(&ledger(1));
    let report =
        super::verify::verify_directory(&copy(&producer_dir, "verify-copy"), &keys, &descriptors)
            .expect("checked");
    assert!(report.sound(), "{}", report.render());
    assert_eq!(
        (report.role.as_str(), report.batches, report.records),
        ("producer", 3, 6)
    );
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("2 record(s) past the last batch"))
    );

    // A record altered in a batch file: its batch no longer verifies.
    let altered = copy(&producer_dir, "verify-batch");
    let file = altered.join("batches").join(hex(&run)).join("3-4.jws");
    let text = std::fs::read_to_string(&file).expect("the batch");
    let records_at = text.find("\"records\"").expect("records");
    let mut bytes = text.into_bytes();
    let at = records_at + 15;
    bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
    std::fs::write(&file, bytes).expect("altered");
    let report = super::verify::verify_directory(&altered, &keys, &descriptors).expect("checked");
    assert!(!report.sound(), "{}", report.render());

    // A record altered in the journal: not the one the batch signed.
    let altered = copy(&producer_dir, "verify-journal");
    let mut changed = false;
    for entry in std::fs::read_dir(altered.join("records")).expect("records") {
        let path = entry.expect("entry").path();
        let mut bytes = std::fs::read(&path).expect("a segment");
        if let Some(at) = bytes.windows(2).position(|pair| pair == b"r3") {
            bytes[at + 1] = b'9';
            std::fs::write(&path, &bytes).expect("altered");
            changed = true;
        }
    }
    assert!(changed);
    let report = super::verify::verify_directory(&altered, &keys, &descriptors)
        .expect("a damaged journal is a finding, not an error");
    assert!(!report.sound(), "{}", report.render());

    // After a prefix went, the anchor carries the chain; the consumer's run verifies too.
    gc(&producer);
    gc_at(&consumer, host.time.now_secs() + 10);
    let report =
        super::verify::verify_directory(&copy(&producer_dir, "verify-pruned"), &keys, &descriptors)
            .expect("checked");
    assert!(report.sound(), "{}", report.render());
    let consumer_run = run_dir_of(&host, run);
    let consumer_copy = scratch("verify-consumer").join(hex(&run));
    copy_tree(&consumer_run, &consumer_copy);
    let report =
        super::verify::verify_directory(&consumer_copy, &keys, &descriptors).expect("checked");
    assert!(report.sound(), "{}", report.render());
    assert_eq!(report.role, "consumer");

    assert!(
        super::verify::Keys::from_document(
            &host.operations.export_document().expect("the ring exports"),
            DATA_ATTEST
        )
        .is_err()
    );
}

/// A copy of the directory tree at `from` into `to`.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("a directory");
    for entry in std::fs::read_dir(from).expect("listed") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("a type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).expect("copied");
        }
    }
}

/// A producer's directory is named by its producer, so a name that is another's, in either case, is
/// a finding. A copy may be kept under a name of its own, which says nothing of a producer.
#[test]
fn a_copy_named_by_another_producer_is_a_finding_and_a_name_of_its_own_is_not() {
    let host = Host::new("verify-named");
    let consumer = host
        .streams()
        .register_consumer(SPACE, descriptor(), Text)
        .expect("registered");
    let producer = small_sealer(&host, descriptor());
    acknowledged(&producer, &consumer, &host, 6);
    let keys = super::verify::Keys::from_document(
        &host.attest.export_document().expect("the ring exports"),
        DATA_ATTEST,
    )
    .expect("the keys");
    let producer_dir = host.producer_dir(&ledger(1));
    let findings = |tag: &str, name: &str| {
        let copy = scratch(tag).join(name);
        copy_tree(&producer_dir, &copy);
        super::verify::verify_directory(&copy, &keys, &[descriptor()])
            .expect("checked")
            .findings
    };
    let own = host.identity.host_id();
    let none: Vec<String> = Vec::new();
    for (tag, name) in [
        ("named-own", own.hex()),
        ("named-own-upper", own.hex().to_uppercase()),
        ("named-copy", "a-copy".to_owned()),
    ] {
        assert_eq!(findings(tag, &name), none, "{name}");
    }
    let another = HostId::from_bytes([0xab; 16]);
    for (tag, name) in [
        ("named-another", another.hex()),
        ("named-another-upper", another.hex().to_uppercase()),
    ] {
        let found = findings(tag, &name);
        assert!(
            matches!(&found[..], [one] if one.contains(&another.hex())
                && one.contains(&own.hyphenated())),
            "{name}: {found:?}"
        );
    }
}

/// WP-5.7c, after the review: what an attacker holding the copy can do and the check finds — a
/// journal record altered with its frame's checksum recomputed, a run's batches deleted, a batch
/// in the middle deleted, the journal's tail cut, another run's batches dropped in, a consumer's
/// anchor deleted.
#[test]
fn the_offline_check_finds_each_alteration() {
    let host = Host::new("verify-tamper");
    let consumer = host
        .streams()
        .with_segment_bytes(1)
        .register_consumer(SPACE, descriptor(), Text)
        .expect("registered")
        .with_retention(Arc::new(Kept(Some(1))));
    // One frame a segment: each journal frame is its own file.
    let producer = host
        .streams()
        .with_segment_bytes(1)
        .register_producer(SPACE, descriptor(), Text)
        .expect("registered")
        .with_signer(Arc::clone(&host.attest))
        .expect("the descriptor's ring");
    let run = acknowledged(&producer, &consumer, &host, 6);
    let keys = super::verify::Keys::from_document(
        &host.attest.export_document().expect("the ring exports"),
        DATA_ATTEST,
    )
    .expect("the keys");
    let descriptors = [descriptor()];
    let producer_dir = host.producer_dir(&ledger(1));
    let check =
        |dir: &Path| super::verify::verify_directory(dir, &keys, &descriptors).expect("checked");
    let copy = |from: &Path, tag: &str| -> PathBuf {
        let to = scratch(tag).join(from.file_name().expect("a name"));
        copy_tree(from, &to);
        to
    };
    assert!(check(&copy(&producer_dir, "tamper-sound")).sound());

    // A journal record altered, its frame's checksum recomputed: only the batch says otherwise.
    let altered = copy(&producer_dir, "tamper-journal");
    let mut rewritten = false;
    for entry in std::fs::read_dir(altered.join("records")).expect("records") {
        let path = entry.expect("entry").path();
        let bytes = std::fs::read(&path).expect("a segment");
        // header (48) | length u32 | kind u16 | claim u64 | payload | checksum (32)
        if bytes.len() < 62 + 32 {
            continue;
        }
        let mut payload = bytes[62..bytes.len() - 32].to_vec();
        // Searched in the payload only: the header and the checksum are binary, and may hold the
        // same two bytes by chance.
        let Some(at) = payload.windows(2).position(|pair| pair == b"r3") else {
            continue;
        };
        let kind = u16::from_be_bytes([bytes[52], bytes[53]]);
        let claim = u64::from_be_bytes(bytes[54..62].try_into().expect("eight bytes"));
        payload[at + 1] = b'9';
        let mut segment = bytes[..48].to_vec();
        segment.extend(
            permguard_host_core::storage::journal::encode_frame(kind, claim, &payload)
                .expect("a frame"),
        );
        std::fs::write(&path, segment).expect("rewritten");
        rewritten = true;
    }
    assert!(rewritten);
    let report = check(&altered);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.contains("record 4 is not the one")),
        "{}",
        report.render()
    );

    // A run's batches deleted: STATE says they were sealed.
    let altered = copy(&producer_dir, "tamper-run");
    std::fs::remove_dir_all(altered.join("batches").join(hex(&run))).expect("deleted");
    let report = check(&altered);
    assert_eq!(report.role, "producer");
    assert!(!report.sound(), "{}", report.render());

    // A batch in the middle deleted: a gap.
    let altered = copy(&producer_dir, "tamper-gap");
    std::fs::remove_file(altered.join("batches").join(hex(&run)).join("3-4.jws")).expect("deleted");
    let report = check(&altered);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.contains("starts at 5, and 3 was next")),
        "{}",
        report.render()
    );

    // The journal's tail cut: the sealed records it held are missing.
    let altered = copy(&producer_dir, "tamper-tail");
    let mut segments: Vec<PathBuf> = std::fs::read_dir(altered.join("records"))
        .expect("records")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "pgj"))
        .collect();
    segments.sort();
    let last = segments.last().expect("a segment");
    let bytes = std::fs::read(last).expect("the last segment");
    std::fs::write(last, &bytes[..bytes.len() - 5]).expect("cut");
    let report = check(&altered);
    assert!(
        report.notes.iter().any(|note| note.contains("torn")),
        "{}",
        report.render()
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.contains("lacks record 6")),
        "{}",
        report.render()
    );

    // Another run's batches dropped in.
    let altered = copy(&producer_dir, "tamper-foreign");
    copy_tree(
        &altered.join("batches").join(hex(&run)),
        &altered.join("batches").join("ab".repeat(16)),
    );
    let report = check(&altered);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.contains("a run the journal does not hold")),
        "{}",
        report.render()
    );

    // A consumer's anchor deleted after its prefix went: its batches no longer start at 1.
    gc_at(&consumer, host.time.now_secs() + 10);
    let consumer_copy = copy(&run_dir_of(&host, run), "tamper-consumer");
    assert!(consumer_copy.join("ANCHOR").exists());
    assert!(
        check(&consumer_copy).sound(),
        "{}",
        check(&consumer_copy).render()
    );
    std::fs::remove_file(consumer_copy.join("ANCHOR")).expect("deleted");
    let report = check(&consumer_copy);
    assert!(!report.sound(), "{}", report.render());
}

/// BUG-0117: a view file (`STATE`, `ANCHOR`, `PRUNED`) whose checksum does not match is a
/// finding naming it, never an error that ends the check: the batches and records are still
/// checked and reported beside it.
#[test]
fn a_damaged_view_file_is_a_finding_and_the_check_goes_on() {
    let host = Host::new("verify-views");
    let consumer = host
        .streams()
        .register_consumer(SPACE, descriptor(), Text)
        .expect("registered")
        .with_retention(Arc::new(Kept(Some(1))));
    let producer = small_sealer(&host, descriptor());
    let run = acknowledged(&producer, &consumer, &host, 6);
    for at in 6..10 {
        producer
            .append(&ledger(1), &format!("r{at}"))
            .expect("appended");
    }
    while let Sealing::Sealed { .. } = producer.seal(&ledger(1), 2).expect("sealed") {}
    gc(&producer);
    let keys = super::verify::Keys::from_document(
        &host.attest.export_document().expect("the ring exports"),
        DATA_ATTEST,
    )
    .expect("the keys");
    let descriptors = [descriptor()];
    let producer_dir = host.producer_dir(&ledger(1));
    let batches = PathBuf::from("batches").join(hex(&run));
    for view in [
        PathBuf::from("STATE"),
        batches.join("ANCHOR"),
        batches.join("PRUNED"),
    ] {
        assert!(producer_dir.join(&view).exists(), "{}", view.display());
    }
    let sound =
        super::verify::verify_directory(&producer_dir, &keys, &descriptors).expect("checked");
    assert!(sound.sound(), "{}", sound.render());

    for view in [
        PathBuf::from("STATE"),
        batches.join("ANCHOR"),
        batches.join("PRUNED"),
    ] {
        let name = view
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        let copy = scratch(&format!("views-{name}"))
            .join(producer_dir.file_name().expect("the producer's name"));
        copy_tree(&producer_dir, &copy);
        let file = copy.join(&view);
        let mut bytes = std::fs::read(&file).expect("the view");
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        std::fs::write(&file, bytes).expect("flipped");
        let report = super::verify::verify_directory(&copy, &keys, &descriptors)
            .expect("a damaged view is a finding, not an error");
        assert!(!report.sound(), "{name}: {}", report.render());
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.contains(&format!("`{name}` does not read"))),
            "{name}: {}",
            report.render()
        );
        assert!(report.batches > 0, "{name}: the batches are still checked");
        assert!(report.records > 0, "{name}: the records are still checked");
    }
}

/// BUG-0166: a batch signed at or after its key's `compromised_at` is a finding, unless a later
/// batch of the run, signed by a key not compromised, chains over it; one signed before stands,
/// and is noted with the revocation's times.
#[test]
fn a_batch_signed_after_its_keys_compromise_fails_the_check() {
    let host = Host::new("verify-compromised");
    let consumer = host
        .streams()
        .register_consumer(SPACE, descriptor(), Text)
        .expect("registered");
    let producer = small_sealer(&host, descriptor());
    let run = acknowledged(&producer, &consumer, &host, 6);
    let descriptors = [descriptor()];
    let producer_dir = host.producer_dir(&ledger(1));
    let batches = producer_dir.join("batches").join(hex(&run));
    let last = batch::SealedBatch::decode(&std::fs::read(batches.join("5-6.jws")).expect("read"))
        .expect("decoded");
    let kid = last.kid().expect("a kid");
    let signed = permguard_core::time::from_rfc3339(
        &last.envelope_unverified().expect("an envelope").created_at,
    )
    .expect("a time");
    let revoked = |compromised_at: i64| {
        let mut document: serde_json::Value =
            serde_json::from_str(&host.attest.export_document().expect("the ring exports"))
                .expect("JSON");
        document["revoked"] = serde_json::json!([{
            "kid": kid,
            "at": signed + 7200,
            "reason": "test compromise",
            "compromised_at": compromised_at,
        }]);
        super::verify::Keys::from_document(&document.to_string(), DATA_ATTEST).expect("the keys")
    };
    let check = |dir: &Path, keys: &super::verify::Keys| {
        super::verify::verify_directory(dir, keys, &descriptors).expect("checked")
    };

    // Compromised after every batch was signed: they stand, and the revocation is named.
    let report = check(&producer_dir, &revoked(signed + 3600));
    assert!(report.sound(), "{}", report.render());
    assert!(
        report.notes.iter().any(|note| note.contains(&kid)
            && note.contains("compromised since")
            && note.contains("it stands")),
        "{}",
        report.render()
    );

    // Compromised before: every batch could be a forgery, and nothing later vouches for them.
    let report = check(&producer_dir, &revoked(signed - 60));
    assert!(!report.sound(), "{}", report.render());
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|finding| finding.contains(&kid) && finding.contains("could have signed it"))
            .count(),
        3,
        "{}",
        report.render()
    );

    // Without a compromise time, the revocation itself is the boundary.
    let mut document: serde_json::Value =
        serde_json::from_str(&host.attest.export_document().expect("the ring exports"))
            .expect("JSON");
    document["revoked"] = serde_json::json!([{ "kid": kid, "at": signed - 60, "reason": "" }]);
    let keys =
        super::verify::Keys::from_document(&document.to_string(), DATA_ATTEST).expect("the keys");
    assert!(!check(&producer_dir, &keys).sound());

    // A later batch signed before the compromise chains over the earlier ones: they stand.
    let altered =
        scratch("compromised-chained").join(producer_dir.file_name().expect("the producer's name"));
    copy_tree(&producer_dir, &altered);
    let earlier = resign(
        &host,
        &last,
        |_| {},
        |envelope| {
            envelope.created_at = permguard_core::time::to_rfc3339(signed - 3600);
        },
    );
    std::fs::write(
        altered.join("batches").join(hex(&run)).join("5-6.jws"),
        earlier.encode().expect("encoded"),
    )
    .expect("replaced");
    let report = check(&altered, &revoked(signed - 60));
    assert!(report.sound(), "{}", report.render());
    assert_eq!(
        report
            .notes
            .iter()
            .filter(|note| note.contains("chains over it"))
            .count(),
        2,
        "{}",
        report.render()
    );
}

/// WP-5.7c, after the mutants: batches signed by the ring's own key and still refused — one that
/// breaks the chain, one of another stream; an anchor whose checkpoint is another batch; a
/// consumer's records no batch signed.
#[test]
fn the_offline_check_refuses_well_signed_lies() {
    let host = Host::new("verify-lies");
    let consumer = host
        .streams()
        .register_consumer(SPACE, descriptor(), Text)
        .expect("registered")
        .with_retention(Arc::new(Kept(Some(1))));
    let producer = small_sealer(&host, descriptor());
    let run = acknowledged(&producer, &consumer, &host, 6);
    let keys = super::verify::Keys::from_document(
        &host.attest.export_document().expect("the ring exports"),
        DATA_ATTEST,
    )
    .expect("the keys");
    let descriptors = [descriptor()];
    let check =
        |dir: &Path| super::verify::verify_directory(dir, &keys, &descriptors).expect("checked");
    let copy = |from: &Path, tag: &str| -> PathBuf {
        let to = scratch(tag).join(from.file_name().expect("a name"));
        copy_tree(from, &to);
        to
    };
    let producer_dir = host.producer_dir(&ledger(1));
    let batches = producer_dir.join("batches").join(hex(&run));
    let envelope_of = |bytes: &[u8]| {
        batch::SealedBatch::decode(bytes)
            .expect("decoded")
            .envelope_unverified()
            .expect("an envelope")
    };
    let first = std::fs::read(batches.join("1-2.jws")).expect("the first batch");
    let second = envelope_of(&std::fs::read(batches.join("3-4.jws")).expect("the second"));

    // Signed by the ring, the right records, a chain that does not continue.
    let altered = copy(&producer_dir, "lies-chain");
    let broken = forge(
        &host,
        run,
        3,
        format!("sha256:{}", "0".repeat(64)),
        &["r2", "r3"],
        1,
    );
    std::fs::write(
        altered.join("batches").join(hex(&run)).join("3-4.jws"),
        broken,
    )
    .expect("replaced");
    let report = check(&altered);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.contains("does not continue the chain")),
        "{}",
        report.render()
    );

    // Signed by the ring, continuing the chain, of another resource.
    let altered = copy(&producer_dir, "lies-stream");
    let foreign = forge_with(
        host.attest.as_ref(),
        &host,
        run,
        5,
        second.head.clone(),
        vec![b"r4".to_vec(), b"r5".to_vec()],
        1,
        |envelope| envelope.stream_key.resource = ledger(2).to_string(),
    );
    std::fs::write(
        altered.join("batches").join(hex(&run)).join("5-6.jws"),
        foreign,
    )
    .expect("replaced");
    let report = check(&altered);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.contains("is of another stream")),
        "{}",
        report.render()
    );

    // A consumer's records no batch signed, its STATE gone with the batch.
    let consumer_run = run_dir_of(&host, run);
    let altered = copy(&consumer_run, "lies-unsigned");
    std::fs::remove_file(altered.join("batches").join("5-6.jws")).expect("deleted");
    std::fs::remove_file(altered.join("STATE")).expect("deleted");
    let report = check(&altered);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.contains("no batch signed")),
        "{}",
        report.render()
    );

    // An anchor whose checkpoint is another batch, its covering made to match.
    gc_at(&consumer, host.time.now_secs() + 10);
    let altered = copy(&consumer_run, "lies-anchor");
    let held = super::anchor::Anchor::decode(
        &permguard_host_core::storage::write::read_view(
            &permguard_host_core::storage::Dir::open(&altered).expect("dir"),
            super::anchor::ANCHOR,
            permguard_host_core::storage::format::VIEW,
        )
        .expect("read")
        .expect("an anchor"),
    )
    .expect("decoded");
    let mut covering = held.covering.clone();
    if let Some(last) = covering.last_mut() {
        *last = super::anchor::envelope_digest(&envelope_of(&first)).expect("a digest");
    }
    let lying = super::anchor::Anchor {
        checkpoint: first.clone(),
        covering,
        ..held
    };
    permguard_host_core::storage::write::replace_view(
        &permguard_host_core::storage::Dir::open(&altered).expect("dir"),
        super::anchor::ANCHOR,
        permguard_host_core::storage::format::VIEW,
        &lying.encode().expect("encodes"),
    )
    .expect("replaced");
    let report = check(&altered);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.contains("checkpoint ends at 2")),
        "{}",
        report.render()
    );
}

/// WP-6.2a: a Plane reads back the runs of a stream it produces, in the order they opened, and a
/// run's records from any sequence, on small segments and across a rollover.
#[test]
fn a_producer_reads_back_its_runs_and_their_records() {
    use permguard_host::composition::StreamAppender;
    let host = Host::new("read-back");
    let producer = host
        .streams()
        .with_segment_bytes(256)
        .register_producer(SPACE, descriptor(), Text)
        .expect("registered");
    assert!(
        producer.produced_runs(&ledger(1)).expect("runs").is_empty(),
        "a stream never opened holds no run"
    );
    for at in 0..20 {
        producer
            .append(&ledger(1), &format!("first-{at}"))
            .expect("appended");
    }
    let first = producer
        .state(&ledger(1))
        .expect("state")
        .expect("a run")
        .run_id;
    producer.rollover(&ledger(1), None).expect("rolled over");
    for at in 0..7 {
        producer
            .append(&ledger(1), &format!("second-{at}"))
            .expect("appended");
    }
    let runs = StreamAppender::runs(&producer, &ledger(1)).expect("runs");
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].run, first);
    assert_eq!((runs[0].last_seq, runs[0].ended), (20, true));
    assert_eq!((runs[1].last_seq, runs[1].ended), (7, false));
    assert_eq!(runs[1].low_watermark, 1);
    let second = runs[1].run;

    let page = StreamAppender::records(&producer, &ledger(1), &first, 14, 4).expect("read");
    let seqs: Vec<u64> = page.records.iter().map(|(seq, _)| *seq).collect();
    assert_eq!(seqs, [14, 15, 16, 17]);
    assert_eq!(page.records[0].1, b"first-13".to_vec());
    assert_eq!(page.low_watermark, None);
    let page = StreamAppender::records(&producer, &ledger(1), &second, 1, 100).expect("read");
    assert_eq!(page.records.len(), 7, "only the run asked for");
    assert_eq!(page.records[6].1, b"second-6".to_vec());
    // Written since the last read: seen by the next.
    producer
        .append(&ledger(1), &"second-7".to_owned())
        .expect("appended");
    let page = StreamAppender::records(&producer, &ledger(1), &second, 8, 10).expect("read");
    assert_eq!(page.records, vec![(8, b"second-7".to_vec())]);
    assert!(
        StreamAppender::records(&producer, &ledger(1), &[9; 16], 1, 10)
            .expect("read")
            .records
            .is_empty(),
        "a run the stream never held"
    );
    // Reopened, nothing remembered: read from the journal again.
    drop(producer);
    let reopened = host.producer();
    let page = StreamAppender::records(&reopened, &ledger(1), &first, 20, 10).expect("read");
    assert_eq!(page.records, vec![(20, b"first-19".to_vec())]);
}

/// WP-6.2a: a floor a Plane registers through the composition replaces the one the producer was
/// built with, and `KeepWhole` keeps every run until it does.
#[test]
fn a_floor_registered_through_the_composition_bounds_a_history_stream() {
    use permguard_host::composition::StreamAppender as _;
    struct Floor(u64);
    impl permguard_host::composition::StreamFloor for Floor {
        fn retention_safe(&self, _: &str, _: &[u8; 16]) -> Option<u64> {
            Some(self.0)
        }
    }
    let history = Descriptor {
        retention: Retention::History,
        ..descriptor()
    };
    let host = Host::new("plane-floor");
    let consumer = host
        .streams()
        .register_consumer(SPACE, history.clone(), Text)
        .expect("registered");
    let producer =
        small_sealer(&host, history).with_retention_floor(Arc::new(super::retention::KeepWhole));
    acknowledged(&producer, &consumer, &host, 8);
    assert_eq!(
        gc(&producer)[0].run,
        None,
        "kept whole until the Plane says"
    );
    producer
        .retain_above(Arc::new(Floor(5)))
        .expect("registered");
    assert_eq!(
        gc(&producer)[0].through,
        4,
        "the last whole batch at or below 5"
    );
}

/// WP-6.2c2a: an origin's batches, as the origin shipped them, are imported into the origin's own
/// run of the member's consumer under the origin's membership, epoch and registered keys; a batch
/// the origin's keys do not verify is not; the import's state reads back as kept.
#[test]
fn an_origins_batches_import_into_its_own_run_under_its_registered_keys() {
    use permguard_host::composition::{ImportOrigin, Imported, StreamImport as _};
    use permguard_host::tasks::import::{Gap, RETENTION, State};

    let origin = Host::new("import-origin");
    let importer = Host::new("import-member");
    let consumer = consumer_on(&importer);
    let (producer, run, batches) = shipped(&origin, 3, 2);
    assert_eq!(batches.len(), 2);
    let keys = keys_of(&origin);
    let from = ImportOrigin {
        membership_id: MEMBERSHIP,
        epoch: 1,
        host_id: origin.identity.host_id(),
        keys: &keys,
    };
    let held = |consumer: &Consumer<Text>| {
        consumer
            .held(&ledger(1), &origin.identity.host_id(), &run)
            .expect("read")
    };
    assert_eq!(held(&consumer), 0);
    assert_eq!(
        consumer
            .import(&ledger(1), &from, &ship_of(&origin, &batches[0]))
            .expect("imported"),
        Imported::Admitted { acked: 2 }
    );
    // Out of order, then in order, then the same again.
    assert!(matches!(
        consumer
            .import(&ledger(1), &from, &ship_of(&origin, &batches[1]))
            .expect("imported"),
        Imported::Admitted { acked: 3 }
    ));
    assert_eq!(
        consumer
            .import(&ledger(1), &from, &ship_of(&origin, &batches[1]))
            .expect("imported"),
        Imported::Admitted { acked: 3 },
        "a batch held already"
    );
    assert_eq!(held(&consumer), 3);
    // Kept verbatim in the origin's own run, beside nothing of the importer's.
    let runs = permguard_host::composition::StreamConsumerReads::runs(&consumer, &ledger(1))
        .expect("runs");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].producer, origin.identity.host_id());

    // Under another Host's keys, or another membership, nothing is imported.
    let stranger = Host::new("import-stranger");
    let other = Host::new("import-member-2");
    let fresh = consumer_on(&other);
    let wrong_keys = keys_of(&stranger);
    for wrong in [
        ImportOrigin {
            keys: &wrong_keys,
            ..from
        },
        ImportOrigin {
            membership_id: [9; 16],
            ..from
        },
    ] {
        assert_eq!(
            fresh
                .import(&ledger(1), &wrong, &ship_of(&origin, &batches[0]))
                .expect("answered"),
            Imported::Unverifiable
        );
    }
    assert_eq!(held(&fresh), 0);
    assert_eq!(
        fresh
            .import(&ledger(1), &from, &ship_of(&origin, &batches[1]))
            .expect("answered"),
        Imported::OutOfOrder { acked: 0 },
        "the run starts at its first sequence"
    );

    // A batch that forks what is held names the run it forked in; a later batch of another run
    // of the origin is answered with that run, the origin's stream closed here.
    let forked = forge(
        &origin,
        run,
        1,
        batch::GENESIS_HEAD.to_owned(),
        &["other"],
        1,
    );
    assert_eq!(
        consumer
            .import(&ledger(1), &from, &ship_of(&origin, &forked))
            .expect("answered"),
        Imported::Fork { run, at: 1 }
    );
    let later_run = producer
        .rollover(&ledger(1), Some(fence(1)))
        .expect("rolled over")
        .run_id;
    assert_ne!(later_run, run);
    producer
        .append(&ledger(1), &"s0".to_owned())
        .expect("appended");
    let mut later = Vec::new();
    while let Sealing::Sealed { bytes, .. } = producer.seal(&ledger(1), 1).expect("sealed") {
        later.push(bytes);
    }
    assert!(matches!(
        consumer
            .import(&ledger(1), &from, &ship_of(&origin, &later[0]))
            .expect("answered"),
        Imported::Fork { run: marked, .. } if marked == run
    ));

    // The import's state of the ledger.
    assert_eq!(consumer.import_state(&ledger(1)).expect("read"), None);
    let state = State {
        membership_id: [4; 16],
        revision: [5; 32],
        checkpoint: vec![6; 10],
        verified_at: 1_800_000_000,
        gaps: vec![Gap {
            origin: origin.identity.host_id(),
            run,
            from: 9,
            through: Some(12),
            reason: RETENTION.to_owned(),
            detected_at: 1_800_000_001,
            revision: [5; 32],
            accepted_at: None,
            accepted_by: None,
        }],
    };
    consumer
        .keep_import_state(&ledger(1), &state)
        .expect("kept");
    assert_eq!(
        consumer.import_state(&ledger(1)).expect("read"),
        Some(state)
    );
    assert_eq!(consumer.import_state(&ledger(2)).expect("read"), None);
    // Read through the handle a Plane holds, and the floor a Plane registers marks the consumer.
    assert_eq!(
        permguard_host::composition::StreamConsumerReads::import_state(&consumer, &ledger(1))
            .expect("read")
            .map(|held| held.verified_at),
        Some(1_800_000_000)
    );
    assert!(!consumer.plane_floor_registered());
    struct Keep;
    impl permguard_host::composition::StreamFloor for Keep {
        fn retention_safe(&self, _: &str, _: &[u8; 16]) -> Option<u64> {
            Some(0)
        }
    }
    permguard_host::composition::StreamConsumerReads::retain_above(&consumer, Arc::new(Keep))
        .expect("registered");
    assert!(consumer.plane_floor_registered());
    // The state beside the runs leaves the runs as they were.
    assert_eq!(
        permguard_host::composition::StreamConsumerReads::runs(&consumer, &ledger(1))
            .expect("runs")
            .len(),
        1
    );
}

/// WP-6.2c2b1, after the review: a consumer of a `history` stream whose retention leaves its
/// imported runs to the Plane's floor keeps a run the floor never measured whole, and deletes a
/// measured one through the floor, never past it.
#[test]
fn a_consumer_keeps_an_unmeasured_run_and_prunes_a_measured_one_to_its_floor() {
    use permguard_host::composition::{StreamConsumerReads as _, StreamFloor};

    struct Measured(std::sync::Mutex<Option<u64>>);
    impl StreamFloor for Measured {
        fn retention_safe(&self, _: &str, _: &[u8; 16]) -> Option<u64> {
            *self.0.lock().expect("lock")
        }
    }
    let history = Descriptor {
        retention: Retention::History,
        ..descriptor()
    };
    let host = Host::new("prune-consumer-floor");
    let consumer = host
        .streams()
        .register_consumer(SPACE, history.clone(), Text)
        .expect("registered")
        .with_retention(Arc::new(Kept(Some(0))));
    let producer = small_sealer(&host, history);
    acknowledged(&producer, &consumer, &host, 8);
    let floor = Arc::new(Measured(std::sync::Mutex::new(None)));
    consumer
        .retain_above(Arc::clone(&floor) as Arc<dyn StreamFloor>)
        .expect("registered");
    assert_eq!(gc(&consumer)[0].run, None, "never measured: kept whole");
    *floor.0.lock().expect("lock") = Some(5);
    assert_eq!(
        gc(&consumer)[0].through,
        4,
        "the last whole batch at or below the floor"
    );
}

/// A coordinator's consumer of the test stream at `boot`'s incarnation: the subscription as the
/// member's ship pass names it in a session (WP-7.9b).
fn under(boot: u8) -> Subscribed<'static> {
    Subscribed {
        coordinator_boot_id: Some([boot; 16]),
        ..subscribed("decisions", true, 1)
    }
}

/// Six records sealed two a batch, the first batch shipped and acknowledged under incarnation 1,
/// deleted when `prune_first`, the coordinator's consumer copied aside as its snapshot, then the
/// rest shipped: the producer, its run, the snapshot of the consumer and where it lives.
fn drilled(host: &Host, prune_first: bool) -> (Producer<Text>, [u8; 16], PathBuf, PathBuf) {
    let consumer = consumer_on(host);
    let (producer, run) = streaming(host, 6);
    for _ in 0..3 {
        sealed(producer.seal(&ledger(1), 2).expect("sealed"));
    }
    let resource = ledger(1).to_string();
    let before = under(1);
    producer.due(&before).expect("due");
    let first = producer
        .next(&before, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let (answer, _) = ingest(&consumer, host, &first.body).expect("ingested");
    assert!(
        producer
            .answered(
                &before,
                &resource,
                &first,
                &answer.encode().expect("encodes")
            )
            .expect("answered")
    );
    if prune_first {
        gc(&producer);
    }
    let live = consumer_run_dir(host, host, &run)
        .parent()
        .expect("the producer's directory")
        .to_path_buf();
    let snapshot = host.root.join("consumer-snapshot");
    copy_tree(&live, &snapshot);
    assert!(
        pump(&producer, &consumer, host, &before, keys_of(host), 1)
            .iter()
            .all(|outcome| *outcome == Outcome::Ok)
    );
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        6
    );
    (producer, run, snapshot, live)
}

/// The coordinator's consumer put back from `snapshot`, as a restore of its volume does.
fn restore_consumer(host: &Host, snapshot: &Path, live: &Path) -> Consumer<Text> {
    std::fs::remove_dir_all(live).expect("the live consumer is gone");
    copy_tree(snapshot, live);
    consumer_on(host)
}

/// WP-7.9b, the restore drill: a coordinator restored from a snapshot answers the first session
/// of its new incarnation from its restored position; the producer rewinds that run and resends
/// the retained batches byte for byte until the coordinator holds everything again. Below the
/// acknowledgement under the same incarnation is still `ack_behind`.
#[test]
fn a_restored_coordinator_is_resent_from_its_restored_position() {
    let host = Host::new("drill");
    let (producer, run, snapshot, live) = drilled(&host, false);
    let batches = host
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run));
    let kept: Vec<Vec<u8>> = ["3-4.jws", "5-6.jws"]
        .iter()
        .map(|name| std::fs::read(batches.join(name)).expect("retained"))
        .collect();
    let consumer = restore_consumer(&host, &snapshot, &live);
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        2
    );
    producer
        .append(&ledger(1), &"r6".to_owned())
        .expect("appended");

    let after = under(2);
    let resource = ledger(1).to_string();
    let mut outcomes = Vec::new();
    let mut resent = Vec::new();
    while let Some(shipment) = producer
        .next(&after, &resource, 448 * 1024, u64::MAX)
        .expect("next")
    {
        resent.push(shipment.body.clone());
        let (answer, _) = ingest(&consumer, &host, &shipment.body).expect("ingested");
        outcomes.push(answer.outcome);
        if !producer
            .answered(
                &after,
                &resource,
                &shipment,
                &answer.encode().expect("encodes"),
            )
            .expect("answered")
        {
            break;
        }
    }
    // The batch past its position first, then everything from it, then the new batch.
    assert_eq!(outcomes.first(), Some(&Outcome::OutOfOrder));
    assert!(outcomes[1..].iter().all(|outcome| *outcome == Outcome::Ok));
    assert_eq!(resent[1], ship_of(&host, &kept[0]), "byte for byte");
    assert_eq!(resent[2], ship_of(&host, &kept[1]), "byte for byte");
    let held = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(held.state, SubscriptionState::Active);
    assert_eq!(held.acked(&run), 7);
    assert_eq!(held.boot(&run), Some([2; 16]));
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        7
    );

    // The same incarnation answering below what it acknowledged lost records: an incident.
    producer
        .append(&ledger(1), &"r7".to_owned())
        .expect("appended");
    let shipment = producer
        .next(&after, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let behind = Answer {
        outcome: Outcome::OutOfOrder,
        acked: 3,
        expected_seq: Some(4),
    }
    .encode()
    .expect("encodes");
    assert!(
        !producer
            .answered(&after, &resource, &shipment, &behind)
            .expect("answered")
    );
    let held = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(
        held.state,
        SubscriptionState::Stopped {
            reason: permguard_core::codes::stream::ACK_BEHIND.to_owned()
        }
    );
    assert_eq!(held.acked(&run), 7);
}

/// WP-7.9b: a coordinator restored below what the producer already deleted is a durable
/// producer gap: the subscription stops `producer_gap`, its acknowledgement kept, nothing resent
/// or reconstructed; the coordinator stays at its restored position.
#[test]
fn a_coordinator_restored_below_a_deleted_prefix_is_a_producer_gap() {
    let host = Host::new("drill-gap");
    let (producer, run, snapshot, live) = drilled(&host, false);
    gc(&producer);
    let batches = host
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run));
    assert!(
        !batches.join("3-4.jws").exists(),
        "deleted once acknowledged"
    );
    let consumer = restore_consumer(&host, &snapshot, &live);
    producer
        .append(&ledger(1), &"r6".to_owned())
        .expect("appended");
    let outcomes = pump(&producer, &consumer, &host, &under(2), keys_of(&host), 1);
    assert_eq!(outcomes, vec![Outcome::OutOfOrder]);
    let held = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(
        held.state,
        SubscriptionState::Stopped {
            reason: permguard_core::codes::stream::PRODUCER_GAP.to_owned()
        }
    );
    assert_eq!(held.acked(&run), 6);
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        2
    );
}

/// WP-7.9b: a coordinator restored exactly at what the producer deleted needs nothing deleted:
/// it is resent from the first retained batch.
#[test]
fn a_coordinator_restored_at_the_deleted_edge_is_resent() {
    let host = Host::new("drill-edge");
    let (producer, run, snapshot, live) = drilled(&host, true);
    let batches = host
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run));
    assert!(!batches.join("1-2.jws").exists(), "the first batch went");
    let consumer = restore_consumer(&host, &snapshot, &live);
    producer
        .append(&ledger(1), &"r6".to_owned())
        .expect("appended");
    let outcomes = pump(&producer, &consumer, &host, &under(2), keys_of(&host), 1);
    assert_eq!(outcomes.first(), Some(&Outcome::OutOfOrder));
    assert!(outcomes[1..].iter().all(|outcome| *outcome == Outcome::Ok));
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        7
    );
}

/// BUG-0186: a member idle since its coordinator acknowledged everything has nothing due, yet
/// the stream it acknowledged under another incarnation is named once a lease says the
/// coordinator restarted from a snapshot, and probing it resends what the snapshot lost.
#[test]
fn a_fully_acknowledged_stream_is_named_for_a_restored_coordinator() {
    use permguard_host::composition::StreamShipping as _;
    let host = Host::new("drill-idle");
    let (producer, run, snapshot, live) = drilled(&host, false);
    let resource = ledger(1).to_string();
    assert!(producer.due(&under(1)).expect("due").is_empty(), "idle");
    assert_eq!(
        producer.held(&under(1)).expect("held"),
        vec![resource.clone()]
    );
    assert!(
        producer
            .acked_elsewhere(&under(1))
            .expect("read")
            .is_empty(),
        "the same incarnation"
    );
    assert_eq!(
        producer.acked_elsewhere(&under(2)).expect("read"),
        vec![resource.clone()],
        "another incarnation"
    );
    let consumer = restore_consumer(&host, &snapshot, &live);
    let restored = under(2);
    let mut outcomes = Vec::new();
    while let Some(shipment) = producer
        .next(&restored, &resource, 448 * 1024, u64::MAX)
        .expect("next")
    {
        let (answer, _) =
            ingest_at(&consumer, &host, &shipment.body, 1, keys_of(&host)).expect("ingested");
        outcomes.push(answer.outcome);
        if !producer
            .answered(
                &restored,
                &resource,
                &shipment,
                &answer.encode().expect("encodes"),
            )
            .expect("answered")
        {
            break;
        }
    }
    assert!(!outcomes.is_empty(), "probed");
    assert_eq!(
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        6,
        "resent whole: {outcomes:?}"
    );
    assert!(
        producer
            .acked_elsewhere(&under(2))
            .expect("read")
            .is_empty(),
        "nothing more under that incarnation"
    );
}

/// BUG-0476: a run acknowledged whole under another incarnation whose batches are all deleted
/// cannot be probed, so it is not named: naming it opened a session and warned at every pass.
#[test]
fn a_run_with_no_batch_left_to_probe_is_not_named_for_another_incarnation() {
    use permguard_host::composition::StreamShipping as _;
    let host = Host::new("drill-pruned");
    let (producer, run, _, _) = drilled(&host, false);
    let resource = ledger(1).to_string();
    gc(&producer);
    let batches = host
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run));
    assert!(
        std::fs::read_dir(&batches).map_or(true, |mut entries| !entries.any(|entry| entry
            .expect("an entry")
            .file_name()
            .to_string_lossy()
            .ends_with(".jws"))),
        "every acknowledged batch went"
    );
    assert!(
        producer
            .acked_elsewhere(&under(2))
            .expect("read")
            .is_empty(),
        "nothing to probe, nothing named"
    );
    assert_eq!(
        producer
            .next(&under(2), &resource, 448 * 1024, u64::MAX)
            .expect("next"),
        None
    );
}

/// WP-7.9b, after the review: a coordinator restored before a run it had acknowledged whole is
/// probed for that run in the first session of its new incarnation; what it lost of the earlier
/// run and of the later one is resent, and both runs end acknowledged by the restored consumer.
#[test]
fn a_restored_coordinator_is_probed_for_the_runs_it_had_acknowledged_whole() {
    let host = Host::new("drill-runs");
    let (producer, first, snapshot, live) = drilled(&host, false);
    let successor = producer
        .rollover(&ledger(1), Some(fence(1)))
        .expect("rolled over")
        .run_id;
    for at in 6..8 {
        producer
            .append(&ledger(1), &format!("r{at}"))
            .expect("appended");
    }
    {
        let consumer = consumer_on(&host);
        assert!(
            pump(&producer, &consumer, &host, &under(1), keys_of(&host), 1)
                .iter()
                .all(|outcome| *outcome == Outcome::Ok)
        );
        assert_eq!(
            consumer
                .acked(&ledger(1), host.identity.host_id(), successor)
                .expect("acked"),
            2
        );
    }
    let consumer = restore_consumer(&host, &snapshot, &live);
    producer
        .append(&ledger(1), &"r8".to_owned())
        .expect("appended");
    let outcomes = pump(&producer, &consumer, &host, &under(2), keys_of(&host), 1);
    assert!(
        outcomes.contains(&Outcome::OutOfOrder),
        "the probe found the loss: {outcomes:?}"
    );
    let held = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(held.state, SubscriptionState::Active);
    assert_eq!(
        (held.boot(&first), held.boot(&successor)),
        (Some([2; 16]), Some([2; 16]))
    );
    let acked = |run: [u8; 16]| {
        consumer
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked")
    };
    assert_eq!((acked(first), acked(successor)), (6, 3));
    // Probed once: nothing more is due under that incarnation.
    assert!(pump(&producer, &consumer, &host, &under(2), keys_of(&host), 1).is_empty());
}

/// WP-7.9b, after the review: an answer that states no position, `unverifiable`, records no
/// incarnation: once the subscription's backoff ends, the restored coordinator's first position is
/// still read as a restore and resent from, never as `ack_behind`.
#[test]
fn an_unverifiable_first_answer_leaves_the_restore_to_the_next() {
    let host = Host::new("drill-unverifiable");
    let (producer, run, snapshot, live) = drilled(&host, false);
    let consumer = restore_consumer(&host, &snapshot, &live);
    producer
        .append(&ledger(1), &"r6".to_owned())
        .expect("appended");
    let resource = ledger(1).to_string();
    let after = under(2);
    let shipment = producer
        .next(&after, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let unverifiable = Answer {
        outcome: Outcome::Unverifiable,
        acked: 2,
        expected_seq: None,
    }
    .encode()
    .expect("encodes");
    assert!(
        !producer
            .answered(&after, &resource, &shipment, &unverifiable)
            .expect("answered")
    );
    let held = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(
        held.state,
        SubscriptionState::Active,
        "backed off, never stopped"
    );
    assert_eq!(held.boot(&run), Some([1; 16]));
    let resumed = Subscribed {
        epoch: 2,
        ..under(2)
    };
    // Its first backoff is at most a tenth of a second.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while producer.due(&resumed).expect("due").is_empty() {
        assert!(std::time::Instant::now() < deadline, "the backoff ends");
        std::thread::sleep(Duration::from_millis(20));
    }
    let outcomes = pump(&producer, &consumer, &host, &resumed, keys_of(&host), 1);
    assert_eq!(outcomes.first(), Some(&Outcome::OutOfOrder));
    let held = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(held.state, SubscriptionState::Active);
    assert_eq!(held.acked(&run), 7);
}

/// WP-7.9b, after the review: a subscription grown past what its decoder reads is refused when
/// it would be written, never written unreadable.
#[test]
fn a_subscription_past_its_bound_is_never_written() {
    let mut subscription = Subscription {
        membership_id: MEMBERSHIP,
        task_id: "decisions".to_owned(),
        required: true,
        runs: Vec::new(),
        boots: Vec::new(),
        points: Vec::new(),
        state: SubscriptionState::Active,
    };
    for at in 0..4096_u32 {
        let mut run = [0_u8; 16];
        run[..4].copy_from_slice(&at.to_be_bytes());
        subscription.runs.push((run, u64::from(at)));
        subscription.boots.push((run, [9; 16]));
    }
    assert!(subscription.encode().is_err());
    subscription.runs.truncate(8);
    subscription.boots.truncate(8);
    let bytes = subscription.encode().expect("within its bound");
    assert_eq!(Subscription::decode(&bytes).expect("reads"), subscription);
}

/// A producer on `host` keeping each batch `retention` after it is acknowledged, streaming four
/// records on `ledger(1)` under the test fence (WP-7.9b).
fn retaining(host: &Host, retention: Duration) -> (Producer<Text>, [u8; 16]) {
    let producer = host.sealer().with_acknowledged_retention(retention);
    let run = producer
        .open_run(&ledger(1), Some(fence(1)))
        .expect("opened")
        .run_id;
    for at in 0..4 {
        producer
            .append(&ledger(1), &format!("r{at}"))
            .expect("appended");
    }
    (producer, run)
}

/// Moves `host`'s clock `secs` forward, wall and monotonic alike.
fn elapse(
    wall: &permguard_host::time::ManualClock,
    mono: &permguard_host::time::ManualMonotonic,
    secs: u64,
) {
    wall.jump(i64::try_from(secs).expect("in range"));
    mono.advance(Duration::from_secs(secs));
}

/// WP-7.9b, the retention floor: a batch every required subscription acknowledged is kept the
/// acknowledged retention after the acknowledgement, then deleted; without one it goes at once.
#[test]
fn an_acknowledged_batch_is_kept_the_retention_then_deleted() {
    let (host, wall, mono) = manual_host("retention");
    let consumer = consumer_on(&host);
    let (producer, run) = retaining(&host, Duration::from_secs(3600));
    let shipping = subscribed("decisions", true, 1);
    producer.due(&shipping).expect("due");
    assert!(
        pump(&producer, &consumer, &host, &shipping, keys_of(&host), 1)
            .iter()
            .all(|outcome| *outcome == Outcome::Ok)
    );
    let held = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(held.points(&run).len(), 1, "the acknowledgement's time");
    let batch = host
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run))
        .join("1-4.jws");
    gc(&producer);
    assert!(batch.exists(), "acknowledged just now");
    elapse(&wall, &mono, 3599);
    gc(&producer);
    assert!(batch.exists(), "within the retention");
    elapse(&wall, &mono, 1);
    gc(&producer);
    assert!(!batch.exists(), "the retention elapsed");
}

/// WP-7.9b: an acknowledgement recorded before the retention was set has no time: the first pass
/// stamps it, and it is kept the retention from there.
#[test]
fn an_acknowledgement_from_before_the_retention_ages_from_the_first_pass() {
    let (host, wall, mono) = manual_host("retention-late");
    let consumer = consumer_on(&host);
    let (producer, run) = retaining(&host, Duration::ZERO);
    let shipping = subscribed("decisions", true, 1);
    producer.due(&shipping).expect("due");
    pump(&producer, &consumer, &host, &shipping, keys_of(&host), 1);
    let unstamped = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert!(unstamped.points(&run).is_empty(), "no retention, no time");
    drop(producer);
    let producer = host
        .sealer()
        .with_acknowledged_retention(Duration::from_secs(600));
    let batch = host
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run))
        .join("1-4.jws");
    gc(&producer);
    assert!(batch.exists(), "stamped, not deleted");
    let stamped = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(stamped.points(&run).len(), 1);
    elapse(&wall, &mono, 601);
    gc(&producer);
    assert!(!batch.exists(), "aged from the stamp");
}

/// WP-7.9b: the points an acknowledgement keeps stay few however often it moves, and every
/// sequence they call deletable at a time was acknowledged by then.
#[test]
fn acknowledgement_points_stay_few_and_never_overstate() {
    let retention = 1600_u64;
    let mut subscription = Subscription::new(&subscribed("decisions", true, 1));
    let run = [4_u8; 16];
    let start = 1_800_000_000_u64;
    let mut truth = Vec::new();
    for second in 0..4 * retention {
        let acked = second + 1;
        subscription.runs = vec![(run, acked)];
        subscription.note_acked(run, start + second, retention);
        truth.push((acked, start + second));
        assert!(subscription.points(&run).len() <= 18, "at {second}");
    }
    let now = start + 4 * retention - 1;
    for back in [0, 1, 99, 100, retention / 2, retention, retention + 1] {
        let cutoff = now - back;
        let claimed = subscription.acked_by(&run, cutoff);
        let true_at = truth
            .iter()
            .filter(|(_, at)| *at <= cutoff)
            .map(|(acked, _)| *acked)
            .max()
            .unwrap_or(0);
        assert!(claimed <= true_at, "at {back}: {claimed} > {true_at}");
    }
    // At the retention's edge it keeps what it must: no further back than a sixteenth.
    let edge = subscription.acked_by(&run, now - retention);
    let true_edge = now - retention - start + 1;
    assert!(
        true_edge - edge <= retention / 16 + 1,
        "{edge} vs {true_edge}"
    );
    // A restore lowering it drops the points above.
    subscription.runs = vec![(run, 10)];
    subscription.note_acked(run, now + 1, retention);
    assert!(
        subscription
            .points(&run)
            .iter()
            .all(|(acked, _)| *acked <= 10)
    );
}

/// WP-7.9b: a run's acknowledgement points are read only oldest first and rising, as they are
/// written.
#[test]
fn acknowledgement_points_out_of_order_are_refused() {
    let mut subscription = Subscription::new(&subscribed("decisions", true, 1));
    let run = [5_u8; 16];
    subscription.runs = vec![(run, 9)];
    for points in [
        vec![(4, 100), (2, 200)],
        vec![(2, 200), (4, 100)],
        vec![(2, 100), (2, 200)],
    ] {
        subscription.points = vec![(run, points)];
        let bytes = subscription.encode().expect("encodes");
        assert!(Subscription::decode(&bytes).is_err());
    }
    subscription.points = vec![(run, vec![(2, 100), (4, 100), (9, 300)])];
    let bytes = subscription.encode().expect("encodes");
    assert_eq!(Subscription::decode(&bytes).expect("reads"), subscription);
}

/// WP-7.9b: with two required subscriptions a batch is kept the retention after the later of
/// their acknowledgements.
#[test]
fn the_retention_runs_from_the_last_required_acknowledgement() {
    let (host, wall, mono) = manual_host("retention-two");
    let consumer = consumer_on(&host);
    let (producer, run) = retaining(&host, Duration::from_secs(3600));
    let first = subscribed("decisions", true, 1);
    let second = subscribed("decisions-copy", true, 1);
    producer.due(&first).expect("due");
    producer.due(&second).expect("due");
    pump(&producer, &consumer, &host, &first, keys_of(&host), 1);
    elapse(&wall, &mono, 1800);
    pump(&producer, &consumer, &host, &second, keys_of(&host), 1);
    let batch = host
        .producer_dir(&ledger(1))
        .join("batches")
        .join(hex(&run))
        .join("1-4.jws");
    elapse(&wall, &mono, 1801);
    gc(&producer);
    assert!(
        batch.exists(),
        "the second acknowledged it 1801 seconds ago"
    );
    elapse(&wall, &mono, 1800);
    gc(&producer);
    assert!(!batch.exists(), "both past the retention");
}

/// WP-7.9b, after the review: a wall clock stepped back within the skew the guard accepts never
/// writes points the decoder refuses, and a run no longer answered collapses to one point once
/// the retention elapsed.
#[test]
fn acknowledgement_points_survive_a_clock_stepped_back_and_collapse_when_idle() {
    let retention = 1600_u64;
    let mut subscription = Subscription::new(&subscribed("decisions", true, 1));
    let run = [6_u8; 16];
    subscription.runs = vec![(run, 3)];
    assert!(subscription.note_acked(run, 1_800_000_100, retention));
    subscription.runs = vec![(run, 5)];
    assert!(subscription.note_acked(run, 1_800_000_095, retention));
    let bytes = subscription.encode().expect("encodes");
    assert_eq!(Subscription::decode(&bytes).expect("reads"), subscription);
    assert_eq!(subscription.points(&run).last(), Some(&(5, 1_800_000_100)));
    for second in 1..200 {
        subscription.runs = vec![(run, 5 + second)];
        subscription.note_acked(run, 1_800_000_100 + second * 10, retention);
    }
    assert!(subscription.points(&run).len() > 1);
    assert!(subscription.note_acked(run, 1_800_000_100 + 2000 + retention, retention));
    assert_eq!(
        subscription.points(&run).len(),
        1,
        "idle past the retention"
    );
    assert!(!subscription.note_acked(run, 1_800_000_100 + 2001 + retention, retention));
}

// ---- The local ship tasks of a Host running both Planes ----

/// SEC-038, SEC-039: a run its Control Plane refuses `ledger_not_held`, a zone or a ledger it does
/// not hold or a tenant it fences `deleting`, is dropped and never sent again, so the spool
/// drains; one refused `tenant_fenced`, a tenant `suspended`, is kept and sent again once the
/// tenant is `open` (Tenants on the volume, Refused, dropped).
#[test]
fn sec_038_a_run_refused_ledger_not_held_is_dropped_and_one_refused_tenant_fenced_waits() {
    use permguard_host::membership::local::LocalShipping;
    use permguard_host::tasks::local::{LOCAL_MEMBERSHIP, LOCAL_TASK};
    use std::sync::Mutex;

    struct Fenced(Mutex<Option<&'static str>>);
    impl permguard_host::composition::RunReceipt for Fenced {
        fn receives(
            &self,
            _: &permguard_core::authz::Resource,
        ) -> Result<(), permguard_host::refusal::Refusal> {
            match *self.0.lock().expect("held") {
                None => Ok(()),
                Some(code) => Err(permguard_host::refusal::Refusal {
                    code,
                    reason: "fenced".to_owned(),
                }),
            }
        }
    }
    let host = Host::new("local-drop");
    let consumer = Arc::new(consumer_on(&host));
    let producer = Arc::new(host.sealer());
    let receipt = Arc::new(Fenced(Mutex::new(None)));
    let keys = Arc::new(permguard_host::membership::local::LocalKeys {
        ring: Arc::clone(&host.attest),
    });
    let ingest = || {
        Arc::new(super::ingest::Ingest {
            receipt: Some(Arc::clone(&receipt) as Arc<dyn permguard_host::composition::RunReceipt>),
            consumer: Arc::clone(&consumer),
            keys: Arc::clone(&keys) as Arc<dyn permguard_host::composition::MemberKeys>,
        })
    };
    let local = LocalShipping::new(
        Arc::clone(&producer) as Arc<dyn StreamShipping>,
        vec![
            ((DECISIONS_SHIP.task_type, 1), ingest()),
            ((EVENTS_SHIP.task_type, 1), ingest()),
        ],
        host.identity.host_id(),
        Arc::clone(&host.attest),
    );
    // The first pass fences the stream; then a run whose tenant is suspended.
    producer
        .append(&ledger(1), &"before".to_owned())
        .expect("appended");
    assert_eq!(local.ship_due().shipped, 1);
    let run = producer
        .append(&ledger(1), &"r1".to_owned())
        .expect("appended")
        .run_id;
    let held = |producer: &Arc<super::Producer<Text>>| {
        producer
            .subscription(&ledger(1), &LOCAL_MEMBERSHIP, LOCAL_TASK)
            .expect("read")
            .expect("held")
            .acked(&run)
    };
    // Deleting: refused `ledger_not_held`, the run dropped and never sent again.
    *receipt.0.lock().expect("held") = Some(permguard_core::codes::stream::LEDGER_NOT_HELD);
    let round = local.ship_due();
    assert_eq!(round.shipped, 0);
    assert_eq!(round.dropped.len(), 1, "the run is dropped");
    assert_eq!(round.dropped[0].through, 1);
    assert_eq!(held(&producer), 1, "the dropped run counts as gone");
    assert!(
        !consumer_run_dir(&host, &host, &run).exists(),
        "nothing of a refused run is kept"
    );
    let again = local.ship_due();
    assert_eq!(
        (again.shipped, again.dropped.len()),
        (0, 0),
        "never sent again"
    );
    use permguard_host::composition::StreamAppender as _;
    let platform = permguard_core::identifier::Tenant::Platform;
    assert!(
        !producer.holds_tenant(platform).expect("answered"),
        "the spool holds no run of the tenant once dropped"
    );
    // Suspended: refused `tenant_fenced`, kept for a later pass, nothing acknowledged.
    *receipt.0.lock().expect("held") = Some(permguard_core::codes::iam::TENANT_FENCED);
    producer
        .append(&ledger(1), &"r2".to_owned())
        .expect("appended");
    let round = local.ship_due();
    assert_eq!(
        (round.shipped, round.dropped.len()),
        (0, 0),
        "suspended: kept"
    );
    assert_eq!(
        held(&producer),
        1,
        "nothing of a suspended tenant's run is acknowledged"
    );
    assert!(
        producer.holds_tenant(platform).expect("answered"),
        "a run of the suspended tenant waits in the spool"
    );
}

/// A Host running both Planes ships its own streams to its own consumer, in-process, verified
/// under its own `data.attest`: a run opened before the first pass carries no fence and is rolled
/// over, and the local task reads it as every other run (DEC-0034 option A), so its records are
/// shipped too; what follows is shipped and acknowledged. The local keys are this Host's own
/// Data Plane's alone.
#[test]
fn a_host_ships_its_own_streams_to_itself_under_its_own_ring() {
    use permguard_host::composition::MemberKeys as _;
    use permguard_host::membership::local::LocalShipping;
    use permguard_host::tasks::local::{LOCAL_MEMBERSHIP, LOCAL_TASK};

    let host = Host::new("local-ship");
    let consumer = Arc::new(consumer_on(&host));
    let producer = Arc::new(host.sealer());
    let unfenced = producer
        .append(&ledger(1), &"before".to_owned())
        .expect("appended")
        .run_id;
    let keys = Arc::new(permguard_host::membership::local::LocalKeys {
        ring: Arc::clone(&host.attest),
    });
    let ingest = || {
        Arc::new(super::ingest::Ingest {
            receipt: None,
            consumer: Arc::clone(&consumer),
            keys: Arc::clone(&keys) as Arc<dyn permguard_host::composition::MemberKeys>,
        })
    };
    let local = LocalShipping::new(
        Arc::clone(&producer) as Arc<dyn StreamShipping>,
        vec![
            ((DECISIONS_SHIP.task_type, 1), ingest()),
            ((EVENTS_SHIP.task_type, 1), ingest()),
        ],
        host.identity.host_id(),
        Arc::clone(&host.attest),
    );
    // The first pass fences the stream: the unfenced run ends, and is shipped all the same.
    assert_eq!(local.ship_due().shipped, 1);
    let fenced = producer
        .append(&ledger(1), &"r1".to_owned())
        .expect("appended")
        .run_id;
    producer
        .append(&ledger(1), &"r2".to_owned())
        .expect("appended");
    assert_ne!(fenced, unfenced, "the stream rolled over to a fenced run");
    assert!(local.ship_due().shipped > 0);
    let subscription = producer
        .subscription(&ledger(1), &LOCAL_MEMBERSHIP, LOCAL_TASK)
        .expect("read")
        .expect("held");
    assert_eq!(subscription.acked(&fenced), 2);
    assert_eq!(
        subscription.acked(&unfenced),
        1,
        "the unfenced run's record too"
    );
    // Nothing left: the next pass ships nothing.
    assert_eq!(local.ship_due().shipped, 0);
    // The local keys are this Host's own set, for its own Data Plane's space alone.
    let space = *permguard_host_core::rings::space_of(host.attest.id())
        .expect("a space's ring")
        .as_bytes();
    assert_eq!(
        keys.keys(&space, DATA_ATTEST).expect("listed"),
        keys_of(&host)
    );
    assert!(keys.keys(&[9; 16], DATA_ATTEST).expect("listed").is_empty());
}

/// A subscription of `membership_id`'s `decisions` task at `epoch`, covering `selector`.
fn subscribed_by<'a>(
    membership_id: [u8; 16],
    selector: &'a permguard_core::authz::Selector,
    epoch: u64,
) -> Subscribed<'a> {
    Subscribed {
        membership_id,
        task_type: DECISIONS_SHIP.task_type,
        task_id: "decisions",
        required: true,
        epoch,
        selector,
        coordinator_boot_id: None,
    }
}

/// BUG-0198: a run fenced by a membership that ended belongs to nobody. While the membership
/// lives, a second one covering the stream ships nothing and is named on health; once it ended,
/// the second one's next pass rolls the run over under its own fence, and what follows ships.
#[test]
fn a_run_fenced_by_a_membership_that_ended_is_rolled_over_for_the_live_one() {
    const ENDED: [u8; 16] = [6; 16];
    let host = Host::new("rejoin-ship");
    let coordinator = Host::new("rejoin-ship-c");
    let consumer = consumer_on(&coordinator);
    let producer = host.sealer();
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let old = subscribed_by(ENDED, &covering, 1);
    let new = subscribed_by(MEMBERSHIP, &covering, 1);
    producer.due(&old).expect("due");
    let held = producer
        .append(&ledger(1), &"a".to_owned())
        .expect("appended")
        .run_id;

    // Both live: the run is the first one's, and the second says it cannot ship.
    assert!(pump(&producer, &consumer, &host, &new, keys_of(&host), 1).is_empty());
    let refused = producer.refused().expect("read");
    assert!(
        refused
            .iter()
            .any(|refusal| refusal.membership_id == MEMBERSHIP
                && refusal.state.contains("fenced by membership")),
        "{refused:?}"
    );
    assert_eq!(
        producer
            .append(&ledger(1), &"b".to_owned())
            .expect("appended")
            .run_id,
        held
    );

    // The first one ended: its run is rolled over at the second one's next pass.
    producer.retain(&ENDED, &[]).expect("dropped");
    assert!(pump(&producer, &consumer, &host, &new, keys_of(&host), 1).is_empty());
    let own = producer
        .append(&ledger(1), &"c".to_owned())
        .expect("appended")
        .run_id;
    assert_ne!(own, held, "a successor under the live membership's fence");
    assert!(!pump(&producer, &consumer, &host, &new, keys_of(&host), 1).is_empty());
    let subscription = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(subscription.acked(&own), 1, "shipped");
    // Held by nobody any more; the ended run's records, which no Plane here rewrites to carry,
    // stay named on health with their count, not on a log line alone (BUG-0115).
    let refused = producer.refused().expect("read");
    assert!(
        refused
            .iter()
            .filter(|refusal| refusal.membership_id == MEMBERSHIP)
            .all(|refusal| refusal.state.starts_with(&format!(
                "2 record(s) of run {} are not shipped",
                permguard_core::encoding::hex(&held)
            ))),
        "{refused:?}"
    );
    assert!(
        refused
            .iter()
            .any(|refusal| refusal.membership_id == MEMBERSHIP
                && refusal.state.contains("fenced by a membership that ended")),
        "{refused:?}"
    );
}

/// BUG-0105: the decisions a member answers between its join, which registers the membership's
/// subscriptions, and its first ship pass are in the membership's run and ship; a run written
/// before any membership covered the stream cannot be, and is stated, with its records, once.
#[test]
fn decisions_before_the_first_ship_pass_ship_and_an_earlier_run_is_stated() {
    let host = Host::new("first-pass");
    let coordinator = Host::new("first-pass-c");
    let consumer = consumer_on(&coordinator);
    let producer = host.sealer();
    let before = producer
        .append(&ledger(1), &"before any membership".to_owned())
        .expect("appended")
        .run_id;

    // The join registers the membership's subscription: no shipping yet.
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let membership = subscribed_by(MEMBERSHIP, &covering, 1);
    producer.due(&membership).expect("registered");
    assert!(
        producer.stated.lock().expect("lock").contains_key(&before),
        "the run no membership ships is stated"
    );
    let fenced = producer
        .append(&ledger(1), &"d1".to_owned())
        .expect("appended")
        .run_id;
    producer
        .append(&ledger(1), &"d2".to_owned())
        .expect("appended");
    assert_ne!(fenced, before);

    // The first ship pass ships both.
    assert_eq!(
        pump(&producer, &consumer, &host, &membership, keys_of(&host), 1),
        vec![Outcome::Ok]
    );
    let subscription = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(subscription.acked(&fenced), 2);
}

/// BUG-0229, DEC-0034 option A: a Host running both Planes that is a member ships every decision
/// to its coordinator, the membership's task taking the stream's runs from the local task, and
/// its own Control Plane still reads every run, the membership's included. The engine's contract:
/// since iteration 05 a Host running a Control Plane ignores a remote `control` membership
/// (decision C6), so no Host composes this second shipment any more.
#[test]
fn a_both_planes_member_ships_to_its_coordinator_and_to_itself() {
    use permguard_host::membership::local::LocalShipping;
    use permguard_host::tasks::local::{LOCAL_MEMBERSHIP, LOCAL_TASK};

    let host = Host::new("both-ship");
    let coordinator = Host::new("both-ship-c");
    let remote = consumer_on(&coordinator);
    let own = Arc::new(consumer_on(&host));
    let producer = Arc::new(host.sealer());
    let keys = Arc::new(permguard_host::membership::local::LocalKeys {
        ring: Arc::clone(&host.attest),
    });
    let ingest = || {
        Arc::new(super::ingest::Ingest {
            receipt: None,
            consumer: Arc::clone(&own),
            keys: Arc::clone(&keys) as Arc<dyn permguard_host::composition::MemberKeys>,
        })
    };
    let local = LocalShipping::new(
        Arc::clone(&producer) as Arc<dyn StreamShipping>,
        vec![
            ((DECISIONS_SHIP.task_type, 1), ingest()),
            ((EVENTS_SHIP.task_type, 1), ingest()),
        ],
        host.identity.host_id(),
        Arc::clone(&host.attest),
    );
    producer
        .append(&ledger(1), &"before".to_owned())
        .expect("appended");
    assert_eq!(
        local.ship_due().shipped,
        1,
        "the local task fences the stream"
    );
    let local_run = producer
        .append(&ledger(1), &"local".to_owned())
        .expect("appended")
        .run_id;

    // The membership's first pass takes the stream from the local task.
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let membership = subscribed_by(MEMBERSHIP, &covering, 1);
    assert!(pump(&producer, &remote, &host, &membership, keys_of(&host), 1).is_empty());
    let shipped_run = producer
        .append(&ledger(1), &"m1".to_owned())
        .expect("appended")
        .run_id;
    producer
        .append(&ledger(1), &"m2".to_owned())
        .expect("appended");
    assert_ne!(shipped_run, local_run, "the membership's own run");
    assert_eq!(
        pump(&producer, &remote, &host, &membership, keys_of(&host), 1),
        vec![Outcome::Ok]
    );
    let to_coordinator = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(
        to_coordinator.acked(&shipped_run),
        2,
        "the coordinator holds both"
    );

    // The local task keeps reading: its own run, and the membership's.
    assert!(local.ship_due().shipped >= 2);
    let to_itself = producer
        .subscription(&ledger(1), &LOCAL_MEMBERSHIP, LOCAL_TASK)
        .expect("read")
        .expect("held");
    assert_eq!(to_itself.acked(&local_run), 1);
    assert_eq!(to_itself.acked(&shipped_run), 2);
    // A later pass of the local task leaves the membership's run alone.
    assert_eq!(local.ship_due().shipped, 0);
    assert_eq!(
        producer
            .append(&ledger(1), &"m3".to_owned())
            .expect("appended")
            .run_id,
        shipped_run
    );
}

/// BUG-0115, BUG-0398: on a Host running both Planes, the records its local task's run holds when
/// a membership first covers the stream are carried into the membership's run, as on a data-only
/// member, so its coordinator receives them; each copy names the place it was first written, and
/// the run is neither stated nor named on health. The local task reads the original and the copy.
#[test]
fn a_both_planes_member_carries_its_local_run_to_its_coordinator() {
    use permguard_host::composition::{CarriedFrom, StreamAppender as _};
    use permguard_host::membership::local::LocalShipping;
    use permguard_host::tasks::local::{LOCAL_MEMBERSHIP, LOCAL_TASK};

    let host = Host::new("both-carry");
    let coordinator = Host::new("both-carry-c");
    let remote = consumer_on(&coordinator);
    let own = Arc::new(consumer_on(&host));
    let producer = Arc::new(host.sealer());
    let from = Arc::new(Mutex::new(Vec::<CarriedFrom>::new()));
    let named = Arc::clone(&from);
    producer.carry_with(Arc::new(move |bytes: &[u8], _, carried| {
        named.lock().expect("lock").push(carried);
        Ok(bytes.to_vec())
    }));
    let keys = Arc::new(permguard_host::membership::local::LocalKeys {
        ring: Arc::clone(&host.attest),
    });
    let ingest = || {
        Arc::new(super::ingest::Ingest {
            receipt: None,
            consumer: Arc::clone(&own),
            keys: Arc::clone(&keys) as Arc<dyn permguard_host::composition::MemberKeys>,
        })
    };
    let local = LocalShipping::new(
        Arc::clone(&producer) as Arc<dyn StreamShipping>,
        vec![
            ((DECISIONS_SHIP.task_type, 1), ingest()),
            ((EVENTS_SHIP.task_type, 1), ingest()),
        ],
        host.identity.host_id(),
        Arc::clone(&host.attest),
    );
    assert_eq!(local.ship_due().shipped, 0, "nothing to fence yet");
    producer
        .append(&ledger(1), &"before".to_owned())
        .expect("appended");
    assert_eq!(
        local.ship_due().shipped,
        1,
        "the local task's run, fenced at its genesis"
    );
    let local_run = producer
        .append(&ledger(1), &"local".to_owned())
        .expect("appended")
        .run_id;
    assert!(local.ship_due().shipped >= 1);

    // The membership's first pass takes the stream from the local task, carries its run and
    // ships the copy.
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let membership = subscribed_by(MEMBERSHIP, &covering, 1);
    assert_eq!(
        pump(&producer, &remote, &host, &membership, keys_of(&host), 1),
        vec![Outcome::Ok]
    );
    assert_eq!(
        *from.lock().expect("lock"),
        vec![
            CarriedFrom {
                run_id: local_run,
                seq: 1,
            },
            CarriedFrom {
                run_id: local_run,
                seq: 2,
            },
        ],
        "the local run's records, each named by its first place"
    );
    let shipped_run = producer
        .append(&ledger(1), &"m1".to_owned())
        .expect("appended")
        .run_id;
    assert_ne!(shipped_run, local_run, "the membership's own run");
    assert_eq!(
        pump(&producer, &remote, &host, &membership, keys_of(&host), 1),
        vec![Outcome::Ok]
    );
    let to_coordinator = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(
        to_coordinator.acked(&shipped_run),
        3,
        "the coordinator holds the carried records and the one after"
    );
    assert!(
        !producer
            .stated
            .lock()
            .expect("lock")
            .contains_key(&local_run),
        "a carried run is not stated"
    );
    assert!(
        producer
            .refused()
            .expect("read")
            .iter()
            .all(|refusal| refusal.membership_id != MEMBERSHIP),
        "nothing named on health"
    );

    // The local task reads the original and the copy: its Control Plane leaves the copy out.
    assert!(local.ship_due().shipped >= 1);
    let to_itself = producer
        .subscription(&ledger(1), &LOCAL_MEMBERSHIP, LOCAL_TASK)
        .expect("read")
        .expect("held");
    assert_eq!(to_itself.acked(&local_run), 2);
    assert_eq!(to_itself.acked(&shipped_run), 3);
}

/// A Host running both Planes keeps shipping its own streams across `data.attest` rotations,
/// with the local pass running between a key's prepublication and its activation as the server's
/// two-second pass does: each new key seals at once and verifies under the Host's own set. Every
/// record appended to a fenced run reaches the consumer. Found in a lab: an all-in-one's decisions stopped reaching
/// its Control Plane at the first rotation, an hour after it started, and never resumed.
#[test]
fn a_host_keeps_shipping_to_itself_across_key_rotations() {
    use permguard_core::keys::Sign as _;
    use permguard_host::membership::local::LocalShipping;
    use permguard_host::tasks::local::{LOCAL_MEMBERSHIP, LOCAL_TASK};

    let (host, wall, mono) = manual_host("local-rotation");
    let consumer = Arc::new(consumer_on(&host));
    let producer = Arc::new(host.sealer());
    let keys = Arc::new(permguard_host::membership::local::LocalKeys {
        ring: Arc::clone(&host.attest),
    });
    let ingest = || {
        Arc::new(super::ingest::Ingest {
            receipt: None,
            consumer: Arc::clone(&consumer),
            keys: Arc::clone(&keys) as Arc<dyn permguard_host::composition::MemberKeys>,
        })
    };
    let local = LocalShipping::new(
        Arc::clone(&producer) as Arc<dyn StreamShipping>,
        vec![
            ((DECISIONS_SHIP.task_type, 1), ingest()),
            ((EVENTS_SHIP.task_type, 1), ingest()),
        ],
        host.identity.host_id(),
        Arc::clone(&host.attest),
    );
    // The first pass fences the stream.
    assert_eq!(local.ship_due().shipped, 0);
    let mut appended: Vec<[u8; 16]> = Vec::new();
    let first = host
        .attest
        .active_key_id()
        .expect("a key")
        .as_str()
        .to_owned();
    let mut signing = std::collections::BTreeSet::from([first]);
    // Three rotations, a record and a pass at every step of the clock, as the server runs them.
    for step in 0..60 {
        let run = producer
            .append(&ledger(1), &format!("r{step}"))
            .expect("appended")
            .run_id;
        appended.push(run);
        local.ship_due();
        wall.jump(5);
        mono.advance(Duration::from_secs(5));
        permguard_core::KeyManager::maintain(host.attest.as_ref()).expect("maintained");
        permguard_core::KeyManager::maintain(host.operations.as_ref()).expect("maintained");
        signing.insert(
            host.attest
                .active_key_id()
                .expect("a key")
                .as_str()
                .to_owned(),
        );
    }
    local.ship_due();
    assert!(
        signing.len() >= 4,
        "{} keys: the ring rotated",
        signing.len()
    );
    let subscription = producer
        .subscription(&ledger(1), &LOCAL_MEMBERSHIP, LOCAL_TASK)
        .expect("read")
        .expect("held");
    let runs: std::collections::BTreeSet<[u8; 16]> = appended.iter().copied().collect();
    let acked: u64 = runs.iter().map(|run| subscription.acked(run)).sum();
    assert_eq!(
        acked,
        appended.len() as u64,
        "every record appended reached the consumer"
    );
}

/// BUG-0163: an identity reset closes the streams before it retires the rings: every record
/// appended is sealed while they sign, and nothing more is appended until the restart, so no
/// record is journaled into a run its identity can no longer seal.
#[test]
fn a_closed_producer_seals_its_tail_and_takes_no_more_records() {
    let host = Host::new("closed");
    let producer = host.sealer();
    for at in 0..3 {
        producer
            .append(&ledger(1), &format!("r{at}"))
            .expect("appended");
    }
    let sealed = StreamShipping::close(&producer).expect("closed");
    assert!(sealed >= 1, "the tail sealed: {sealed}");
    assert!(
        matches!(
            producer.seal(&ledger(1), u64::MAX).expect("read"),
            super::producer::Sealing::Nothing
        ),
        "every record appended is sealed"
    );
    assert!(matches!(
        producer.append(&ledger(1), &"after the reset".to_owned()),
        Err(StreamError::Closed)
    ));
    assert!(matches!(
        producer.append(&ledger(2), &"a new stream too".to_owned()),
        Err(StreamError::Closed)
    ));
}

/// BUG-0163: a stream an identity a reset retired left on the volume, holding records no
/// subscription acknowledged, is found by the identity serving now, named with its resource, the
/// retired producer and its record count, and listed `retired`; its journal is only read.
#[test]
fn a_stream_a_retired_identity_left_is_stated_and_listed() {
    use permguard_host::streams::Inspect as _;

    let host = Host::new("retired-left");
    {
        let producer = host.sealer();
        for at in 0..3 {
            producer
                .append(&ledger(1), &format!("r{at}"))
                .expect("appended");
        }
    }
    // What a reset leaves: the old identity's producer directory beside the new one's.
    let dir = host.producer_dir(&ledger(1));
    let retired_id = [0x7a; 16];
    let moved = dir.with_file_name(hex(&retired_id));
    std::fs::rename(&dir, &moved).expect("moved");

    let producer = host.sealer();
    let retired = producer.retired_streams().expect("read");
    let retired = retired.whole().expect("each named by its producer");
    assert_eq!(retired.len(), 1, "{retired:?}");
    assert_eq!(retired[0].resource, ledger(1).to_string());
    assert_eq!(retired[0].producer, HostId::from_bytes(retired_id));
    assert_eq!(retired[0].records, 3);
    assert_eq!(
        retired[0].stream,
        format!("{}/{}", descriptor().plane, descriptor().stream_type)
    );
    let view = producer.view().expect("listed");
    assert!(
        view.resources
            .iter()
            .any(|state| state.state == "retired" && state.resource == ledger(1).to_string()),
        "{view:?}"
    );
    assert!(moved.join("STATE").exists(), "left as it was");

    // A directory named by no producer is one stream nobody can say the producer of: the listing
    // names it by its path, for the drain that must refuse, and the retired one beside it is
    // still stated and listed.
    let stray = dir.with_file_name("a-host");
    std::fs::create_dir(&stray).expect("made");
    let component = dir
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .expect("the resource's directory");
    let listed = producer.retired_streams().expect("read");
    assert_eq!(listed.misnamed(), [format!("{component}/a-host")]);
    let unnamed = producer.unnamed_producers().expect("read");
    assert_eq!(
        unnamed,
        [format!(
            "producer {}/{} version 1: {component}/a-host",
            descriptor().plane,
            descriptor().stream_type
        )]
    );
    assert_eq!(producer.view().expect("listed"), view);
    assert_eq!(StreamShipping::retired(&producer).expect("stated").len(), 1);
    assert!(stray.exists(), "left as it is");
}

/// BUG-0128: a run whose prefix the coordinator deleted is started past its beginning, where its
/// checkpoint names the rest chains from: the first batch still held is admitted against that
/// head, the start survives a reopening, and the run names the same head as its prefix's.
#[test]
fn a_run_started_past_its_beginning_admits_the_batch_that_chains_from_its_anchor() {
    use permguard_host::composition::{
        ImportOrigin, Imported, StreamConsumerReads, StreamImport as _,
    };

    let origin = Host::new("start-origin");
    let importer = Host::new("start-member");
    let consumer = consumer_on(&importer);
    let (_producer, run, batches) = shipped(&origin, 3, 2);
    assert_eq!(batches.len(), 2);
    let (envelope, _) = open_batch(&batches[1], &origin.attest_keys());
    assert_eq!(envelope.first_seq, 3);
    let keys = keys_of(&origin);
    let from = ImportOrigin {
        membership_id: MEMBERSHIP,
        epoch: 1,
        host_id: origin.identity.host_id(),
        keys: &keys,
    };
    let host_id = origin.identity.host_id();

    consumer
        .start_run(&ledger(1), &host_id, &run, 3, &envelope.previous_head)
        .expect("started");
    assert_eq!(consumer.held(&ledger(1), &host_id, &run).expect("read"), 2);
    // Listed as held through 2 before any batch lands: what a shared decision compares with the
    // checkpoint (BUG-0128).
    let listed = StreamConsumerReads::runs(&consumer, &ledger(1)).expect("listed");
    assert_eq!(
        listed
            .iter()
            .map(|held| (held.producer, held.run, held.acked))
            .collect::<Vec<_>>(),
        vec![(host_id, run, 2)]
    );
    assert_eq!(
        consumer
            .import(&ledger(1), &from, &ship_of(&origin, &batches[1]))
            .expect("imported"),
        Imported::Admitted { acked: 3 }
    );
    assert_eq!(
        consumer
            .prefix_head(&ledger(1), &host_id, &run)
            .expect("read"),
        Some(envelope.previous_head.clone())
    );

    // Reopened, the run still starts at 3 and holds through 3.
    drop(consumer);
    let reopened = consumer_on(&importer);
    assert_eq!(reopened.held(&ledger(1), &host_id, &run).expect("read"), 3);
    assert_eq!(
        reopened
            .prefix_head(&ledger(1), &host_id, &run)
            .expect("read"),
        Some(envelope.previous_head)
    );
}

/// BUG-0115: the records of a run written before any membership covered the stream are carried,
/// rewritten by the Plane, into the run the first membership fences, ahead of what follows, and
/// ship with it; the ended run is named carried and no longer stated as unshipped. A carry a
/// restart interrupted resumes where its marker says.
#[test]
fn records_before_the_first_membership_are_carried_into_its_run_and_ship() {
    use permguard_host::composition::StreamAppender as _;

    let host = Host::new("carry");
    let coordinator = Host::new("carry-c");
    let consumer = consumer_on(&coordinator);
    let producer = host.sealer();
    let rebased = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counting = Arc::clone(&rebased);
    producer.carry_with(Arc::new(move |bytes: &[u8], position, _| {
        assert!(position.seq >= 1);
        counting.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(bytes.to_vec())
    }));
    let before = producer
        .append(&ledger(1), &"e1".to_owned())
        .expect("appended")
        .run_id;
    producer
        .append(&ledger(1), &"e2".to_owned())
        .expect("appended");

    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let membership = subscribed_by(MEMBERSHIP, &covering, 1);
    producer.due(&membership).expect("registered");
    assert_eq!(rebased.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(
        !producer.stated.lock().expect("lock").contains_key(&before),
        "a carried run is not stated as unshipped"
    );
    let fenced = producer
        .append(&ledger(1), &"d1".to_owned())
        .expect("appended")
        .run_id;
    assert_ne!(fenced, before);
    let records = |run: &[u8; 16]| -> Vec<Vec<u8>> {
        producer
            .produced_records(&ledger(1), run, 1, 10)
            .expect("read")
            .records
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect()
    };
    let (original, carried) = (records(&before), records(&fenced));
    assert_eq!(original.len(), 2);
    assert_eq!(carried.len(), 3, "the two carried, then the one after");
    assert_eq!(
        carried[..2],
        original[..],
        "carried as the Plane rewrote them"
    );

    // Every record of the fenced run ships: the carried ones and the one after.
    assert_eq!(
        pump(&producer, &consumer, &host, &membership, keys_of(&host), 1),
        vec![Outcome::Ok]
    );
    let subscription = producer
        .subscription(&ledger(1), &MEMBERSHIP, "decisions")
        .expect("read")
        .expect("held");
    assert_eq!(subscription.acked(&fenced), 3, "two carried and one after");
}

/// BUG-0408: on a Host running both Planes the local task, first to cover a stream with records,
/// rolls the unfenced run over without carrying it: it reads that run itself, so a carried copy
/// reached its Control Plane twice.
#[test]
fn the_local_task_never_carries_a_run_it_reads_itself() {
    use permguard_host::composition::StreamAppender as _;
    use permguard_host::tasks::local::LOCAL_MEMBERSHIP;

    let host = Host::new("carry-local");
    let consumer = consumer_on(&host);
    let producer = host.sealer();
    let rebased = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counting = Arc::clone(&rebased);
    producer.carry_with(Arc::new(move |bytes: &[u8], _, _| {
        counting.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(bytes.to_vec())
    }));
    let unfenced = producer
        .append(&ledger(1), &"e1".to_owned())
        .expect("appended")
        .run_id;
    producer
        .append(&ledger(1), &"e2".to_owned())
        .expect("appended");
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let local = subscribed_by(LOCAL_MEMBERSHIP, &covering, 1);
    producer.due(&local).expect("registered");
    assert_eq!(
        rebased.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing carried"
    );
    let fenced = producer
        .append(&ledger(1), &"d1".to_owned())
        .expect("appended")
        .run_id;
    assert_ne!(fenced, unfenced, "rolled over to the local task's run");
    assert_eq!(
        producer
            .produced_records(&ledger(1), &fenced, 1, 10)
            .expect("read")
            .records
            .len(),
        1,
        "only what followed"
    );
    // Every record reaches the consumer once: the two of the unfenced run, the one after.
    pump_as(&producer, &consumer, &host, &local);
    let acked = |run: &[u8; 16]| {
        consumer
            .acked(&ledger(1), host.identity.host_id(), *run)
            .expect("acked")
    };
    assert_eq!((acked(&unfenced), acked(&fenced)), (2, 1));
}

/// [`pump`], each shipment ingested under `subscription`'s own membership, as its coordinator
/// would: what a test of two memberships of one stream needs.
fn pump_as(
    producer: &Producer<Text>,
    consumer: &Consumer<Text>,
    member: &Host,
    subscription: &Subscribed<'_>,
) -> Vec<Outcome> {
    pump_under(producer, consumer, member, subscription, keys_of(member))
}

/// As [`pump_as`], the keys the member registered being `keys`.
fn pump_under(
    producer: &Producer<Text>,
    consumer: &Consumer<Text>,
    member: &Host,
    subscription: &Subscribed<'_>,
    keys: Vec<Vec<u8>>,
) -> Vec<Outcome> {
    let mut outcomes = Vec::new();
    let resource = ledger(1).to_string();
    let due = producer.due(subscription).expect("due");
    if !due.contains(&resource) {
        return outcomes;
    }
    let registered = move |public: &[u8]| keys.iter().any(|key| key.as_slice() == public);
    while let Some(shipment) = producer
        .next(subscription, &resource, 448 * 1024, u64::MAX)
        .expect("next")
    {
        let (answer, _) = consumer
            .ingest(
                &Shipping {
                    membership_id: subscription.membership_id,
                    epoch: subscription.epoch,
                    member: member.identity.host_id(),
                    resource: &resource,
                    registered: &registered,
                },
                &shipment.body,
            )
            .expect("ingested");
        outcomes.push(answer.outcome);
        if !producer
            .answered(
                subscription,
                &resource,
                &shipment,
                &answer.encode().expect("encodes"),
            )
            .expect("answered")
        {
            break;
        }
    }
    outcomes
}

/// BUG-0198, BUG-0164: the records written into a run whose membership then ended, past what its
/// coordinator acknowledged, are carried into the run the next live membership fences and ship
/// with it; what the ended one acknowledged is not carried again, and the run is not stated lost.
#[test]
fn what_an_ended_membership_never_acknowledged_is_carried_to_the_next_one() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let host = Host::new("ended-carry");
    let coordinator = Host::new("ended-carry-c");
    let consumer = consumer_on(&coordinator);
    let producer = host.sealer();
    producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let old = subscribed_by(ENDED, &covering, 1);
    let new = subscribed_by(MEMBERSHIP, &covering, 1);
    producer.due(&old).expect("due");
    let held = producer
        .append(&ledger(1), &"shipped".to_owned())
        .expect("appended")
        .run_id;
    assert_eq!(
        pump_as(&producer, &consumer, &host, &old),
        vec![Outcome::Ok]
    );
    assert_eq!(
        producer
            .subscription(&ledger(1), &ENDED, "decisions")
            .expect("read")
            .expect("held")
            .acked(&held),
        1
    );
    // Answered while the membership was ending: in its run, never acknowledged.
    for decision in ["late-1", "late-2"] {
        assert_eq!(
            producer
                .append(&ledger(1), &decision.to_owned())
                .expect("appended")
                .run_id,
            held
        );
    }

    // It ended: until a live membership takes them, the two are said to wait, on health.
    producer.retain(&ENDED, &[]).expect("dropped");
    let waiting = |producer: &Producer<Text>| {
        producer
            .refused()
            .expect("read")
            .into_iter()
            .filter(|refusal| refusal.state.contains("wait for a live membership"))
            .count()
    };
    assert_eq!(waiting(&producer), 1, "the stream is named while they wait");
    // The next membership's pass rolls the run over and carries the two.
    assert_eq!(
        pump_as(&producer, &consumer, &host, &new),
        vec![Outcome::Ok]
    );
    assert_eq!(waiting(&producer), 0, "nothing named once carried");
    let successor = producer
        .produced_runs(&ledger(1))
        .expect("read")
        .into_iter()
        .map(|run| run.run)
        .find(|run| *run != held)
        .expect("a successor");
    let carried: Vec<Vec<u8>> = producer
        .produced_records(&ledger(1), &successor, 1, 10)
        .expect("read")
        .records
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    let original: Vec<Vec<u8>> = producer
        .produced_records(&ledger(1), &held, 1, 10)
        .expect("read")
        .records
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    assert_eq!(
        carried,
        original[1..],
        "the two never acknowledged, and only them"
    );
    assert_eq!(
        producer
            .subscription(&ledger(1), &MEMBERSHIP, "decisions")
            .expect("read")
            .expect("held")
            .acked(&successor),
        2,
        "shipped to the live membership"
    );
    assert!(
        !producer.stated.lock().expect("lock").contains_key(&held),
        "a carried run is not stated as unshipped"
    );
}

/// BUG-0164: the run holding what the ended membership never acknowledged was ended by a restart
/// before the membership ended, and another opened under the same fence: what it holds is carried
/// all the same, into the run the next live membership fences, and ships.
#[test]
fn an_ended_run_of_an_ended_membership_is_carried_too() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let host = Host::new("ended-run-carry");
    let coordinator = Host::new("ended-run-carry-c");
    let consumer = consumer_on(&coordinator);
    let producer = host.sealer();
    producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let old = subscribed_by(ENDED, &covering, 1);
    let new = subscribed_by(MEMBERSHIP, &covering, 1);
    producer.due(&old).expect("due");
    let held = producer
        .append(&ledger(1), &"shipped".to_owned())
        .expect("appended")
        .run_id;
    assert_eq!(
        pump_as(&producer, &consumer, &host, &old),
        vec![Outcome::Ok]
    );
    producer
        .append(&ledger(1), &"after-the-reset".to_owned())
        .expect("appended");
    // A restart: the run ends, its successor opens under the same fence, empty.
    let restarted = producer
        .rollover(
            &ledger(1),
            Some(Fence {
                membership_id: ENDED,
                task_id: "decisions".to_owned(),
                epoch: 1,
            }),
        )
        .expect("opened")
        .run_id;
    assert_ne!(restarted, held);

    producer.retain(&ENDED, &[]).expect("dropped");
    assert_eq!(
        pump_as(&producer, &consumer, &host, &new),
        vec![Outcome::Ok]
    );
    let successor = producer
        .produced_runs(&ledger(1))
        .expect("read")
        .into_iter()
        .map(|run| run.run)
        .find(|run| *run != held && *run != restarted)
        .expect("a successor under the live fence");
    let carried: Vec<Vec<u8>> = producer
        .produced_records(&ledger(1), &successor, 1, 10)
        .expect("read")
        .records
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    assert_eq!(carried, vec![b"after-the-reset".to_vec()], "{carried:?}");
    assert_eq!(
        producer
            .subscription(&ledger(1), &MEMBERSHIP, "decisions")
            .expect("read")
            .expect("held")
            .acked(&successor),
        1,
        "shipped"
    );
}

/// A stream stuck since before its membership ended, each of its epochs having opened a run: every
/// run with records its coordinator never acknowledged is carried, in the order they were written,
/// a part of one where only a part was; the one acknowledged whole is not. A Plane that refuses a
/// record leaves the rest marked, and the next pass goes on from it.
#[test]
fn every_stuck_run_of_an_ended_membership_is_carried_in_order() {
    use permguard_host::composition::StreamAppender as _;
    use std::sync::atomic::{AtomicBool, Ordering};

    const ENDED: [u8; 16] = [6; 16];
    let host = Host::new("ended-runs-carry");
    let coordinator = Host::new("ended-runs-carry-c");
    let consumer = consumer_on(&coordinator);
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let open = |refusing: Arc<AtomicBool>| {
        let producer = host.sealer();
        producer.carry_with(Arc::new(move |bytes: &[u8], _, _| {
            if refusing.load(Ordering::SeqCst) && bytes == b"third-1" {
                return Err("not now".to_owned());
            }
            Ok(bytes.to_vec())
        }));
        producer
    };
    let refusing = Arc::new(AtomicBool::new(true));
    let producer = open(Arc::clone(&refusing));
    // Under each epoch of the membership, a run: the first acknowledged whole, the second in part,
    // the third and the fourth not at all.
    let mut runs = Vec::new();
    for (epoch, records, shipped) in [
        (1, &["first-1"][..], 1),
        (2, &["second-1", "second-2", "second-3"][..], 1),
        (3, &["third-1", "third-2"][..], 0),
        (4, &["fourth-1"][..], 0),
    ] {
        let old = subscribed_by(ENDED, &covering, epoch);
        producer.due(&old).expect("due");
        for (at, record) in records.iter().enumerate() {
            let receipt = producer
                .append(&ledger(1), &(*record).to_owned())
                .expect("appended");
            if at == 0 {
                runs.push(receipt.run_id);
            }
            if at + 1 == shipped {
                assert_eq!(
                    pump_as(&producer, &consumer, &host, &old),
                    vec![Outcome::Ok]
                );
            }
        }
    }
    assert_eq!(
        runs.iter().collect::<std::collections::BTreeSet<_>>().len(),
        4
    );

    producer.retain(&ENDED, &[]).expect("dropped");
    let waiting = |producer: &Producer<Text>| -> Vec<String> {
        producer
            .refused()
            .expect("read")
            .into_iter()
            .filter(|refusal| refusal.state.contains("wait for a live membership"))
            .map(|refusal| refusal.state)
            .collect()
    };
    let named = waiting(&producer);
    assert_eq!(named.len(), 3, "{named:?}");
    for ((run, records), state) in runs[1..].iter().zip([2, 2, 1]).zip(&named) {
        assert!(
            state.starts_with(&format!("{records} record(s) of run {} ", hex(run))),
            "{state}"
        );
    }

    // The next membership takes them; stopped at the third run, then opened again.
    let new = subscribed_by(MEMBERSHIP, &covering, 1);
    assert_eq!(producer.due(&new).expect("due"), Vec::<String>::new());
    let failed = producer.unread(&new);
    assert!(
        failed.len() == 1 && failed[0].contains(&ledger(1).to_string()),
        "the Plane refuses one: {failed:?}"
    );
    assert_eq!(waiting(&producer).len(), 2, "the second run is carried");
    drop(producer);
    refusing.store(false, Ordering::SeqCst);
    let producer = open(refusing);
    while producer.due(&new).expect("due").is_empty() {}
    assert!(
        pump_as(&producer, &consumer, &host, &new)
            .iter()
            .all(|outcome| *outcome == Outcome::Ok)
    );
    assert_eq!(waiting(&producer), Vec::<String>::new());

    let carried: Vec<([u8; 16], Vec<Vec<u8>>)> = producer
        .produced_runs(&ledger(1))
        .expect("read")
        .into_iter()
        .filter(|run| !runs.contains(&run.run) && run.last_seq > 0)
        .map(|run| {
            let records = producer
                .produced_records(&ledger(1), &run.run, 1, 10)
                .expect("read")
                .records;
            (
                run.run,
                records.into_iter().map(|(_, bytes)| bytes).collect(),
            )
        })
        .collect();
    let texts: Vec<&[u8]> = carried
        .iter()
        .flat_map(|(_, records)| records.iter().map(Vec::as_slice))
        .collect();
    assert_eq!(
        texts,
        [
            &b"second-2"[..],
            b"second-3",
            b"third-1",
            b"third-2",
            b"fourth-1"
        ],
        "each once, in order, and nothing acknowledged before"
    );
    for (run, records) in &carried {
        assert_eq!(
            consumer
                .acked(&ledger(1), host.identity.host_id(), *run)
                .expect("acked"),
            records.len() as u64,
            "at the coordinator"
        );
    }
    let stated = producer.stated.lock().expect("lock");
    assert!(
        runs.iter().all(|run| !stated.contains_key(run)),
        "neither a carried run nor one acknowledged whole is stated as unshipped"
    );
}

/// The stream's refusals on health that name records waiting for a live membership.
fn waiting_for_a_membership(producer: &Producer<Text>) -> Vec<String> {
    producer
        .refused()
        .expect("read")
        .into_iter()
        .filter(|refusal| refusal.state.contains("wait for a live membership"))
        .map(|refusal| refusal.state)
        .collect()
}

/// The records of `run`, as their bytes.
fn records_of(producer: &Producer<Text>, run: &[u8; 16]) -> Vec<Vec<u8>> {
    producer
        .produced_records(&ledger(1), run, 1, 10)
        .expect("read")
        .records
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect()
}

/// What a membership that ended leaves in the open run is judged when the next one fences a run,
/// not when it ended: a run acknowledged whole then, or still empty, and appended to afterwards, is
/// carried from there on, and only from there. Until something is appended nothing waits, and a run
/// of which nothing was left is neither named carried nor stated as lost.
#[test]
fn what_is_appended_to_the_open_run_after_its_membership_ended_is_carried() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    for (tag, shipped, late) in [
        ("whole-late", &["shipped"][..], &["late-1", "late-2"][..]),
        ("empty-late", &[][..], &["late-1", "late-2"][..]),
        ("whole-quiet", &["shipped"][..], &[][..]),
        ("empty-quiet", &[][..], &[][..]),
    ] {
        // Under this build, and under an earlier one that marked nothing, then this one.
        for earlier in [false, true]
            .into_iter()
            .take(1 + usize::from(!late.is_empty()))
        {
            let host = Host::new(&format!("ended-open-{tag}-{earlier}"));
            let coordinator = Host::new(&format!("ended-open-{tag}-{earlier}-c"));
            let consumer = consumer_on(&coordinator);
            let open = || {
                let producer = host.sealer();
                producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
                producer
            };
            let mut producer = open();
            let old = subscribed_by(ENDED, &covering, 1);
            let new = subscribed_by(MEMBERSHIP, &covering, 1);
            let held = producer
                .open_run(
                    &ledger(1),
                    Some(Fence {
                        membership_id: ENDED,
                        task_id: "decisions".to_owned(),
                        epoch: 1,
                    }),
                )
                .expect("opened")
                .run_id;
            producer.due(&old).expect("due");
            for record in shipped {
                producer
                    .append(&ledger(1), &(*record).to_owned())
                    .expect("appended");
                assert_eq!(
                    pump_as(&producer, &consumer, &host, &old),
                    vec![Outcome::Ok]
                );
            }

            producer.retain(&ENDED, &[]).expect("dropped");
            assert_eq!(waiting_for_a_membership(&producer), Vec::<String>::new());
            if earlier {
                // What a build before this one leaves: no mark on such a run, no subscription.
                drop(producer);
                std::fs::remove_file(host.producer_dir(&ledger(1)).join("CARRY"))
                    .expect("the mark");
                producer = open();
            }
            for record in late {
                assert_eq!(
                    producer
                        .append(&ledger(1), &(*record).to_owned())
                        .expect("appended")
                        .run_id,
                    held,
                    "{tag}: no membership fenced another run yet"
                );
            }
            // Every round drops it again.
            producer.retain(&ENDED, &[]).expect("dropped");
            let waiting = waiting_for_a_membership(&producer);
            if late.is_empty() {
                assert_eq!(waiting, Vec::<String>::new(), "{tag}");
            } else {
                assert_eq!(waiting.len(), 1, "{tag}: {waiting:?}");
                assert!(
                    waiting[0].starts_with(&format!("2 record(s) of run {} ", hex(&held))),
                    "{tag}: {waiting:?}"
                );
            }

            pump_as(&producer, &consumer, &host, &new);
            assert_eq!(waiting_for_a_membership(&producer), Vec::<String>::new());
            let successor = producer
                .produced_runs(&ledger(1))
                .expect("read")
                .into_iter()
                .map(|run| run.run)
                .find(|run| *run != held)
                .expect("a successor");
            let carried: Vec<Vec<u8>> = late.iter().map(|text| text.as_bytes().to_vec()).collect();
            assert_eq!(records_of(&producer, &successor), carried, "{tag}");
            assert_eq!(
                consumer
                    .acked(&ledger(1), host.identity.host_id(), successor)
                    .expect("acked"),
                carried.len() as u64,
                "{tag}: at the coordinator"
            );
            assert_eq!(
                host.producer_dir(&ledger(1)).join("CARRIED").exists(),
                !late.is_empty(),
                "{tag}: a run is named carried when something of it was"
            );
            assert!(
                !producer.stated.lock().expect("lock").contains_key(&held),
                "{tag}: nothing of it was lost"
            );
        }
    }
}

/// A run opened under the fence of a membership that ended before its subscription of the stream
/// was kept, and the one a `dr` restore opens in the place of a run its membership left: what they
/// hold is carried too, no subscription naming them.
#[test]
fn a_run_of_an_ended_membership_without_its_subscription_is_carried() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    for restored in [false, true] {
        let host = Host::new(&format!("ended-unsubscribed-{restored}"));
        let coordinator = Host::new(&format!("ended-unsubscribed-{restored}-c"));
        let consumer = consumer_on(&coordinator);
        let producer = host.sealer();
        producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
        let old = subscribed_by(ENDED, &covering, 1);
        let new = subscribed_by(MEMBERSHIP, &covering, 1);
        producer
            .open_run(
                &ledger(1),
                Some(Fence {
                    membership_id: ENDED,
                    task_id: "decisions".to_owned(),
                    epoch: 1,
                }),
            )
            .expect("opened");
        let mut expected = vec![b"before".to_vec()];
        producer
            .append(&ledger(1), &"before".to_owned())
            .expect("appended");
        if restored {
            producer.due(&old).expect("due");
            producer.retain(&ENDED, &[]).expect("dropped");
            producer.succeed_restored().expect("restored");
            producer
                .append(&ledger(1), &"after".to_owned())
                .expect("appended");
            expected.push(b"after".to_vec());
        }
        producer.retain(&ENDED, &[]).expect("dropped");
        assert_eq!(
            waiting_for_a_membership(&producer).len(),
            expected.len(),
            "each run is named while it waits"
        );
        let left: Vec<[u8; 16]> = producer
            .produced_runs(&ledger(1))
            .expect("read")
            .into_iter()
            .map(|run| run.run)
            .collect();
        pump_as(&producer, &consumer, &host, &new);
        let carried: Vec<Vec<u8>> = producer
            .produced_runs(&ledger(1))
            .expect("read")
            .into_iter()
            .filter(|run| !left.contains(&run.run))
            .flat_map(|run| records_of(&producer, &run.run))
            .collect();
        assert_eq!(carried, expected, "restored: {restored}");
        assert_eq!(waiting_for_a_membership(&producer), Vec::<String>::new());
        let stated = producer.stated.lock().expect("lock");
        assert!(left.iter().all(|run| !stated.contains_key(run)));
    }
}

/// The local task of a Host running both Planes, covering `selector`.
fn local_subscribed(selector: &permguard_core::authz::Selector) -> Subscribed<'_> {
    use permguard_host::tasks::local::{LOCAL_MEMBERSHIP, LOCAL_TASK};

    Subscribed {
        task_id: LOCAL_TASK,
        ..subscribed_by(LOCAL_MEMBERSHIP, selector, 1)
    }
}

/// One garbage collection pass over `producer`: how many batches it deleted.
fn collected(producer: &Producer<Text>) -> u64 {
    permguard_host::streams::Pass::run(producer, 0, &|_| Ok(()))
        .expect("a pass")
        .expect("no other pass")
        .iter()
        .map(|passed| passed.batches)
        .sum()
}

/// What health says `producer` never ships to a membership's coordinator.
fn lost_on_health(producer: &Producer<Text>) -> Vec<String> {
    producer
        .refused()
        .expect("read")
        .into_iter()
        .map(|refusal| refusal.state)
        .filter(|state| state.contains("are not shipped to this membership's coordinator"))
        .collect()
}

/// The records of every run of `producer` but those of `not`, in order.
fn texts_past(producer: &Producer<Text>, not: &[[u8; 16]]) -> Vec<String> {
    producer
        .produced_runs(&ledger(1))
        .expect("read")
        .into_iter()
        .filter(|run| !not.contains(&run.run))
        .flat_map(|run| records_of(producer, &run.run))
        .map(|bytes| String::from_utf8(bytes).expect("text"))
        .collect()
}

/// A Host running both Planes whose membership ended with records its coordinator never had: its
/// own Control Plane has them all, which bounds no deletion of what waits for a carry. Whatever
/// runs between the revoke and the next membership, a round of the local task, a collection, a
/// restart, the next coordinator receives every record, and only then they are deleted.
#[test]
fn a_collection_never_deletes_what_waits_for_a_carry() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    for local_round in [false, true] {
        // An earlier build left the open run without a mark when nothing of it waited then.
        for marked in [true, false] {
            let tag = format!("carry-gc-{local_round}-{marked}");
            let host = Host::new(&tag);
            let here = Host::new(&format!("{tag}-h"));
            let coordinator = Host::new(&format!("{tag}-c"));
            let (own, consumer) = (consumer_on(&here), consumer_on(&coordinator));
            let open = || {
                let producer = host.sealer();
                producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
                producer
            };
            let mut producer = open();
            let old = subscribed_by(ENDED, &covering, 1);
            let new = subscribed_by(MEMBERSHIP, &covering, 1);
            let local = local_subscribed(&covering);
            producer
                .open_run(
                    &ledger(1),
                    Some(Fence {
                        membership_id: ENDED,
                        task_id: "decisions".to_owned(),
                        epoch: 1,
                    }),
                )
                .expect("opened");
            producer.due(&old).expect("due");
            producer.due(&local).expect("due");
            let texts: Vec<String> = (0..7).map(|at| format!("r{at}")).collect();
            let append = |producer: &Producer<Text>| {
                let mut run = [0; 16];
                for text in &texts {
                    run = producer.append(&ledger(1), text).expect("appended").run_id;
                }
                run
            };
            let held = if marked {
                let held = append(&producer);
                producer.retain(&ENDED, &[]).expect("dropped");
                held
            } else {
                producer.retain(&ENDED, &[]).expect("dropped");
                std::fs::remove_file(host.producer_dir(&ledger(1)).join("CARRY"))
                    .expect("the mark");
                append(&producer)
            };
            if local_round {
                assert!(
                    pump_as(&producer, &own, &host, &local)
                        .iter()
                        .all(|outcome| *outcome == Outcome::Ok)
                );
            }
            assert_eq!(collected(&producer), 0, "{tag}: it waits for a carry");
            drop(producer);
            producer = open();
            pump_as(&producer, &own, &host, &local);
            assert_eq!(
                own.acked(&ledger(1), host.identity.host_id(), held)
                    .expect("read"),
                7,
                "{tag}: this Host's own Control Plane holds it"
            );
            assert_eq!(collected(&producer), 0, "{tag}: still");
            if marked {
                assert_eq!(
                    waiting_for_a_membership(&producer).len(),
                    1,
                    "{tag}: the local task took no carry"
                );
            }

            let before: Vec<[u8; 16]> = producer
                .produced_runs(&ledger(1))
                .expect("read")
                .iter()
                .map(|run| run.run)
                .collect();
            pump_as(&producer, &consumer, &host, &new);
            assert_eq!(texts_past(&producer, &before), texts, "{tag}");
            let successor = producer
                .produced_runs(&ledger(1))
                .expect("read")
                .last()
                .expect("a run")
                .run;
            assert_eq!(
                consumer
                    .acked(&ledger(1), host.identity.host_id(), successor)
                    .expect("read"),
                7,
                "{tag}: the next coordinator holds every record"
            );
            assert_eq!(lost_on_health(&producer), Vec::<String>::new(), "{tag}");
            assert!(collected(&producer) > 0, "{tag}: carried, it goes");
        }
    }
}

/// Records an earlier build deleted before they were carried are never counted as carried: the run
/// whose every record is gone is not named carried, nor acknowledged, and the log and health say
/// how many no coordinator gets, after a restart too. The runs after it are carried.
#[test]
fn a_record_gone_before_its_carry_is_stated_and_never_named_carried() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let host = Host::new("carry-gone");
    let here = Host::new("carry-gone-h");
    let own = consumer_on(&here);
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let local = local_subscribed(&covering);
    let new = subscribed_by(MEMBERSHIP, &covering, 1);
    let open = || {
        let producer = host.sealer();
        producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
        producer
    };
    let producer = open();
    let mut runs = Vec::new();
    producer
        .open_run(&ledger(1), None)
        .expect("opened by nobody");
    for epoch in [1, 2] {
        producer
            .due(&subscribed_by(ENDED, &covering, epoch))
            .expect("due");
        for at in 0..3 {
            runs.push(
                producer
                    .append(&ledger(1), &format!("e{epoch}-{at}"))
                    .expect("appended")
                    .run_id,
            );
        }
    }
    runs.dedup();
    assert_eq!(runs.len(), 2);
    pump_as(&producer, &own, &host, &local);
    producer.retain(&ENDED, &[]).expect("dropped");
    // What an earlier build did: a collection that knew of no carry.
    let dir = host.producer_dir(&ledger(1));
    let marks: Vec<_> = ["CARRY", "CARRY_NEXT"]
        .into_iter()
        .map(|name| {
            (
                dir.join(name),
                std::fs::read(dir.join(name)).expect("marked"),
            )
        })
        .collect();
    for (path, _) in &marks {
        std::fs::remove_file(path).expect("removed");
    }
    assert!(collected(&producer) > 0);
    for (path, bytes) in &marks {
        std::fs::write(path, bytes).expect("written");
    }
    drop(producer);

    for restarted in [false, true] {
        let producer = open();
        producer.due(&new).expect("due");
        let lost = lost_on_health(&producer);
        assert_eq!(lost.len(), 1, "{restarted}: {lost:?}");
        assert!(
            lost[0].starts_with(&format!("3 record(s) of run {} ", hex(&runs[0])))
                && lost[0].ends_with("deleted before they were carried"),
            "{lost:?}"
        );
        assert_eq!(
            texts_past(&producer, &runs),
            ["e2-0", "e2-1", "e2-2"],
            "what is left is carried"
        );
        let names = |view: &str| {
            std::fs::read(dir.join(view))
                .map(|bytes| bytes.windows(16).any(|run| run == runs[0]))
                .unwrap_or(false)
        };
        assert!(!names("CARRIED") && !names("ACKNOWLEDGED"));
    }
}

/// The `host.stream.run_unshipped` lines a test's thread logs: their count and their reason.
#[derive(Clone, Default)]
struct Unshipped(Arc<Mutex<Vec<(u64, String)>>>);

#[derive(Default)]
struct UnshippedLine {
    name: String,
    records: u64,
    reason: String,
}

impl tracing::field::Visit for UnshippedLine {
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "records" {
            self.records = value;
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "event.name" => self.name = value.to_owned(),
            "reason" => self.reason = value.to_owned(),
            _ => {}
        }
    }

    fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
}

impl tracing::Subscriber for Unshipped {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = UnshippedLine::default();
        event.record(&mut line);
        if line.name == "host.stream.run_unshipped"
            && *event.metadata().level() == tracing::Level::WARN
        {
            self.0
                .lock()
                .expect("lock")
                .push((line.records, line.reason));
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// What a Host running both Planes records while no membership exists follows
/// `acknowledged_retention`. What of it is still there when a membership comes is carried, and
/// what is not is never counted as carried: each process logs it once, apart where the local
/// task's coordinator had refused it and nobody has it, and the stream list counts it. The
/// operator's setting deleted it and nothing brings it back, so health never degrades for it.
#[test]
fn what_the_local_task_had_deleted_before_a_membership_is_said() {
    use permguard_host::composition::StreamAppender as _;
    use permguard_host::streams::Inspect as _;

    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let resource = ledger(1).to_string();
    let local = local_subscribed(&covering);
    let new = subscribed_by(MEMBERSHIP, &covering, 1);
    for refused in [false, true] {
        let tag = format!("carry-own-{refused}");
        let host = Host::new(&tag);
        let here = Host::new(&format!("{tag}-h"));
        let coordinator = Host::new(&format!("{tag}-c"));
        let (own, consumer) = (consumer_on(&here), consumer_on(&coordinator));
        let producer = host.sealer();
        producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
        producer
            .open_run(&ledger(1), None)
            .expect("opened by nobody");
        producer.due(&local).expect("due");
        for at in 0..3 {
            producer
                .append(&ledger(1), &format!("held-{at}"))
                .expect("appended");
        }
        if refused {
            producer.due(&local).expect("due");
            let shipment = producer
                .next(&local, &resource, 448 * 1024, u64::MAX)
                .expect("next")
                .expect("a batch");
            producer
                .dropped(&local, &resource, &shipment)
                .expect("refused");
        } else {
            pump_as(&producer, &own, &host, &local);
        }
        assert!(collected(&producer) > 0, "no membership waits for it");
        producer
            .append(&ledger(1), &"kept".to_owned())
            .expect("appended");
        let before: Vec<[u8; 16]> = producer
            .produced_runs(&ledger(1))
            .expect("read")
            .iter()
            .map(|run| run.run)
            .collect();
        let listed = |producer: &Producer<Text>| -> Vec<Option<u64>> {
            let view = producer.view().expect("read");
            view.resources.iter().map(|held| held.collected).collect()
        };
        assert_eq!(listed(&producer), [None], "nothing it is late for yet");
        let ended = if refused {
            "ledger: nobody has them"
        } else {
            "once the local task was done with them"
        };
        let said = |producer: &Producer<Text>, lines: &Unshipped| {
            assert!(producer.refused().expect("read").is_empty(), "{tag}");
            assert_eq!(listed(producer), [Some(3)], "{tag}");
            let lines = lines.0.lock().expect("lock");
            assert_eq!(lines.len(), 1, "{tag}: {lines:?}");
            assert_eq!(lines[0].0, 3, "{tag}");
            assert!(
                lines[0].1.contains("acknowledged_retention") && lines[0].1.ends_with(ended),
                "{tag}: {lines:?}"
            );
        };
        let lines = Unshipped::default();
        tracing::subscriber::with_default(lines.clone(), || {
            // The first append of the carry fails: the one after it, and a restart, say the same.
            producer.carry_with(Arc::new(|_, _, _| Err("no space left".to_owned())));
            assert_eq!(producer.due(&new).expect("due"), Vec::<String>::new());
            assert!(producer.unread(&new)[0].ends_with("no space left"));
            producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
            pump_as(&producer, &consumer, &host, &new);
            producer.due(&new).expect("due");
        });
        assert_eq!(texts_past(&producer, &before), ["kept"]);
        said(&producer, &lines);
        drop(producer);
        let producer = host.sealer();
        producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
        let lines = Unshipped::default();
        tracing::subscriber::with_default(lines.clone(), || {
            producer.due(&new).expect("due");
        });
        said(&producer, &lines);
    }
}

/// A stream an identity reset retired counts what its membership's coordinator never had, in every
/// run of it: the local task's acknowledgement of a Host running both Planes says nothing of it.
#[test]
fn a_retired_stream_counts_what_waited_for_a_carry() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    for dropped in [false, true] {
        let host = Host::new(&format!("retired-carry-{dropped}"));
        let here = Host::new(&format!("retired-carry-{dropped}-h"));
        let own = consumer_on(&here);
        {
            let producer = host.sealer();
            producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
            for epoch in [1, 2] {
                producer
                    .due(&subscribed_by(ENDED, &covering, epoch))
                    .expect("due");
                for at in 0..3 {
                    producer
                        .append(&ledger(1), &format!("e{epoch}-{at}"))
                        .expect("appended");
                }
            }
            pump_as(&producer, &own, &host, &local_subscribed(&covering));
            if dropped {
                producer.retain(&ENDED, &[]).expect("dropped");
            }
        }
        let dir = host.producer_dir(&ledger(1));
        std::fs::rename(&dir, dir.with_file_name(hex(&[0x7a; 16]))).expect("moved");
        let producer = host.sealer();
        let retired = producer.retired_streams().expect("read");
        let retired = retired.whole().expect("each named by its producer");
        assert_eq!(retired.len(), 1, "{dropped}: {retired:?}");
        assert_eq!(retired[0].records, 6, "{dropped}");
    }
}

/// The open run of an ended membership no mark names, sealed before the next one fences a run, by
/// a clean stop or by the local task: a sealed record is not an acknowledged one. What its
/// coordinator never had is carried, and no run with such a record is named acknowledged. What it
/// had is not carried again, but on a Host whose local task reads the stream, which cannot tell.
#[test]
fn a_record_sealed_is_not_one_acknowledged() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let old = subscribed_by(ENDED, &covering, 1);
    let new = subscribed_by(MEMBERSHIP, &covering, 1);
    let local = local_subscribed(&covering);
    for case in ["earlier", "restored", "unsubscribed"] {
        for both_planes in [false, true] {
            let tag = format!("sealed-tail-{case}-{both_planes}");
            let host = Host::new(&tag);
            let here = Host::new(&format!("{tag}-h"));
            let coordinator = Host::new(&format!("{tag}-c"));
            let (own, consumer) = (consumer_on(&here), consumer_on(&coordinator));
            let open = || {
                let producer = host.sealer();
                producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
                producer
            };
            let producer = open();
            producer
                .open_run(
                    &ledger(1),
                    Some(Fence {
                        membership_id: ENDED,
                        task_id: "decisions".to_owned(),
                        epoch: 1,
                    }),
                )
                .expect("opened");
            if case != "unsubscribed" {
                producer.due(&old).expect("due");
                if both_planes {
                    producer.due(&local).expect("due");
                }
                producer
                    .append(&ledger(1), &"shipped".to_owned())
                    .expect("appended");
                pump_as(&producer, &consumer, &host, &old);
                producer.retain(&ENDED, &[]).expect("dropped");
            }
            if case == "earlier" {
                std::fs::remove_file(host.producer_dir(&ledger(1)).join("CARRY"))
                    .expect("the mark");
            }
            if case == "restored" {
                producer.succeed_restored().expect("restored");
            }
            for text in ["late-1", "late-2"] {
                producer
                    .append(&ledger(1), &text.to_owned())
                    .expect("appended");
            }
            if both_planes {
                pump_as(&producer, &own, &host, &local);
            }
            producer.close().expect("sealed by a clean stop");
            drop(producer);

            let producer = open();
            producer.retain(&ENDED, &[]).expect("dropped");
            assert_eq!(waiting_for_a_membership(&producer).len(), 1, "{tag}");
            let before: Vec<[u8; 16]> = producer
                .produced_runs(&ledger(1))
                .expect("read")
                .iter()
                .map(|run| run.run)
                .collect();
            pump_as(&producer, &consumer, &host, &new);
            let expected: &[&str] = if case == "earlier" && both_planes {
                &["shipped", "late-1", "late-2"]
            } else {
                &["late-1", "late-2"]
            };
            assert_eq!(texts_past(&producer, &before), expected, "{tag}");
            let open = before.last().expect("the open run");
            let acknowledged = std::fs::read(host.producer_dir(&ledger(1)).join("ACKNOWLEDGED"))
                .unwrap_or_default();
            assert!(
                !acknowledged.windows(16).any(|run| run == open),
                "{tag}: its coordinator never had it whole"
            );
            assert_eq!(lost_on_health(&producer), Vec::<String>::new(), "{tag}");
        }
    }
}

/// The local task's answer that lands once the membership's subscription is gone moves STATE's
/// acknowledgement alone: it is not taken for that of the coordinator of an unmarked open run.
#[test]
fn the_local_tasks_acknowledgement_is_not_the_ended_memberships() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let old = subscribed_by(ENDED, &covering, 1);
    let new = subscribed_by(MEMBERSHIP, &covering, 1);
    let local = local_subscribed(&covering);
    let host = Host::new("local-answer");
    let here = Host::new("local-answer-h");
    let own = consumer_on(&here);
    let producer = host.sealer();
    producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
    let resource = ledger(1).to_string();
    let fence = Fence {
        membership_id: ENDED,
        task_id: "decisions".to_owned(),
        epoch: 1,
    };
    let held = producer
        .open_run(&ledger(1), Some(fence))
        .expect("opened")
        .run_id;
    producer.due(&old).expect("due");
    for text in ["r0", "r1"] {
        producer
            .append(&ledger(1), &text.to_owned())
            .expect("appended");
    }
    assert!(producer.due(&local).expect("due").contains(&resource));
    let shipment = producer
        .next(&local, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    producer.retain(&ENDED, &[]).expect("dropped");
    std::fs::remove_file(host.producer_dir(&ledger(1)).join("CARRY")).expect("the mark");
    let (answer, _) = own
        .ingest(
            &Shipping {
                membership_id: local.membership_id,
                epoch: local.epoch,
                member: host.identity.host_id(),
                resource: &resource,
                registered: &|_| true,
            },
            &shipment.body,
        )
        .expect("ingested");
    producer
        .answered(
            &local,
            &resource,
            &shipment,
            &answer.encode().expect("encodes"),
        )
        .expect("answered");
    let state = producer.state(&ledger(1)).expect("read").expect("a run");
    assert_eq!((state.run_id, state.acknowledged_seq), (held, 2));

    producer.due(&new).expect("due");
    assert_eq!(texts_past(&producer, &[held]), ["r0", "r1"]);
}

/// Sends what `producer` owes `local`, each batch refused as of a ledger this Host's own Control
/// Plane does not hold.
fn refused_here(producer: &Producer<Text>, local: &Subscribed<'_>) {
    let resource = ledger(1).to_string();
    producer.due(local).expect("due");
    while let Some(shipment) = producer
        .next(local, &resource, 448 * 1024, u64::MAX)
        .expect("next")
    {
        producer
            .dropped(local, &resource, &shipment)
            .expect("dropped");
    }
}

/// A Host whose Data Plane follows another Control Plane than the one beside it: that one holds no
/// such ledger and refuses every record, so nobody has what is recorded between the end of a
/// membership and the next. It waits with the rest and is carried after it. Once no membership is
/// awaited, what is refused goes as before.
#[test]
fn what_its_own_control_plane_refused_waits_for_the_next_membership() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let old = subscribed_by(ENDED, &covering, 1);
    let new = subscribed_by(MEMBERSHIP, &covering, 1);
    let local = local_subscribed(&covering);
    let host = Host::new("refused-here");
    let coordinator = Host::new("refused-here-c");
    let consumer = consumer_on(&coordinator);
    let open = || {
        let producer = host.sealer();
        producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
        producer
    };
    let mut producer = open();
    let append = |producer: &Producer<Text>, text: &str| {
        producer
            .append(&ledger(1), &text.to_owned())
            .expect("appended")
            .run_id
    };
    producer
        .open_run(&ledger(1), None)
        .expect("opened by nobody");
    producer.due(&old).expect("due");
    for text in ["r0", "r1"] {
        append(&producer, text);
    }
    producer.retain(&ENDED, &[]).expect("dropped");
    refused_here(&producer, &local);
    for text in ["late-0", "late-1", "late-2"] {
        append(&producer, text);
        refused_here(&producer, &local);
    }
    assert_eq!(collected(&producer), 0, "nobody has any of it");
    drop(producer);
    producer = open();
    refused_here(&producer, &local);
    assert_eq!(collected(&producer), 0, "after a restart too");
    let waiting = waiting_for_a_membership(&producer);
    assert!(
        waiting.len() == 2
            && waiting[0].starts_with("2 record(s)")
            && waiting[1].starts_with("3 record(s)"),
        "{waiting:?}"
    );

    let before: Vec<[u8; 16]> = producer
        .produced_runs(&ledger(1))
        .expect("read")
        .iter()
        .map(|run| run.run)
        .collect();
    pump_as(&producer, &consumer, &host, &new);
    assert_eq!(
        texts_past(&producer, &before),
        ["r0", "r1", "late-0", "late-1", "late-2"]
    );
    assert_eq!(waiting_for_a_membership(&producer), Vec::<String>::new());
    assert_eq!(lost_on_health(&producer), Vec::<String>::new());
    refused_here(&producer, &local);
    assert!(collected(&producer) > 0, "no membership is awaited");

    let alone = Host::new("refused-here-alone");
    let producer = alone.sealer();
    producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
    producer
        .open_run(&ledger(1), None)
        .expect("opened by nobody");
    append(&producer, "of a ledger deleted here");
    refused_here(&producer, &local);
    assert!(collected(&producer) > 0, "no membership ever held it");
}

/// One stream forked beside one whose coordinator took nothing, the membership of both ended: the
/// other is left and its records are carried, whichever comes first. The forked one is left once
/// its operator approves a successor.
#[test]
fn a_forked_stream_keeps_no_other_from_being_left() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::parse("plane/data/*").expect("a selector");
    let old = subscribed_by(ENDED, &covering, 1);
    let new = subscribed_by(MEMBERSHIP, &covering, 1);
    for forked in [1, 2] {
        let other = 3 - forked;
        let host = Host::new(&format!("leave-beside-a-fork-{forked}"));
        let producer = host.sealer();
        producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
        for stream in [1, 2] {
            producer
                .append(&ledger(stream), &"before".to_owned())
                .expect("appended");
        }
        producer.due(&old).expect("due");
        for stream in [1, 2] {
            producer
                .append(&ledger(stream), &format!("stuck-{stream}"))
                .expect("appended");
        }
        producer.report_fork(&ledger(forked), 1).expect("forked");
        producer.retain(&ENDED, &[]).expect("the other one left");
        let held = |stream| {
            producer
                .subscription(&ledger(stream), &ENDED, "decisions")
                .expect("read")
                .is_some()
        };
        assert!(held(forked) && !held(other), "{forked}");
        assert_eq!(
            producer.due(&new).expect("due"),
            [ledger(other).to_string()],
            "what it held ships"
        );
        let texts = |stream| -> Vec<String> {
            let newest = producer
                .produced_runs(&ledger(stream))
                .expect("read")
                .last()
                .expect("a run")
                .run;
            producer
                .produced_records(&ledger(stream), &newest, 1, 10)
                .expect("read")
                .records
                .into_iter()
                .map(|(_, bytes)| String::from_utf8(bytes).expect("text"))
                .collect()
        };
        assert!(texts(other).contains(&format!("stuck-{other}")));

        // Its successor approved, the next round leaves the forked one too, and its records ship.
        producer
            .succeed_after_fork(&ledger(forked), [9; 32], None)
            .expect("approved");
        producer.retain(&ENDED, &[]).expect("left");
        assert!(!held(forked), "{forked}");
        assert!(
            producer
                .due(&new)
                .expect("due")
                .contains(&ledger(forked).to_string())
        );
        let carried = texts(forked);
        assert!(carried.contains(&format!("stuck-{forked}")), "{carried:?}");
    }
}

/// A ledger the coordinator does not hold: what it refused is not what it acknowledged. Once the
/// membership ended the run is named on health with the records refused, after a restart too, and
/// is never named acknowledged; what the coordinator had is not counted.
#[test]
fn a_refused_batch_stays_stated_after_its_membership_ended() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let old = subscribed_by(ENDED, &covering, 1);
    let new = subscribed_by(MEMBERSHIP, &covering, 1);
    let resource = ledger(1).to_string();
    for (rest, ended) in [(false, false), (false, true), (true, false), (true, true)] {
        let host = Host::new(&format!("refused-there-{rest}-{ended}"));
        let coordinator = Host::new(&format!("refused-there-{rest}-{ended}-c"));
        let consumer = consumer_on(&coordinator);
        let open = || {
            let producer = host.sealer();
            producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
            producer
        };
        let producer = open();
        let append = |text: &str| {
            producer
                .append(&ledger(1), &text.to_owned())
                .expect("appended")
                .run_id
        };
        producer
            .open_run(&ledger(1), None)
            .expect("opened by nobody");
        producer.due(&old).expect("due");
        let run = append("had");
        pump_as(&producer, &consumer, &host, &old);
        for text in ["refused-0", "refused-1"] {
            append(text);
            producer.due(&old).expect("due");
            let shipment = producer
                .next(&old, &resource, 448 * 1024, u64::MAX)
                .expect("next")
                .expect("a batch");
            producer
                .dropped(&old, &resource, &shipment)
                .expect("dropped");
        }
        assert_eq!(lost_on_health(&producer), Vec::<String>::new(), "it lives");
        if rest {
            append("kept");
        }
        if ended {
            // Another epoch of the membership opened the run after it.
            producer
                .due(&subscribed_by(ENDED, &covering, 2))
                .expect("due");
        }
        producer.retain(&ENDED, &[]).expect("dropped");
        pump_as(&producer, &consumer, &host, &new);
        drop(producer);
        let producer = open();
        pump_as(&producer, &consumer, &host, &new);
        let lost = lost_on_health(&producer);
        assert!(
            lost.len() == 1
                && lost[0].starts_with(&format!("2 record(s) of run {} ", hex(&run)))
                && lost[0].contains("refused by the coordinator"),
            "{rest} {ended}: {lost:?}"
        );
        let named =
            std::fs::read(host.producer_dir(&ledger(1)).join("ACKNOWLEDGED")).unwrap_or_default();
        assert!(
            !named.windows(16).any(|held| held == run),
            "never as acknowledged"
        );
        let expected: &[&str] = if rest { &["kept"] } else { &[] };
        let first: Vec<[u8; 16]> = producer
            .produced_runs(&ledger(1))
            .expect("read")
            .iter()
            .map(|held| held.run)
            .take_while(|held| *held != run)
            .chain([run])
            .collect();
        assert_eq!(texts_past(&producer, &first), expected);
    }
}

/// A manifest that drops the ship task before the membership ends: what its runs held and the
/// coordinator never had is marked then, and carried once another membership covers the stream,
/// the earlier runs as well as the open one.
#[test]
fn what_a_dropped_ship_task_left_is_carried_to_the_next_membership() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let host = Host::new("task-dropped");
    let coordinator = Host::new("task-dropped-c");
    let consumer = consumer_on(&coordinator);
    let producer = host.sealer();
    producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
    for epoch in [1, 2] {
        producer
            .due(&subscribed_by(ENDED, &covering, epoch))
            .expect("due");
        for at in 0..2 {
            producer
                .append(&ledger(1), &format!("e{epoch}-{at}"))
                .expect("appended");
        }
    }
    producer
        .retain(&ENDED, &["policy-mirror".to_owned()])
        .expect("the task dropped");
    producer
        .append(&ledger(1), &"after the task".to_owned())
        .expect("appended");
    producer.retain(&ENDED, &[]).expect("the membership ended");
    let before: Vec<[u8; 16]> = producer
        .produced_runs(&ledger(1))
        .expect("read")
        .iter()
        .map(|run| run.run)
        .collect();
    pump_as(
        &producer,
        &consumer,
        &host,
        &subscribed_by(MEMBERSHIP, &covering, 1),
    );
    assert_eq!(
        texts_past(&producer, &before),
        ["e1-0", "e1-1", "e2-0", "e2-1", "after the task"]
    );
    assert_eq!(lost_on_health(&producer), Vec::<String>::new());
}

/// A manifest that gives the ship task another id: the new one ships the runs of the old from
/// where their coordinator has them, a collection having deleted what it had, and each record
/// once: none is carried into a run of the same membership.
#[test]
fn another_task_of_the_membership_goes_on_where_the_first_stood() {
    use permguard_host::composition::StreamAppender as _;

    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let one = subscribed_by(MEMBERSHIP, &covering, 1);
    let two = Subscribed {
        task_id: "renamed",
        ..subscribed_by(MEMBERSHIP, &covering, 2)
    };
    for left in [false, true] {
        let host = Host::new(&format!("task-renamed-{left}"));
        let coordinator = Host::new(&format!("task-renamed-{left}-c"));
        let consumer = consumer_on(&coordinator);
        let producer = host.sealer();
        producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
        producer
            .open_run(&ledger(1), None)
            .expect("opened by nobody");
        producer.due(&one).expect("due");
        let append = |text: &str| {
            producer
                .append(&ledger(1), &text.to_owned())
                .expect("appended")
                .run_id
        };
        let run = append("had");
        pump_as(&producer, &consumer, &host, &one);
        assert!(collected(&producer) > 0);
        if left {
            append("left");
        }
        producer
            .retain(&MEMBERSHIP, &["renamed".to_owned()])
            .expect("dropped");
        pump_as(&producer, &consumer, &host, &two);
        append("new");
        pump_as(&producer, &consumer, &host, &two);
        let acked = |run: &[u8; 16]| {
            consumer
                .acked(&ledger(1), host.identity.host_id(), *run)
                .expect("read")
        };
        assert_eq!(acked(&run), 1 + u64::from(left), "{left}: as it was sealed");
        let runs = producer.produced_runs(&ledger(1)).expect("read");
        let last = runs.last().expect("a run");
        assert_ne!(last.run, run);
        assert_eq!(records_of(&producer, &last.run), [b"new".to_vec()]);
        assert_eq!(acked(&last.run), 1);
        assert_eq!(waiting_for_a_membership(&producer), Vec::<String>::new());
    }
}

/// A stream whose directory cannot be read fails the drop of an ended membership's subscriptions,
/// and keeps no other stream, of its type or of another, from being left.
#[test]
fn a_stream_that_cannot_be_left_keeps_no_other() {
    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::parse("plane/data/*").expect("a selector");
    let old = subscribed_by(ENDED, &covering, 1);
    let (one, two) = (Host::new("unreadable-one"), Host::new("unreadable-two"));
    let (first, second) = (Arc::new(one.sealer()), Arc::new(two.sealer()));
    for producer in [&first, &second] {
        for stream in [1, 2] {
            producer
                .append(&ledger(stream), &"a".to_owned())
                .expect("appended");
        }
        producer.due(&old).expect("due");
    }
    let subscriptions = one.producer_dir(&ledger(1)).join("subscriptions");
    std::fs::write(subscriptions.join("unreadable.cbor"), b"?").expect("written");
    let served = permguard_host::streams::Served::default()
        .with("one", Arc::clone(&first) as Arc<_>)
        .with("two", Arc::clone(&second) as Arc<_>);
    StreamShipping::retain(&served, &ENDED, &[]).expect_err("it is said");
    for (producer, stream) in [(&first, 2), (&second, 1), (&second, 2)] {
        assert!(
            producer
                .subscription(&ledger(stream), &ENDED, "decisions")
                .expect("read")
                .is_none(),
            "{stream}"
        );
    }
}

/// A carry that stopped once a record was appended and before its place was kept goes on after that
/// copy, whatever was appended since: the record it names as its origin is there once. Where the
/// records name no origin it is there twice, and nothing is lost.
#[test]
fn a_carry_goes_on_after_the_copy_it_had_appended() {
    use permguard_host::composition::{CarriedFrom, StreamAppender as _};

    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    for names in [true, false] {
        let host = Host::new(&format!("carry-copied-{names}"));
        let kept = host.producer_dir(&ledger(1)).join("CARRY");
        let rebased = move |bytes: &[u8], from: CarriedFrom| -> Vec<u8> {
            let suffix = if names { origin(from) } else { String::new() };
            [bytes, suffix.as_bytes()].concat()
        };
        let stuck = {
            let producer = host.sealer();
            let place = (kept.clone(), kept.with_extension("before"));
            producer.carry_with(Arc::new(move |bytes: &[u8], _, from| {
                match from.seq {
                    // Where the carry stands when `b` is appended.
                    2 => std::fs::copy(&place.0, &place.1)
                        .map(|_| ())
                        .map_err(|error| error.to_string())?,
                    3 => return Err("stopped".to_owned()),
                    _ => {}
                }
                Ok(rebased(bytes, from))
            }));
            producer
                .due(&subscribed_by(ENDED, &covering, 1))
                .expect("due");
            let stuck = ["a", "b", "c"].map(|text| {
                producer
                    .append(&ledger(1), &text.to_owned())
                    .expect("appended")
                    .run_id
            })[0];
            producer.retain(&ENDED, &[]).expect("revoked");
            let next = subscribed_by(MEMBERSHIP, &covering, 1);
            producer.due(&next).expect("due");
            assert_eq!(producer.unread(&next).len(), 1, "stopped at the third");
            stuck
        };
        // The process died there, and decided again before its first pass.
        std::fs::rename(kept.with_extension("before"), &kept).expect("as it was");
        let producer = host.sealer();
        producer
            .append(&ledger(1), &"d".to_owned())
            .expect("appended");
        producer.carry_with(Arc::new(move |bytes: &[u8], _, from| {
            Ok(rebased(bytes, from))
        }));
        producer
            .due(&subscribed_by(MEMBERSHIP, &covering, 1))
            .expect("due");
        let named = |text: &str, seq: u64| {
            let from = CarriedFrom { run_id: stuck, seq };
            String::from_utf8(rebased(text.as_bytes(), from)).expect("text")
        };
        let mut expected = vec![named("a", 1), named("b", 2), "d".to_owned(), named("c", 3)];
        if !names {
            expected.insert(3, named("b", 2));
        }
        assert_eq!(texts_past(&producer, &[stuck]), expected, "names {names}");
        assert_eq!(waiting_for_a_membership(&producer), Vec::<String>::new());
    }
}

/// Two memberships revoked one after the other, the second in the middle of the carry of what the
/// first had left: every record reaches the third once. What the second one's run had taken by
/// then is its own to leave, so it comes after what the first had left, each part in its order.
#[test]
fn a_second_revocation_in_the_middle_of_a_carry_loses_nothing() {
    use permguard_host::composition::StreamAppender as _;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const FIRST: [u8; 16] = [6; 16];
    const SECOND: [u8; 16] = [7; 16];
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let host = Host::new("two-revocations");
    let coordinator = Host::new("two-revocations-c");
    let consumer = consumer_on(&coordinator);
    let producer = host.sealer();
    // The carry stops after three records, until it is let go on.
    let allowed = Arc::new(AtomicUsize::new(3));
    let counter = Arc::clone(&allowed);
    producer.carry_with(Arc::new(move |bytes: &[u8], _, _| {
        counter
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .map_err(|_| "stopped".to_owned())?;
        Ok(bytes.to_vec())
    }));
    let append = |text: &str| {
        producer
            .append(&ledger(1), &text.to_owned())
            .expect("appended");
    };
    for (epoch, texts) in [(1, ["a0", "a1"]), (2, ["a2", "a3"])] {
        producer
            .due(&subscribed_by(FIRST, &covering, epoch))
            .expect("due");
        texts.into_iter().for_each(append);
    }
    producer.retain(&FIRST, &[]).expect("revoked");
    let second = subscribed_by(SECOND, &covering, 1);
    assert_eq!(producer.due(&second).expect("due"), Vec::<String>::new());
    assert_eq!(producer.unread(&second).len(), 1, "stopped in the middle");
    append("b0");
    producer.retain(&SECOND, &[]).expect("revoked");
    append("b1");
    allowed.store(usize::MAX, Ordering::SeqCst);
    let before: Vec<[u8; 16]> = producer
        .produced_runs(&ledger(1))
        .expect("read")
        .iter()
        .map(|run| run.run)
        .collect();
    pump_as(
        &producer,
        &consumer,
        &host,
        &subscribed_by(MEMBERSHIP, &covering, 1),
    );
    assert_eq!(
        texts_past(&producer, &before),
        ["a3", "a0", "a1", "a2", "b0", "b1"]
    );
    assert_eq!(waiting_for_a_membership(&producer), Vec::<String>::new());
    assert_eq!(lost_on_health(&producer), Vec::<String>::new());
}

/// One stream that cannot be read, its subscriptions damaged or its journal itself, keeps no other
/// from being carried and shipped, whichever comes first on the disk: it is named alone, on health
/// and to whoever asks what the pass left, until it reads again.
#[test]
fn a_stream_that_cannot_be_read_stops_no_other() {
    use permguard_host::composition::StreamAppender as _;

    const ENDED: [u8; 16] = [6; 16];
    let covering = permguard_core::authz::Selector::parse("plane/data/*").expect("a selector");
    let old = subscribed_by(ENDED, &covering, 1);
    let new = subscribed_by(MEMBERSHIP, &covering, 1);
    for bad in [1u8, 2] {
        for unopened in [false, true] {
            let what = format!("unreadable {bad}, unopened {unopened}");
            let host = Host::new(&format!("one-unreadable-{bad}-{unopened}"));
            let open = || {
                let producer = host.sealer();
                producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
                producer
            };
            let mut producer = open();
            producer.due(&old).expect("due");
            for stream in [1, 2] {
                producer
                    .append(&ledger(stream), &"left".to_owned())
                    .expect("appended");
            }
            producer.due(&old).expect("due");
            let (good, bad) = (ledger(3 - bad).to_string(), ledger(bad));
            let dir = host.producer_dir(&bad);
            let damaged = if unopened {
                dir.join("STATE")
            } else {
                dir.join("subscriptions").join("unreadable.cbor")
            };
            let whole = std::fs::read(&damaged).ok();
            if unopened {
                drop(producer);
                std::fs::write(&damaged, b"?").expect("damaged");
                producer = open();
            } else {
                std::fs::write(&damaged, b"?").expect("damaged");
            }
            producer
                .retain(&ENDED, &[])
                .expect_err("one is not left yet");

            assert_eq!(
                producer.due(&new).expect("due"),
                std::slice::from_ref(&good),
                "{what}"
            );
            let shipment = producer
                .next(&new, &good, 448 * 1024, u64::MAX)
                .expect("next")
                .expect("a batch");
            assert_eq!((shipment.first_seq, shipment.last_seq), (1, 1), "{what}");
            let named: Vec<String> = producer
                .refused()
                .expect("the others are read")
                .into_iter()
                .filter(|refused| refused.state.contains("cannot be read"))
                .map(|refused| refused.resource)
                .collect();
            assert_eq!(named, [bad.to_string()], "{what}");
            let unread = producer.unread(&new);
            assert!(
                unread.len() == 1 && unread[0].contains(&bad.to_string()),
                "{what}: {unread:?}"
            );

            // Read again, it is left, carried and shipped as the other was, and named no more.
            match whole {
                Some(bytes) => std::fs::write(&damaged, bytes).expect("restored"),
                None => std::fs::remove_file(&damaged).expect("restored"),
            }
            producer.retain(&ENDED, &[]).expect("left");
            let mut due = producer.due(&new).expect("due");
            due.sort();
            let mut both = [good, bad.to_string()];
            both.sort();
            assert_eq!(due, both, "{what}");
            assert_eq!(producer.unread(&new), Vec::<String>::new());
            assert_eq!(producer.refused().expect("read"), [], "{what}");
        }
    }
}

/// A membership that leaves the streams, ignored, and is in force again under its own id: what its
/// coordinator has whole is not asked for again, whether or not a collection deleted it since, and
/// what was recorded meanwhile ships, each record once.
#[test]
fn a_membership_back_in_force_goes_on_from_what_its_coordinator_has() {
    use permguard_host::composition::StreamAppender as _;

    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    for deleted in [false, true] {
        let host = Host::new(&format!("back-in-force-{deleted}"));
        let coordinator = Host::new(&format!("back-in-force-{deleted}-c"));
        let consumer = consumer_on(&coordinator);
        let producer = host.sealer();
        producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
        let append = |text: &str| {
            producer
                .append(&ledger(1), &text.to_owned())
                .expect("appended")
                .run_id
        };
        let mut runs = Vec::new();
        for epoch in [1, 2] {
            let of = subscribed_by(MEMBERSHIP, &covering, epoch);
            producer.due(&of).expect("due");
            runs.push(append(&format!("epoch-{epoch}")));
            assert_eq!(
                pump_as(&producer, &consumer, &host, &of),
                [Outcome::Ok],
                "epoch {epoch}"
            );
        }
        if deleted {
            assert_eq!(collected(&producer), 2, "both runs");
        }
        producer.retain(&MEMBERSHIP, &[]).expect("ignored");
        append("meanwhile");

        let back = subscribed_by(MEMBERSHIP, &covering, 2);
        assert_eq!(
            pump_as(&producer, &consumer, &host, &back),
            [Outcome::Ok],
            "deleted {deleted}: what is new, in one batch"
        );
        let host_id = host.identity.host_id();
        let acked = |run| consumer.acked(&ledger(1), host_id, run).expect("acked");
        assert_eq!((acked(runs[0]), acked(runs[1])), (1, 2));
        assert!(producer.due(&back).expect("due").is_empty());
        assert!(producer.refused().expect("read").is_empty());
        assert!(producer.behind().expect("read").is_empty());
        // And a collection goes past them again.
        assert!(collected(&producer) > 0, "nothing holds it back");
    }
}

/// A run another membership's run took the rest of, after its own had left: back in force, its own
/// neither asks for it again nor, when it leaves once more, names its coordinator as having it.
#[test]
fn a_membership_back_in_force_leaves_a_run_another_one_carried() {
    use permguard_host::composition::StreamAppender as _;

    const NEXT: [u8; 16] = [7; 16];
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let host = Host::new("back-after-carry");
    let (first, second) = (
        Host::new("back-after-carry-a"),
        Host::new("back-after-carry-b"),
    );
    let (first, second) = (consumer_on(&first), consumer_on(&second));
    let producer = host.sealer();
    producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
    let append = |text: &str| {
        producer
            .append(&ledger(1), &text.to_owned())
            .expect("appended")
            .run_id
    };
    let (own, next) = (
        subscribed_by(MEMBERSHIP, &covering, 1),
        subscribed_by(NEXT, &covering, 1),
    );
    producer.due(&own).expect("due");
    let run = append("taken");
    pump_as(&producer, &first, &host, &own);
    append("left");
    producer.retain(&MEMBERSHIP, &[]).expect("ignored");
    assert_eq!(pump_as(&producer, &second, &host, &next), [Outcome::Ok]);
    producer.retain(&NEXT, &[]).expect("revoked");

    append("after");
    assert_eq!(pump_as(&producer, &first, &host, &own), [Outcome::Ok]);
    assert_eq!(
        first
            .acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked"),
        1,
        "what the other membership's coordinator has is not sent to this one"
    );
    assert!(producer.due(&own).expect("due").is_empty());
    producer.retain(&MEMBERSHIP, &[]).expect("ignored again");
    let acknowledged =
        std::fs::read(host.producer_dir(&ledger(1)).join("ACKNOWLEDGED")).unwrap_or_default();
    assert!(
        !acknowledged.windows(16).any(|held| held == run),
        "its coordinator has one record of two"
    );
}

/// A Data Plane server that comes to run a Control Plane too: its own reader is newer than the runs
/// the stream holds, whose first records a collection had deleted once their coordinator had them.
/// It reads each from what is left, the gap below it answered with its anchor as one its own
/// retention made is, goes on after it, and bounds the next collection no more than it should.
#[test]
fn a_local_task_newer_than_a_run_reads_it_from_what_is_left() {
    use permguard_host::composition::StreamAppender as _;
    use permguard_host::membership::local::LocalShipping;
    use permguard_host::tasks::local::{LOCAL_MEMBERSHIP, LOCAL_TASK};

    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let of = |epoch| subscribed_by(MEMBERSHIP, &covering, epoch);
    for restarted in [false, true] {
        let host = Host::new(&format!("late-local-{restarted}"));
        let coordinator = Host::new(&format!("late-local-{restarted}-c"));
        let remote = consumer_on(&coordinator);
        let open = || {
            let producer = Arc::new(host.sealer());
            producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
            producer
        };
        let producer = open();
        let append = |producer: &Producer<Text>, text: &str| {
            producer
                .append(&ledger(1), &text.to_owned())
                .expect("appended")
                .run_id
        };
        // A run acknowledged and deleted whole, and one with a part left.
        producer.due(&of(1)).expect("due");
        let whole = append(&producer, "gone-with-its-run");
        pump_as(&producer, &remote, &host, &of(1));
        producer.due(&of(2)).expect("due");
        append(&producer, "gone-1");
        let run = append(&producer, "gone-2");
        pump_as(&producer, &remote, &host, &of(2));
        assert_eq!(collected(&producer), 2);
        append(&producer, "left-1");
        pump_as(&producer, &remote, &host, &of(2));
        append(&producer, "left-2");
        assert_ne!(whole, run);

        // The server starts again with a Control Plane of its own.
        drop(producer);
        let own = Arc::new(consumer_on(&host));
        let local = |producer: &Arc<Producer<Text>>| {
            LocalShipping::new(
                Arc::clone(producer) as Arc<dyn StreamShipping>,
                vec![(
                    (DECISIONS_SHIP.task_type, 1),
                    Arc::new(super::ingest::Ingest {
                        receipt: None,
                        consumer: Arc::clone(&own),
                        keys: Arc::new(permguard_host::membership::local::LocalKeys {
                            ring: Arc::clone(&host.attest),
                        }),
                    }) as Arc<dyn permguard_host::tasks::handler::TaskHandler>,
                )],
                host.identity.host_id(),
                Arc::clone(&host.attest),
            )
        };
        let mut producer = open();
        if restarted {
            // Stopped once the run was named and before its first batch was taken.
            producer
                .due(&local_subscribed(
                    &permguard_core::authz::Selector::parse("plane/data/*").expect("a selector"),
                ))
                .expect("due");
            drop(producer);
            producer = open();
        }
        let shipping = local(&producer);
        assert!(shipping.ship_due().shipped >= 1, "restarted {restarted}");
        append(&producer, "left-3");
        assert!(shipping.ship_due().shipped >= 1, "and what comes after");
        assert_eq!(shipping.ship_due().shipped, 0);

        let host_id = host.identity.host_id();
        let page = own
            .read(&ledger(1), host_id, run, 1, 10)
            .expect("read from the start");
        let texts: Vec<(u64, String)> = page.records;
        assert_eq!(
            texts
                .iter()
                .map(|(seq, text)| (*seq, text.as_str()))
                .take(2)
                .collect::<Vec<_>>(),
            [(3, "left-1"), (4, "left-2")]
        );
        let gap = page.gap.expect("never answered as whole");
        assert_eq!((gap.low_watermark, gap.anchor.through), (3, 2));
        assert_eq!(gap.anchor.run, run);
        let held = producer
            .subscription(&ledger(1), &LOCAL_MEMBERSHIP, LOCAL_TASK)
            .expect("read")
            .expect("held");
        assert_eq!(held.state, SubscriptionState::Active);
        assert_eq!(held.acked(&whole), 1, "nothing is left of it to read");
        assert!(!host.producer_dir(&ledger(1)).join("STARTED").exists());
        assert!(producer.unread(&local_subscribed(&covering)).is_empty());

        // A consumer that loses what it acknowledged is still an incident, never started again.
        let bare = Host::new(&format!("late-local-{restarted}-bare"));
        drop(shipping);
        producer.due(&of(2)).expect("due");
        pump_as(&producer, &remote, &host, &of(2));
        assert!(collected(&producer) > 0, "all of it");
        append(&producer, "after-the-loss");
        let lost = LocalShipping::new(
            Arc::clone(&producer) as Arc<dyn StreamShipping>,
            vec![(
                (DECISIONS_SHIP.task_type, 1),
                Arc::new(super::ingest::Ingest {
                    receipt: None,
                    consumer: Arc::new(consumer_on(&bare)),
                    keys: Arc::new(permguard_host::membership::local::LocalKeys {
                        ring: Arc::clone(&host.attest),
                    }),
                }) as Arc<dyn permguard_host::tasks::handler::TaskHandler>,
            )],
            host.identity.host_id(),
            Arc::clone(&host.attest),
        );
        lost.ship_due();
        let held = producer
            .subscription(&ledger(1), &LOCAL_MEMBERSHIP, LOCAL_TASK)
            .expect("read")
            .expect("held");
        assert!(
            matches!(&held.state, SubscriptionState::Stopped { reason } if reason == permguard_core::codes::stream::ACK_BEHIND),
            "{:?}",
            held.state
        );
    }
}

/// Only the local task starts a run past its beginning, and only with an anchor of the stream.
#[test]
fn a_run_is_started_past_its_beginning_by_the_local_task_alone() {
    use permguard_host::tasks::handler::TaskHandler as _;

    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let host = Host::new("start-alone");
    let coordinator = Host::new("start-alone-c");
    let remote = consumer_on(&coordinator);
    let producer = host.sealer();
    let of = subscribed_by(MEMBERSHIP, &covering, 1);
    producer.due(&of).expect("due");
    let run = producer
        .append(&ledger(1), &"gone".to_owned())
        .expect("appended")
        .run_id;
    pump_as(&producer, &remote, &host, &of);
    assert_eq!(collected(&producer), 1);
    let local = local_subscribed(&covering);
    producer.due(&local).expect("due");
    producer
        .append(&ledger(1), &"left".to_owned())
        .expect("appended");
    let resource = ledger(1).to_string();
    let shipment = producer
        .next(&local, &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    let start = shipment.start.expect("the run has lost its first record");

    let own = Arc::new(consumer_on(&host));
    let ingest = super::ingest::Ingest {
        receipt: None,
        consumer: Arc::clone(&own),
        keys: Arc::new(permguard_host::membership::local::LocalKeys {
            ring: Arc::clone(&host.attest),
        }),
    };
    let context = |membership_id, resource: String| permguard_host::tasks::handler::TaskContext {
        membership_id,
        task_id: "decisions".to_owned(),
        task_type: DECISIONS_SHIP.task_type,
        version: 1,
        epoch: 1,
        resource,
        selector: covering.clone(),
        member: host.identity.host_id(),
        member_plane_id: *permguard_host_core::rings::space_of(host.attest.id())
            .expect("a space's ring")
            .as_bytes(),
        request_id: "start".to_owned(),
        limits: Limits {
            max_body_bytes: 1 << 20,
            max_concurrency: 1,
            max_rate_per_minute: 60,
            max_batch_records: 100,
            retention_seconds: 0,
        },
        channel_binding: [0; 32],
    };
    let held = || {
        own.acked(&ledger(1), host.identity.host_id(), run)
            .expect("acked")
    };
    let nobody = permguard_host::tasks::local::LOCAL_MEMBERSHIP;
    let refused = ingest
        .start(&context(MEMBERSHIP, resource.clone()), &start)
        .expect_err("a member's run is taken from its first record");
    assert_eq!(refused.code, permguard_core::codes::stream::BATCH_REJECTED);
    ingest
        .start(&context(nobody, ledger(2).to_string()), &start)
        .expect_err("the anchor of another stream");
    assert_eq!(held(), 0);
    ingest
        .start(&context(nobody, resource.clone()), &start)
        .expect("started");
    assert_eq!(held(), 1);
    ingest
        .handle(&context(nobody, resource.clone()), &shipment.body)
        .expect("taken");
    ingest
        .start(&context(nobody, resource), &start)
        .expect("begun already");
    assert_eq!(held(), 2, "left as it is");
}

/// Iteration 03, WP-27.4: every test of the consumer built by `consumer_on` passes again with
/// its runs opened for each hold, the path the consumer takes on a backend any instance may
/// write: what it keeps between holds is never what decides.
#[test]
fn the_consumer_tests_pass_with_runs_opened_for_each_hold() {
    REOPENING.with(|reopening| reopening.set(true));
    an_acknowledgement_follows_every_durable_write();
    a_record_the_plane_does_not_admit_refuses_its_batch_before_any_write();
    an_exact_replay_is_ok_and_a_differing_one_a_fork();
    a_batch_that_does_not_chain_or_signs_a_range_again_over_other_records_is_a_fork();
    a_range_whose_held_file_commits_to_other_records_is_a_fork();
    a_range_signed_again_by_another_key_is_a_fork();
    an_unreadable_held_file_is_corruption_not_a_fork();
    an_overlap_appends_only_its_suffix();
    a_batch_ahead_is_out_of_order_and_stores_nothing();
    a_range_below_the_oldest_retained_is_gone();
    an_unverifiable_batch_stores_nothing();
    each_check_refuses_in_the_documented_order();
    a_store_failure_is_deferred();
    the_handler_reports_a_fork_and_defers_a_store_failure();
    a_run_ships_on_after_a_rotation_under_both_registered_keys();
    the_ingest_refuses_what_its_task_is_not_signed_with();
    each_subscription_keeps_its_own_ack_and_truncate_safe_is_the_least_required();
    a_silent_required_subscription_still_blocks_until_its_task_leaves_the_manifest();
    a_refused_producer_ships_once_approved_without_restart();
    the_consumer_answers_its_runs_records_and_batches();
    pressure_counts_only_the_unacknowledged();
    files_a_crash_left_below_the_pruned_mark_are_skipped_then_deleted();
    only_the_fencing_memberships_subscriptions_block_a_run();
    an_acknowledgement_never_moves_back_nor_past_what_was_sealed();
    the_bounds_of_what_is_due_and_deleted_are_exact();
    an_incomplete_drain_marks_the_streams_behind_and_shipping_settles_them();
    a_mark_waits_for_every_older_run_whichever_membership_fences_it();
    a_pass_anchors_audits_then_deletes_what_was_acknowledged();
    an_unaudited_pass_deletes_nothing_and_passes_never_overlap();
    a_pass_stopped_after_its_anchor_or_its_base_is_finished();
    a_reopened_stream_seals_what_follows_its_base();
    a_pre_anchor_mark_is_anchored_and_the_journal_is_caught_up();
    a_run_never_pruned_reads_without_a_gap();
    an_origins_batches_import_into_its_own_run_under_its_registered_keys();
    a_restored_coordinator_is_probed_for_the_runs_it_had_acknowledged_whole();
    an_acknowledged_batch_is_kept_the_retention_then_deleted();
    an_acknowledgement_from_before_the_retention_ages_from_the_first_pass();
    the_retention_runs_from_the_last_required_acknowledgement();
    a_host_ships_its_own_streams_to_itself_under_its_own_ring();
    a_run_fenced_by_a_membership_that_ended_is_rolled_over_for_the_live_one();
    decisions_before_the_first_ship_pass_ship_and_an_earlier_run_is_stated();
    a_both_planes_member_ships_to_its_coordinator_and_to_itself();
    a_host_keeps_shipping_to_itself_across_key_rotations();
    a_run_started_past_its_beginning_admits_the_batch_that_chains_from_its_anchor();
    records_before_the_first_membership_are_carried_into_its_run_and_ship();
    what_an_ended_membership_never_acknowledged_is_carried_to_the_next_one();
    an_ended_run_of_an_ended_membership_is_carried_too();
    every_stuck_run_of_an_ended_membership_is_carried_in_order();
}

/// Iteration 04, WP-31.1 and WP-33.1/33.2: an append wakes the shippers; an ingest that
/// acknowledges a batch wakes the consumer's readers and its relays; what another instance
/// announces wakes the readers only, so an announcement never comes back.
#[test]
fn an_append_wakes_the_shippers_and_an_ingest_its_readers_and_relays() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let host = Host::new("wakes");
    let consumer = consumer_on(&host);
    let (producer, _) = streaming(&host, 0);
    let count = |counter: &Arc<AtomicUsize>| counter.load(Ordering::SeqCst);
    let counter = || Arc::new(AtomicUsize::new(0));
    let (appended, read, relayed) = (counter(), counter(), counter());
    {
        let appended = Arc::clone(&appended);
        permguard_host::composition::StreamShipping::on_append(
            &producer,
            Arc::new(move || {
                appended.fetch_add(1, Ordering::SeqCst);
            }),
        );
    }
    {
        let read = Arc::clone(&read);
        consumer.add_reader(Arc::new(move || {
            read.fetch_add(1, Ordering::SeqCst);
        }));
        let relayed = Arc::clone(&relayed);
        consumer.relay_to(Arc::new(move || {
            relayed.fetch_add(1, Ordering::SeqCst);
        }));
    }
    for n in 1..=3 {
        producer
            .append(&ledger(1), &format!("r{n}"))
            .expect("appended");
    }
    assert_eq!(count(&appended), 3, "one wake per durable append");
    let first = subscribed("decisions", true, 1);
    assert!(
        pump(&producer, &consumer, &host, &first, keys_of(&host), 1)
            .iter()
            .all(|outcome| *outcome == Outcome::Ok)
    );
    assert!(count(&read) >= 1, "the readers are woken by the ingest");
    assert_eq!(count(&read), count(&relayed), "and so are the relays");
    let relayed_before = count(&relayed);
    consumer.heard();
    assert_eq!(
        count(&relayed),
        relayed_before,
        "heard from elsewhere: not relayed again"
    );
    assert_eq!(count(&read), relayed_before + 1, "but read again");
}

/// ARCH-010, SEC-023: a consumer files a run under its tenant, read from the resource, with no
/// directory for the resource profile: `tenants/<tenant>/<sha256(resource)>`, the resource's
/// canonical text, `profile/native` included, kept only inside its digest.
#[test]
fn arch_010_a_consumer_files_by_tenant_and_no_directory_is_a_profile() {
    let key = descriptor()
        .key(&ledger(1), HostId::from_bytes([1; 16]))
        .expect("a key");
    assert!(
        key.resource.contains("/profile/native/"),
        "{}",
        key.resource
    );
    let component = key.consumer_component();
    let parts: Vec<&str> = component.split('/').collect();
    assert_eq!(parts.len(), 3, "{component}");
    assert_eq!(&parts[..2], ["tenants", "platform"]);
    assert_eq!(parts[2], key.resource_component());
    assert!(!component.contains("profile") && !component.contains("native"));
    let other = Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::parse("2000000000000099").expect("a tenant"),
        ZoneId::from_bytes([0x0a; 16]),
        LedgerId::from_bytes([1; 16]),
    );
    let other = descriptor()
        .key(&other, HostId::from_bytes([1; 16]))
        .expect("a key");
    assert!(
        other
            .consumer_component()
            .starts_with("tenants/2000000000000099/"),
        "another tenant's runs never share a directory"
    );
}

/// SEC-023 (Tenants on the volume, At rest, by directory): the runs of one resource are read from
/// its directory alone: another tenant's directory beside it, unreadable, is never opened.
#[cfg(unix)]
#[test]
fn sec_023_a_resources_runs_are_read_from_its_own_directory_alone() {
    use permguard_host::composition::StreamConsumerReads as _;
    use std::os::unix::fs::PermissionsExt as _;

    let host = Host::new("runs-own-directory");
    let consumer = consumer_on(&host);
    let (producer, run) = streaming(&host, 2);
    let shipping = subscribed("decisions", true, 1);
    assert!(
        pump(&producer, &consumer, &host, &shipping, keys_of(&host), 1)
            .iter()
            .all(|outcome| *outcome == Outcome::Ok)
    );
    let tenants = consumer_run_dir(&host, &host, &run)
        .ancestors()
        .find(|dir| dir.file_name().is_some_and(|name| name == "tenants"))
        .expect("the consumer files by tenant")
        .to_path_buf();
    let other = tenants.join("2000000000000009");
    std::fs::create_dir_all(other.join("a-resource")).expect("another tenant's runs");
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o000)).expect("locked");
    let runs = consumer.runs(&ledger(1));
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o700)).expect("unlocked");
    assert_eq!(
        runs.expect("read without the other tenant's directory")
            .iter()
            .map(|held| (held.run, held.acked))
            .collect::<Vec<_>>(),
        vec![(run, 2)]
    );
}

/// What a Host running both Planes ships under a task that is not `required`: its own Control
/// Plane has each record at once, and a deletion waits for that one alone.
struct NotRequired {
    host: Host,
    own: Consumer<Text>,
    theirs: Consumer<Text>,
    covering: permguard_core::authz::Selector,
}

impl NotRequired {
    fn new(tag: &str) -> Self {
        Self {
            host: Host::new(tag),
            own: consumer_on(&Host::new(&format!("{tag}-own"))),
            theirs: consumer_on(&Host::new(&format!("{tag}-c"))),
            covering: permguard_core::authz::Selector::exactly(ledger(1)),
        }
    }

    fn producer(&self) -> Producer<Text> {
        use permguard_host::composition::StreamAppender as _;

        let producer = self.host.sealer();
        producer.carry_with(Arc::new(|bytes: &[u8], _, from| {
            Ok([bytes, origin(from).as_bytes()].concat())
        }));
        producer
    }

    /// The membership's task at `epoch`, its coordinator at its incarnation `boot`.
    fn task(&self, epoch: u64, boot: u8) -> Subscribed<'_> {
        Subscribed {
            required: false,
            coordinator_boot_id: Some([boot; 16]),
            ..subscribed_by(MEMBERSHIP, &self.covering, epoch)
        }
    }

    /// `text` recorded and, when `deleted`, not shipped to the membership's coordinator, which is
    /// due it, before this Host's own Control Plane has it and it is deleted.
    fn record(&self, producer: &Producer<Text>, text: &str, deleted: bool) -> [u8; 16] {
        let run = producer
            .append(&ledger(1), &text.to_owned())
            .expect("appended")
            .run_id;
        if deleted {
            producer.due(&self.task(1, 1)).expect("due");
            pump_as(
                producer,
                &self.own,
                &self.host,
                &local_subscribed(&self.covering),
            );
            assert!(collected(producer) > 0, "{text}: nothing holds it back");
        }
        run
    }

    /// The next batch this Host's own Control Plane is due, sealed and not sent yet.
    fn seal_for_its_own(&self, producer: &Producer<Text>) {
        let local = local_subscribed(&self.covering);
        producer.due(&local).expect("due");
        producer
            .next(&local, &ledger(1).to_string(), 448 * 1024, u64::MAX)
            .expect("next");
    }

    /// What `consumer` holds of every run of `producer`, in order, without where it was carried
    /// from.
    fn held(&self, producer: &Producer<Text>, consumer: &Consumer<Text>) -> Vec<String> {
        producer
            .produced_runs(&ledger(1))
            .expect("read")
            .iter()
            .filter_map(|run| {
                consumer
                    .read(&ledger(1), self.host.identity.host_id(), run.run, 1, 10)
                    .ok()
            })
            .flat_map(|page| page.records)
            .map(|(_, text)| text.split(" <- ").next().unwrap_or_default().to_owned())
            .collect()
    }

    fn names(&self, view: &str, run: [u8; 16]) -> bool {
        std::fs::read(self.host.producer_dir(&ledger(1)).join(view))
            .is_ok_and(|held| held.windows(16).any(|held| held == run))
    }
}

/// How many records `producer`'s stream list counts as deleted by the operator's setting.
fn listed_collected(producer: &Producer<Text>) -> Option<u64> {
    use permguard_host::streams::Inspect as _;

    producer.view().expect("read").resources[0].collected
}

/// A task that is not `required` holds no deletion back, so a record may be gone before its
/// coordinator had it. It is stated as what the operator's setting deleted, counted and never on
/// health, and no run with one is named as acknowledged. Its coordinator takes nothing of that run
/// after the gap, so what is left of it, open or ended, and what follows reach it in another.
#[test]
fn what_a_task_not_required_lost_to_a_deletion_is_never_acknowledged() {
    for ended in [false, true] {
        for had in [false, true] {
            for left in [false, true] {
                let tag = format!("not-required-{ended}-{had}-{left}");
                let held = NotRequired::new(&tag);
                let producer = held.producer();
                let mut expected = Vec::new();
                producer.due(&held.task(1, 1)).expect("due");
                if had {
                    held.record(&producer, "had", false);
                    pump_as(&producer, &held.theirs, &held.host, &held.task(1, 1));
                    expected.push("had");
                }
                let run = held.record(&producer, "gone", true);
                if left {
                    held.record(&producer, "left", false);
                    expected.push("left");
                }
                let epoch = if ended { 2 } else { 1 };
                let lines = Unshipped::default();
                tracing::subscriber::with_default(lines.clone(), || {
                    producer.due(&held.task(epoch, 1)).expect("due");
                    held.record(&producer, "after", false);
                    expected.push("after");
                    // The coordinator restarts too: nothing of the run is asked of it again, though
                    // what is left of it, sealed for this Host's own Control Plane, is still there.
                    for boot in [1, 1, 2] {
                        if boot == 2 {
                            held.seal_for_its_own(&producer);
                            held.record(&producer, "later", false);
                            expected.push("later");
                        }
                        let outcomes =
                            pump_as(&producer, &held.theirs, &held.host, &held.task(epoch, boot));
                        assert!(
                            outcomes.iter().all(|outcome| *outcome == Outcome::Ok),
                            "{tag}: {outcomes:?}"
                        );
                    }
                });
                assert_eq!(held.held(&producer, &held.theirs), expected, "{tag}");
                let subscription = producer
                    .subscription(&ledger(1), &MEMBERSHIP, "decisions")
                    .expect("read")
                    .expect("held");
                assert_eq!(subscription.state, SubscriptionState::Active, "{tag}");
                assert!(producer.refused().expect("read").is_empty(), "{tag}");
                assert_eq!(listed_collected(&producer), Some(1), "{tag}");
                {
                    let lines = lines.0.lock().expect("lock");
                    assert_eq!(lines.len(), 1, "{tag}: {lines:?}");
                    assert_eq!(lines[0].0, 1, "{tag}");
                    assert!(
                        lines[0].1.ends_with("its task not being `required`"),
                        "{tag}: {lines:?}"
                    );
                }
                producer.retain(&MEMBERSHIP, &[]).expect("left");
                assert!(!held.names("ACKNOWLEDGED", run), "{tag}");
                assert!(!held.names("NOT_CARRIED", run), "{tag}");

                // The next membership's coordinator is sent nothing of it again.
                const NEXT: [u8; 16] = [7; 16];
                let next = consumer_on(&Host::new(&format!("{tag}-next")));
                let of = subscribed_by(NEXT, &held.covering, 1);
                producer.due(&of).expect("due");
                held.record(&producer, "next", false);
                pump_as(&producer, &next, &held.host, &of);
                assert_eq!(held.held(&producer, &next), ["next"], "{tag}");
                assert!(producer.refused().expect("read").is_empty(), "{tag}");
                assert_eq!(listed_collected(&producer), Some(1), "{tag}");
            }
        }
    }
}

/// The same when the membership ends, or the task is renamed, before any pass met the deletion:
/// what was deleted is stated by the setting, and what is left reaches a coordinator.
#[test]
fn what_a_task_not_required_lost_is_stated_as_it_leaves_too() {
    for (left, renamed) in [(false, false), (true, false), (false, true), (true, true)] {
        let tag = format!("not-required-leaves-{left}-{renamed}");
        let held = NotRequired::new(&tag);
        let producer = held.producer();
        producer.due(&held.task(1, 1)).expect("due");
        let run = held.record(&producer, "gone", true);
        let mut expected = Vec::new();
        if left {
            held.record(&producer, "left", false);
            expected.push("left");
        }
        let (membership_id, kept) = if renamed {
            (MEMBERSHIP, vec!["renamed".to_owned()])
        } else {
            ([7; 16], Vec::new())
        };
        producer.retain(&MEMBERSHIP, &kept).expect("left");
        let of = Subscribed {
            membership_id,
            task_id: if renamed { "renamed" } else { "decisions" },
            ..held.task(2, 1)
        };
        producer.due(&of).expect("due");
        held.record(&producer, "after", false);
        expected.push("after");
        pump_as(&producer, &held.theirs, &held.host, &of);
        assert_eq!(held.held(&producer, &held.theirs), expected, "{tag}");
        assert!(producer.refused().expect("read").is_empty(), "{tag}");
        assert_eq!(listed_collected(&producer), Some(1), "{tag}");
        assert!(
            !held.names("ACKNOWLEDGED", run) && !held.names("NOT_CARRIED", run),
            "{tag}"
        );
    }
}

/// A coordinator that is down ends no run: the open one does once the subscription stops backing
/// off, however many passes and deletions come before.
#[test]
fn a_run_with_a_deleted_record_ends_only_when_its_coordinator_is_tried() {
    let held = NotRequired::new("not-required-down");
    let producer = held.producer();
    producer.due(&held.task(1, 1)).expect("due");
    let resource = ledger(1).to_string();
    producer
        .deferred(&held.task(1, 1), &resource)
        .expect("deferred");
    // The hold-off is drawn: this one outlasts the test.
    for (_, until) in producer.backoff.lock().expect("lock").values_mut() {
        *until = u64::MAX;
    }
    for at in 0..3 {
        held.record(&producer, &format!("gone-{at}"), true);
        held.record(&producer, &format!("left-{at}"), false);
        producer.due(&held.task(1, 1)).expect("due");
    }
    assert_eq!(producer.produced_runs(&ledger(1)).expect("read").len(), 1);
    assert_eq!(listed_collected(&producer), Some(5));
    drop(producer);

    let producer = held.producer();
    pump_as(&producer, &held.theirs, &held.host, &held.task(1, 1));
    assert_eq!(held.held(&producer, &held.theirs), ["left-2"]);
    assert_eq!(producer.produced_runs(&ledger(1)).expect("read").len(), 2);
}

/// A stop between any two writes of a pass that meets a deletion is finished by the next start:
/// nothing stated twice, nothing sent twice, nothing lost.
#[test]
fn a_stop_while_a_deletion_is_passed_over_is_finished_by_the_next_start() {
    use permguard_host::composition::StreamAppender as _;

    for ended in [false, true] {
        for written in 0..=3 {
            let tag = format!("not-required-stop-{ended}-{written}");
            let held = NotRequired::new(&tag);
            let epoch = if ended { 2 } else { 1 };
            let producer = held.producer();
            producer.due(&held.task(1, 1)).expect("due");
            held.record(&producer, "gone", true);
            let run = held.record(&producer, "left", false);
            let dir = held.host.producer_dir(&ledger(1));
            let subscription = dir
                .join("subscriptions")
                .read_dir()
                .expect("listed")
                .map(|entry| entry.expect("an entry").file_name())
                .map(|name| PathBuf::from("subscriptions").join(name))
                .find(|name| {
                    std::fs::read(dir.join(name))
                        .expect("read")
                        .windows(16)
                        .any(|held| held == MEMBERSHIP)
                })
                .expect("its subscription");
            let writes = [
                PathBuf::from("COLLECTED"),
                subscription,
                PathBuf::from("CARRY"),
            ];
            drop(producer);
            let before = scratch(&format!("{tag}-before"));
            copy_tree(&dir, &before);
            // The carry fails, so every write before it is there. The stream as it was before the
            // pass, and the first of them over it, is what a stop after that many leaves.
            let producer = held.producer();
            producer.carry_with(Arc::new(|_, _, _| Err("no space left".to_owned())));
            producer.due(&held.task(epoch, 1)).expect("due");
            assert!(producer.unread(&held.task(epoch, 1))[0].ends_with("no space left"));
            drop(producer);
            for name in &writes[..written] {
                std::fs::copy(dir.join(name), before.join(name)).expect("copied");
            }
            std::fs::remove_dir_all(&dir).expect("removed");
            copy_tree(&before, &dir);
            let producer = held.producer();
            held.record(&producer, "after", false);
            let outcomes = pump_as(&producer, &held.theirs, &held.host, &held.task(epoch, 1));
            assert!(
                outcomes.iter().all(|outcome| *outcome == Outcome::Ok),
                "{tag}: {outcomes:?}"
            );
            let mut got = held.held(&producer, &held.theirs);
            got.sort();
            assert_eq!(got, ["after", "left"], "{tag}");
            assert!(producer.refused().expect("read").is_empty(), "{tag}");
            assert_eq!(listed_collected(&producer), Some(1), "{tag}");
            producer.retain(&MEMBERSHIP, &[]).expect("left");
            assert!(!held.names("ACKNOWLEDGED", run), "{tag}");
        }
    }
}

/// A batch sent before the deletion was met and answered after is no incident: the coordinator
/// has less of the run than the subscription passed over, and is asked nothing of it any more.
#[test]
fn an_answer_that_comes_after_a_deletion_was_passed_over_stops_nothing() {
    let held = NotRequired::new("not-required-late-answer");
    let producer = held.producer();
    let resource = ledger(1).to_string();
    producer.due(&held.task(1, 1)).expect("due");
    held.record(&producer, "sent", false);
    producer.due(&held.task(1, 1)).expect("due");
    let sent = producer
        .next(&held.task(1, 1), &resource, 448 * 1024, u64::MAX)
        .expect("next")
        .expect("a batch");
    held.record(&producer, "gone", true);
    held.record(&producer, "left", false);
    producer.due(&held.task(1, 1)).expect("due");
    let answer = super::ingest::Answer::of(Outcome::Ok, 1);
    producer
        .answered(
            &held.task(1, 1),
            &resource,
            &sent,
            &answer.encode().expect("encodes"),
        )
        .expect("answered");
    held.record(&producer, "after", false);
    held.seal_for_its_own(&producer);
    pump_as(&producer, &held.theirs, &held.host, &held.task(1, 1));
    // Nor by the coordinator's next incarnation, which goes on with what comes.
    held.record(&producer, "later", false);
    pump_as(&producer, &held.theirs, &held.host, &held.task(1, 2));
    assert_eq!(
        held.held(&producer, &held.theirs),
        ["left", "after", "later"]
    );
    assert!(producer.refused().expect("read").is_empty());
}
