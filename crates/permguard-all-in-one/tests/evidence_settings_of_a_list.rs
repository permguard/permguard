// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What each Plane of a `controlPlane` or a `dataPlane` list keeps and imports of the evidence, by
//! its own entry (`req1-iam-community.md` Host): the configuration file as a start reads it, and
//! each Plane opened with its entry, as the composition opens it.
//!
//! | Setting                          | What its entry decides                                   |
//! | -------------------------------- | -------------------------------------------------------- |
//! | `controlPlane.decisions.accept`  | what this Plane's store takes in clear in a decision     |
//! | `dataPlane.events.pull.ledgers`  | the ledgers whose history is imported in this Plane      |

#![allow(clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use permguard_core::{Config, ProductIdentity};
use permguard_host::composition::{Backend, MemberKeys, Opened, Opening, StreamOpening};
use permguard_host::keys::ring::Policy;
use permguard_host::membership::contracts::DECISIONS_SHIP;
use permguard_host::membership::local::{LOCAL_MEMBERSHIP, LocalKeys};
use permguard_host::membership::record::Limits;
use permguard_host::membership::task::TaskContext;
use permguard_host::spaces::Space;
use permguard_host_core::ids::PlaneId;
use permguard_server::plane::{PlaneModule, PlaneServer, addresses_for_plane, build_settings};
use permguard_stream::engine::ingest::{Answer, Outcome, Ship};
use permguard_stream::engine::{Sealing, Streams};

#[path = "../../permguard-stream/tests/support/mod.rs"]
mod host;

use host::{Host, ledger, scratch};

/// The configuration a start reads from `text`.
fn read(root: &Path, text: &str) -> Config {
    let file = root.join("config.yml");
    std::fs::write(&file, text).expect("the configuration file");
    PlaneServer::new(
        ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>"),
        build_settings("0.0.0-test"),
    )
    .with_plane(
        permguard_control_plane_server::module(),
        addresses_for_plane("control").expect("the Control Plane's addresses"),
    )
    .with_plane(
        permguard_data_plane_server::module(),
        addresses_for_plane("data").expect("the Data Plane's addresses"),
    )
    .compose()
    .config(&file)
    .expect("the configuration")
}

/// The `n`-th space of the Host, whose Plane is `named`, `<kind>/<name>`.
fn space(n: u8, named: &str) -> Space {
    Space::new(
        PlaneId::from_bytes([n; 16]),
        permguard_core::identifier::PermguardId::parse(&format!(
            "permguard://cluster.local/global/local-region/platform/{named}"
        ))
        .expect("an identifier"),
    )
    .expect("a space")
}

/// No member waits for anything kept here.
struct Kept;

impl permguard_host::streams::Retention for Kept {
    fn seconds(
        &self,
        _: permguard_host::membership::record::TaskType,
        _: &str,
        _: &permguard_core::identifier::HostId,
    ) -> Option<u64> {
        None
    }

    fn receives(&self, _: permguard_host::membership::record::TaskType, _: &str) -> bool {
        false
    }
}

/// What `module` opens in `space` of `host`, `config` the configuration of its entry.
fn opened(host: &Host, config: &Config, space: &Space, module: &dyn PlaneModule) -> Opened {
    let retention: Arc<dyn permguard_host::streams::Retention> = Arc::new(Kept);
    let rings = [(
        permguard_host::composition::DATA_ATTEST,
        Some(Arc::clone(&host.attest)),
    )];
    let opening = Opening {
        plane: module.id(),
        config,
        space: Some(space),
        backend: Backend::Volume(&host.volume),
        streams: Some(StreamOpening {
            identity: &host.identity,
            operations: &host.operations,
            time: &host.time,
            retention: &retention,
            rings: &rings,
            planes: &["control", "data"],
        }),
    };
    module.open(&opening).expect("opened")
}

fn host_on(root: &Path) -> Host {
    Host::open(
        &root.join("volume"),
        Arc::new(permguard_host::time::TimeGuard::system(
            Duration::from_secs(30),
        )),
        Policy {
            publish_ahead: Duration::from_secs(600),
            rotate_every: Duration::from_secs(7200),
            retain: Duration::from_secs(86_400),
        },
    )
}

/// A batch of one decision that carries `mfa` of its context in clear, as a Data Plane ships it.
fn shipped(host: &Host) -> Vec<u8> {
    let producer = Streams::open(
        &host.volume,
        &host.identity,
        Arc::clone(&host.operations),
        Arc::clone(&host.time),
    )
    .expect("the engine")
    .register_producer(
        space(0x30, "data-plane/shipping").plane_id(),
        permguard_decisions::stream::descriptor(),
        permguard_decisions::stream::Codec,
    )
    .expect("the producer")
    .with_signer(Arc::clone(&host.attest))
    .expect("its ring");
    let decision = serde_json::json!({
        "v": 1,
        "stream": {"id": "shipping", "instance": "one"},
        "seq": 1,
        "prev": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "at": "2026-12-31T10:00:00Z",
        "kind": "decision",
        "id": "one",
        "pdp": {"version": "0.0.0-test"},
        "store": {
            "zone": "z", "ledger": "l", "profile": "default",
            "commit": "sha256:00", "counter": 1,
        },
        "subject": {"type": "User", "id": "pseudo:v1:subject"},
        "action": {"name": "read"},
        "resource": {"type": "Doc", "id": "d"},
        "context": {"mfa": true},
        "inputs": {"context": "hmac-sha256:v1:context", "external": []},
        "decision": true,
        "reason": {"code": "permit"},
        "policies": ["one"],
        "latency_us": 1,
    });
    producer.append(&ledger(1), &decision).expect("appended");
    let Sealing::Sealed { bytes, .. } = producer.seal(&ledger(1), 10).expect("sealed") else {
        panic!("nothing to seal");
    };
    Ship {
        batch: bytes,
        statement: permguard_host::membership::statement_of(&host.attest)
            .expect("a statement")
            .encode()
            .expect("encodes"),
    }
    .encode()
    .expect("encodes")
}

/// Each Control Plane of a list takes in clear what its own entry accepts: the same batch is kept
/// by the one that accepts `mfa` and by the one that states nothing, and not by the one that accepts
/// nothing in clear.
#[test]
fn each_control_plane_of_a_list_accepts_in_clear_what_its_entry_states() {
    let root = scratch("a-list-accepts");
    let config = read(
        &root,
        "controlPlane:\n\
         \x20 - decisions: { accept: { context: [mfa] } }\n\
         \x20 - decisions: { accept: { context: [] } }\n\
         \x20 - {}\n",
    );
    let host = host_on(&root);
    let body = shipped(&host);
    let keys: Arc<dyn MemberKeys> = Arc::new(LocalKeys {
        ring: Arc::clone(&host.attest),
    });

    let answered: Vec<Outcome> = config
        .plane_instances("control")
        .iter()
        .zip([(0x21, "one"), (0x22, "two"), (0x23, "three")])
        .map(|(entry, (n, name))| {
            let space = space(n, &format!("control-plane/{name}"));
            let module = permguard_control_plane_server::module();
            let opened = opened(&host, entry, &space, module.as_ref());
            let (_, decisions) = opened
                .streams
                .consumers()
                .find(|(stream, _)| *stream == permguard_decisions::stream::STREAM)
                .expect("the decisions shipped here");
            let answer = Arc::clone(decisions)
                .ingest(Arc::clone(&keys), None)
                .handle(&context(&host), &body)
                .expect("answered");
            Answer::decode(&answer).expect("an answer").outcome
        })
        .collect();

    assert_eq!(answered, [Outcome::Ok, Outcome::Unverifiable, Outcome::Ok]);
}

/// The local task that ships `host`'s decisions, as its handler is told of it.
fn context(host: &Host) -> TaskContext {
    TaskContext {
        membership_id: LOCAL_MEMBERSHIP,
        task_id: "decisions".to_owned(),
        task_type: DECISIONS_SHIP.task_type,
        version: DECISIONS_SHIP.version,
        epoch: 1,
        resource: ledger(1).to_string(),
        selector: permguard_core::authz::Selector::parse(&ledger(1).to_string())
            .expect("a selector"),
        member: host.identity.host_id(),
        member_plane_id: permguard_host_core::rings::space_of(host.attest.id())
            .map_or([0; 16], |space| *space.as_bytes()),
        request_id: "one".to_owned(),
        limits: Limits {
            max_body_bytes: 1 << 20,
            max_concurrency: 1,
            max_rate_per_minute: 60,
            max_batch_records: 100,
            retention_seconds: 0,
        },
        channel_binding: [0; 32],
    }
}

/// Each Data Plane of a list imports the history of the ledgers its own entry names, and one that
/// names none imports nothing.
#[test]
fn each_data_plane_of_a_list_imports_the_ledgers_its_entry_names() {
    let root = scratch("a-list-imports");
    let (zone, first, second) = (
        "0198f2aa-0000-7000-8000-000000000001",
        "0198f3bb-0000-7000-8000-000000000001",
        "0198f3bb-0000-7000-8000-000000000002",
    );
    let pulling = |ledger: &str| {
        format!(
            "  - events:\n      pull:\n        mode: shared-eventual\n        ledgers:\n          \
             - {{ zone: {zone}, ledger: {ledger} }}\n"
        )
    };
    let config = read(
        &root,
        &format!(
            "dataPlane:\n{}{}  - {{}}\n",
            pulling(first),
            pulling(second)
        ),
    );
    let host = host_on(&root);

    let imported: Vec<Option<Vec<String>>> = config
        .plane_instances("data")
        .iter()
        .zip([(0x31, "one"), (0x32, "two"), (0x33, "three")])
        .map(|(entry, (n, name))| {
            let space = space(n, &format!("data-plane/{name}"));
            let module = permguard_data_plane_server::module();
            let opened = opened(&host, entry, &space, module.as_ref());
            let imported = opened.streams.imported().expect("its history");
            imported
                .ledgers
                .as_ref()
                .map(|ledgers| ledgers.iter().map(ToString::to_string).collect())
        })
        .collect();

    let named = |ledger: &str| {
        Some(vec![format!(
            "plane/data/tenant/platform/profile/native/zone/{zone}/ledger/{ledger}"
        )])
    };
    assert_eq!(imported, [named(first), named(second), None]);
}
