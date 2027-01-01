// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! WP-6.2c2a: the member's `events.import` pass, through real sessions to a coordinator whose
//! provider signs real checkpoints and forwards a real origin's manifest.

#![allow(clippy::expect_used)]

use crate::membership::contracts::{DECISIONS_SHIP, EVENTS_IMPORT, EVENTS_SHIP};
use permguard_host_core::manifest::TaskType;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use permguard_core::authz::Resource;
use permguard_core::identifier::HostId;

use super::*;
use crate::composition::Payload as _;
use crate::keys::ring::Ring;
use crate::keys::ring::testing::CONTROL_ATTEST;
use crate::membership::import::revision;
use crate::membership::task::TaskHandlers;
use crate::membership::tests::protocol::{Loopback, Side, active_with, member};
use crate::membership::tests::{Host, granting};
use crate::refusal::Refusal;
use crate::tasks::handler::{TaskContext, TaskHandler};
use crate::tasks::import::{Checkpoint, CheckpointOrigin, CheckpointRun, Origin};
use crate::time::TimeGuard;
use permguard_host_core::manifest::Task;

const LEDGER: &str = "plane/data/tenant/platform/profile/native/zone/z1/ledger/l1";
const RUN: [u8; 16] = [7; 16];

fn who() -> Initiator {
    Initiator::named("spiffe://acme/operators/member".to_owned())
}

fn task(task_type: TaskType, task_id: &str) -> Task {
    Task {
        task_id: task_id.to_owned(),
        resource_types: vec!["ledger".to_owned()],
        ..granting(task_type, "plane/data/*")
    }
}

/// What the coordinator's provider answers: its runs of the origin, and a refusal per sequence.
#[derive(Default)]
struct Served {
    /// `(origin, membership_id, manifest)`; the member itself among them when asked.
    origins: Vec<Origin>,
    /// The origin's runs as the checkpoint names them.
    runs: Vec<CheckpointRun>,
    /// A sequence the provider refuses, with the code.
    refused: Vec<(u64, &'static str)>,
    /// The channel binding the checkpoint names instead of the session's, when set.
    other_channel: bool,
    /// The sequences asked for, in order.
    asked: Vec<u64>,
    /// How many `origins` requests were answered.
    checkpoints: usize,
    /// The origin's `data.attest` keys the checkpoint names.
    keys: Vec<Vec<u8>>,
    /// Another coordinator or ledger the checkpoint names, when set.
    coordinator: Option<HostId>,
    resource: Option<String>,
    /// An origin the answer names beyond the checkpoint's set, when set.
    unsigned: Option<Origin>,
    /// A membership the answer names for the origin, other than the one the revision signed.
    swapped: Option<[u8; 16]>,
    /// The checkpoint leaves the first origin out while its revision still names it.
    dropped: bool,
}

/// The coordinator's `events.import`, as the Control Plane serves it, over `served`.
struct Provider {
    control: Arc<Ring>,
    coordinator: HostId,
    served: Arc<Mutex<Served>>,
}

impl TaskHandler for Provider {
    fn handle(&self, context: &TaskContext, body: &[u8]) -> Result<Vec<u8>, Refusal> {
        let mut served = self.served.lock().expect("lock");
        match Request::decode(body).expect("a request") {
            Request::Origins => {
                served.checkpoints += 1;
                let named: Vec<(HostId, [u8; 16])> = served
                    .origins
                    .iter()
                    .map(|origin| (origin.host_id, origin.membership_id))
                    .collect();
                let checkpoint = Checkpoint {
                    coordinator: served.coordinator.unwrap_or(self.coordinator),
                    resource: served
                        .resource
                        .clone()
                        .unwrap_or_else(|| context.resource.clone()),
                    revision: revision(&named).expect("a revision"),
                    origins: served
                        .origins
                        .iter()
                        .skip(usize::from(served.dropped))
                        .map(|origin| CheckpointOrigin {
                            host_id: origin.host_id,
                            runs: served.runs.clone(),
                            keys: served.keys.clone(),
                        })
                        .collect(),
                    issued_at: permguard_core::time::unix_now(),
                    channel_binding: if served.other_channel {
                        [0xEE; 32]
                    } else {
                        context.channel_binding
                    },
                    ring_epoch: 0,
                    key_set_digest: [0; 32],
                }
                .sign_with(self.control.as_ref())
                .expect("signed");
                let mut origins = served.origins.clone();
                if let Some(unsigned) = served.unsigned.clone() {
                    origins.push(unsigned);
                    origins.sort_by_key(|origin| origin.host_id);
                }
                if let Some(swapped) = served.swapped {
                    origins[0].membership_id = swapped;
                }
                Ok(Origins {
                    checkpoint,
                    origins,
                }
                .encode()
                .expect("encodes"))
            }
            Request::Batch { seq, .. } => {
                served.asked.push(seq);
                if let Some((_, code)) = served.refused.iter().find(|(at, _)| *at == seq) {
                    return Err(Refusal {
                        code,
                        reason: "refused".to_owned(),
                    });
                }
                Ok(format!("batch-{seq}").into_bytes())
            }
        }
    }
}

/// One ingest: the origin's membership, epoch, host and pin count, and the body.
type Ingested = ([u8; 16], u64, HostId, usize, Vec<u8>);

/// The member's consumer: what it holds per run, and what each body ingests as.
#[derive(Default)]
struct Engine {
    held: Mutex<u64>,
    /// The answer to a body, by sequence; admitted through it by default.
    answers: Mutex<Vec<(u64, Imported)>>,
    /// What was ingested: the origin's membership, epoch, host and keys, and the body.
    ingested: Mutex<Vec<Ingested>>,
    state: Mutex<Option<State>>,
    /// The checkpoint the kept state held as each body was ingested.
    seen: Mutex<Vec<Option<Vec<u8>>>>,
}

impl StreamImport for Engine {
    fn held(&self, resource: &Resource, _: &HostId, run: &[u8; 16]) -> Result<u64, String> {
        assert_eq!(resource.to_string(), LEDGER);
        assert_eq!(*run, RUN);
        Ok(*self.held.lock().expect("lock"))
    }

    fn import(
        &self,
        _: &Resource,
        origin: &ImportOrigin<'_>,
        body: &[u8],
    ) -> Result<Imported, String> {
        let kept = self.state.lock().expect("lock").clone();
        self.seen
            .lock()
            .expect("lock")
            .push(kept.map(|state| state.checkpoint));
        self.ingested.lock().expect("lock").push((
            origin.membership_id,
            origin.epoch,
            origin.host_id,
            origin.keys.len(),
            body.to_vec(),
        ));
        let seq: u64 = String::from_utf8_lossy(body)
            .trim_start_matches("batch-")
            .parse()
            .expect("a sequence");
        let answer = self
            .answers
            .lock()
            .expect("lock")
            .iter()
            .find(|(at, _)| *at == seq)
            .map(|(_, answer)| *answer)
            .unwrap_or(Imported::Admitted { acked: seq });
        if let Imported::Admitted { acked } = answer {
            *self.held.lock().expect("lock") = acked;
        }
        Ok(answer)
    }

    fn import_state(&self, _: &Resource) -> Result<Option<State>, String> {
        Ok(self.state.lock().expect("lock").clone())
    }

    fn keep_import_state(&self, _: &Resource, state: &State) -> Result<(), String> {
        *self.state.lock().expect("lock") = Some(state.clone());
        Ok(())
    }

    fn start_run(
        &self,
        _: &Resource,
        _: &HostId,
        run: &[u8; 16],
        first_seq: u64,
        previous_head: &str,
    ) -> Result<(), String> {
        assert_eq!(*run, RUN);
        assert!(previous_head.starts_with("sha256:"));
        *self.held.lock().expect("lock") = first_seq - 1;
        Ok(())
    }
}

/// A coordinator serving `served`, an origin shipping events to it, and a member importing.
struct World {
    c: Side,
    m: Side,
    o: Side,
    served: Arc<Mutex<Served>>,
    import_id: [u8; 16],
}

async fn world_of(tag: &str) -> World {
    let served = Arc::new(Mutex::new(Served::default()));
    let host = Host::new(&format!("{tag}-c"));
    let control = Arc::clone(
        host.rings
            .iter()
            .find(|ring| ring.id() == CONTROL_ATTEST)
            .expect("the ring"),
    );
    let coordinator = host.identity.host_id();
    let provider = Arc::new(Provider {
        control,
        coordinator,
        served: Arc::clone(&served),
    });
    let c = Side::handling(
        host,
        true,
        Arc::new(TimeGuard::system(Duration::from_secs(30))),
        move |_, _| {
            TaskHandlers::default()
                .register(EVENTS_IMPORT.task_type, 1, provider)
                .expect("one handler")
        },
    );
    let m = Side::new(&format!("{tag}-m"), false);
    let o = Side::new(&format!("{tag}-o"), false);
    let import_id = active_with(&c, &m, task(EVENTS_IMPORT.task_type, "import"), &[], &[]).await;
    let ship_id = active_with(&c, &o, task(EVENTS_SHIP.task_type, "events"), &[], &[]).await;
    let (_, envelope, _) = c
        .host
        .store
        .membership(&ship_id)
        .expect("held")
        .manifest
        .expect("approved");
    {
        let mut served = served.lock().expect("lock");
        served.origins = vec![Origin {
            host_id: o.host.identity.host_id(),
            membership_id: ship_id,
            manifest: envelope,
        }];
        // The keys the origin's space registered at the coordinator: its `data.attest` set's.
        served.keys = o
            .host
            .statement(permguard_host_core::rings::DATA_ATTEST)
            .keys
            .iter()
            .filter_map(|text| crate::membership::public_of(text))
            .map(|(_, _, public)| public)
            .collect();
        served.runs = vec![CheckpointRun {
            run: RUN,
            acked: 3,
            oldest_retained: 1,
            admitted_at: Some(1),
            anchor: None,
        }];
    }
    World {
        c,
        m,
        o,
        served,
        import_id,
    }
}

/// The Data Plane's receipt of what is imported: everything kept, or every batch refused with
/// `code`.
struct Receipt(Option<&'static str>);

impl crate::composition::RunReceipt for Receipt {
    fn receives(&self, resource: &Resource) -> Result<(), crate::refusal::Refusal> {
        match self.0 {
            None => Ok(()),
            Some(code) => Err(crate::refusal::Refusal {
                code,
                reason: format!("`{resource}` is not kept"),
            }),
        }
    }
}

impl World {
    async fn pass(&self, engine: &Arc<Engine>) -> usize {
        self.pass_kept(engine, None).await
    }

    /// A pass whose Data Plane refuses every batch with `refused`, or keeps them.
    async fn pass_kept(&self, engine: &Arc<Engine>, refused: Option<&'static str>) -> usize {
        let connector = Loopback {
            member: &self.m,
            coordinator: &self.c,
            tamper: false,
        };
        member(&self.m, &connector)
            .import_due(
                who(),
                &Importing {
                    engine: Arc::clone(engine) as Arc<dyn StreamImport>,
                    ledgers: vec![Resource::parse(LEDGER).expect("a ledger")],
                    receipt: Arc::new(Receipt(refused)),
                },
            )
            .await
    }
}

/// SEC-024, Tenants on the volume (Filed on receipt): a Data Plane keeps the history it imports
/// over `events.import` only for a zone and a ledger it holds, under a fence that takes it: a
/// ledger it does not hold, deleted or never created, or of a tenant fenced `deleting`, is refused
/// `ledger_not_held`, one of a tenant fenced `suspended` `tenant_fenced`, and nothing of either is
/// kept; once kept again, the next pass imports what it skipped.
#[tokio::test]
async fn sec_024_a_ledger_the_data_plane_does_not_hold_is_imported_nowhere() {
    let world = world_of("import-receipt").await;
    let engine = Arc::new(Engine::default());
    for refused in [
        permguard_core::codes::stream::LEDGER_NOT_HELD,
        permguard_core::codes::iam::TENANT_FENCED,
    ] {
        assert_eq!(
            world.pass_kept(&engine, Some(refused)).await,
            0,
            "{refused}"
        );
        assert!(
            engine.ingested.lock().expect("lock").is_empty(),
            "{refused}: nothing kept"
        );
    }
    assert_eq!(world.pass_kept(&engine, None).await, 3);
    assert_eq!(engine.ingested.lock().expect("lock").len(), 3);
}

#[tokio::test]
async fn a_pass_verifies_the_checkpoint_and_imports_each_batch_past_what_is_held() {
    let world = world_of("import-pass").await;
    let engine = Arc::new(Engine::default());
    assert_eq!(world.pass(&engine).await, 3);
    let ingested = engine.ingested.lock().expect("lock").clone();
    let bodies: Vec<Vec<u8>> = ingested.iter().map(|held| held.4.clone()).collect();
    assert_eq!(
        bodies,
        vec![
            b"batch-1".to_vec(),
            b"batch-2".to_vec(),
            b"batch-3".to_vec()
        ]
    );
    let origin = world.served.lock().expect("lock").origins[0].clone();
    assert!(
        ingested
            .iter()
            .all(|(membership_id, epoch, host, keys, _)| {
                *membership_id == origin.membership_id
                    && *epoch == 1
                    && *host == world.o.host.identity.host_id()
                    && *keys == 1
            }),
        "under the origin's membership, epoch and data.attest pin"
    );
    let state = engine.state.lock().expect("lock").clone().expect("kept");
    assert_eq!(state.membership_id, world.import_id);
    assert!(state.gaps.is_empty());
    assert!(state.verified_at > 0);
    assert_eq!(
        state.revision,
        revision(&[(origin.host_id, origin.membership_id)]).expect("a revision")
    );

    // Caught up: the next pass asks for no batch, and still asks for and verifies a checkpoint.
    assert_eq!(world.pass(&engine).await, 0);
    let served = world.served.lock().expect("lock");
    assert_eq!(served.asked, vec![1, 2, 3]);
    assert_eq!(served.checkpoints, 2, "a checkpoint on every pass");
    let after = engine.state.lock().expect("lock").clone().expect("kept");
    assert!(after.verified_at >= state.verified_at);
}

/// BUG-0128: a run whose prefix the coordinator deleted before this Host imported anything of it
/// is started where the coordinator's signed checkpoint says the rest chains from, and imported
/// from there with no gap; without the anchor, the gap is kept as before.
#[tokio::test]
async fn a_run_pruned_before_its_first_import_starts_at_the_checkpoints_anchor() {
    let world = world_of("import-anchor").await;
    {
        let mut served = world.served.lock().expect("lock");
        served.runs[0].oldest_retained = 3;
        served.runs[0].anchor = Some(format!("sha256:{}", "ab".repeat(32)));
    }
    let engine = Arc::new(Engine::default());
    assert_eq!(
        world.pass(&engine).await,
        1,
        "only the batch the coordinator holds"
    );
    assert_eq!(world.served.lock().expect("lock").asked, vec![3]);
    let state = engine.state.lock().expect("lock").clone().expect("kept");
    assert!(state.gaps.is_empty(), "{:?}", state.gaps);
    assert_eq!(*engine.held.lock().expect("lock"), 3);
}

#[tokio::test]
async fn retention_refusals_and_bad_batches_leave_durable_gaps_and_stop_the_run() {
    // The coordinator holds the run from 3, this Host from nothing: a gap of 1-2, nothing asked.
    let world = world_of("import-retention").await;
    world.served.lock().expect("lock").runs[0].oldest_retained = 3;
    let engine = Arc::new(Engine::default());
    assert_eq!(world.pass(&engine).await, 0);
    let state = engine.state.lock().expect("lock").clone().expect("kept");
    assert_eq!(state.gaps.len(), 1);
    let gap = &state.gaps[0];
    assert_eq!(
        (gap.from, gap.through, gap.reason.as_str()),
        (1, Some(2), RETENTION)
    );
    assert_eq!(gap.origin, world.o.host.identity.host_id());
    assert!(world.served.lock().expect("lock").asked.is_empty());
    // Found again on the next pass, kept once, and never removed.
    world.pass(&engine).await;
    assert_eq!(
        engine
            .state
            .lock()
            .expect("lock")
            .clone()
            .expect("kept")
            .gaps
            .len(),
        1
    );

    // A sequence the coordinator answers `gone`.
    let world = world_of("import-gone").await;
    world.served.lock().expect("lock").refused = vec![(2, permguard_core::codes::stream::GONE)];
    let engine = Arc::new(Engine::default());
    assert_eq!(world.pass(&engine).await, 1);
    let gaps = engine
        .state
        .lock()
        .expect("lock")
        .clone()
        .expect("kept")
        .gaps;
    assert_eq!((gaps[0].from, gaps[0].reason.as_str()), (2, RETENTION));
    // The run is not asked past its gap again.
    world.pass(&engine).await;
    assert_eq!(world.served.lock().expect("lock").asked, vec![1, 2]);

    // A batch that does not verify, and one that forks.
    for (answer, reason) in [
        (Imported::Unverifiable, UNVERIFIABLE),
        (Imported::Fork { run: RUN, at: 2 }, FORK),
        // Another run of the origin forked: this one closes where it was asked.
        (
            Imported::Fork {
                run: [9; 16],
                at: 7,
            },
            FORK,
        ),
    ] {
        let world = world_of(&format!("import-{reason}")).await;
        let engine = Arc::new(Engine::default());
        engine.answers.lock().expect("lock").push((2, answer));
        assert_eq!(world.pass(&engine).await, 1);
        let gaps = engine
            .state
            .lock()
            .expect("lock")
            .clone()
            .expect("kept")
            .gaps;
        assert_eq!((gaps[0].from, gaps[0].reason.as_str()), (2, reason));
        assert_eq!(*engine.held.lock().expect("lock"), 1, "no advance past it");
    }

    // A refusal that is not retention is asked again on the next pass, no gap.
    let world = world_of("import-deferred").await;
    world.served.lock().expect("lock").refused =
        vec![(2, permguard_core::codes::common::UNAVAILABLE)];
    let engine = Arc::new(Engine::default());
    assert_eq!(world.pass(&engine).await, 1);
    assert!(
        engine
            .state
            .lock()
            .expect("lock")
            .clone()
            .expect("kept")
            .gaps
            .is_empty()
    );
    world.served.lock().expect("lock").refused.clear();
    assert_eq!(world.pass(&engine).await, 2);
}

#[tokio::test]
async fn a_checkpoint_for_another_session_or_an_unverifiable_origin_imports_nothing_of_it() {
    // A checkpoint bound to another channel: the whole answer is refused.
    let world = world_of("import-channel").await;
    world.served.lock().expect("lock").other_channel = true;
    let engine = Arc::new(Engine::default());
    assert_eq!(world.pass(&engine).await, 0);
    assert!(engine.state.lock().expect("lock").is_none(), "nothing kept");
    assert!(world.served.lock().expect("lock").asked.is_empty());

    // An origin whose manifest is not one the coordinator signed is left out.
    let world = world_of("import-forged").await;
    world.served.lock().expect("lock").origins[0].manifest = b"not a manifest".to_vec();
    let engine = Arc::new(Engine::default());
    assert_eq!(world.pass(&engine).await, 0);
    assert!(
        engine.state.lock().expect("lock").is_some(),
        "the checkpoint verified"
    );
    assert!(world.served.lock().expect("lock").asked.is_empty());

    // The member's own stream, named among the origins, is never asked for.
    let world = world_of("import-own").await;
    {
        let mut served = world.served.lock().expect("lock");
        let own = Origin {
            host_id: world.m.host.identity.host_id(),
            membership_id: world.import_id,
            manifest: Vec::new(),
        };
        served.origins.push(own);
        served.origins.sort_by_key(|origin| origin.host_id);
    }
    let engine = Arc::new(Engine::default());
    assert_eq!(world.pass(&engine).await, 3, "the other origin only");
    assert!(
        engine
            .ingested
            .lock()
            .expect("lock")
            .iter()
            .all(|held| held.2 == world.o.host.identity.host_id())
    );
}

#[tokio::test]
async fn the_checkpoints_keys_verify_the_batches_not_the_manifests_alone() {
    // A key the origin rotated away from, signed into the checkpoint beside the current one.
    let world = world_of("import-retired").await;
    world
        .served
        .lock()
        .expect("lock")
        .keys
        .insert(0, vec![0xAA; 32]);
    let engine = Arc::new(Engine::default());
    assert_eq!(world.pass(&engine).await, 3);
    assert!(
        engine
            .ingested
            .lock()
            .expect("lock")
            .iter()
            .all(|held| held.3 == 2),
        "every key the checkpoint names"
    );
}

/// What a test changes in what the coordinator answers.
type Tamper = Box<dyn Fn(&mut Served)>;

#[tokio::test]
async fn an_answer_the_checkpoint_does_not_sign_is_refused_whole() {
    let other_host = Host::new("import-not-signed").identity.host_id();
    let cases: Vec<(&str, Tamper)> = vec![
        (
            "coordinator",
            Box::new(|served| served.coordinator = Some(HostId::from_bytes([0xC1; 16]))),
        ),
        (
            "ledger",
            Box::new(|served| {
                served.resource =
                    Some("plane/data/tenant/platform/profile/native/zone/z1/ledger/l2".to_owned())
            }),
        ),
        (
            "unsigned",
            Box::new(move |served| {
                served.unsigned = Some(Origin {
                    host_id: other_host,
                    membership_id: [3; 16],
                    manifest: Vec::new(),
                });
            }),
        ),
        (
            "swapped",
            Box::new(|served| served.swapped = Some([0x51; 16])),
        ),
        ("dropped", Box::new(|served| served.dropped = true)),
    ];
    for (tag, tamper) in cases {
        let world = world_of(&format!("import-{tag}")).await;
        tamper(&mut world.served.lock().expect("lock"));
        let engine = Arc::new(Engine::default());
        assert_eq!(world.pass(&engine).await, 0, "{tag}");
        assert!(
            engine.state.lock().expect("lock").is_none(),
            "{tag}: nothing kept"
        );
        assert!(world.served.lock().expect("lock").asked.is_empty(), "{tag}");
    }
}

#[tokio::test]
async fn an_origin_whose_manifest_is_not_its_own_shipping_one_is_left_out() {
    // The manifest of another membership, or of another Host, or one shipping no events.
    let world = world_of("import-not-its-own").await;
    let decisions_host = Side::new("import-decisions-o", false);
    let decisions_id = active_with(
        &world.c,
        &decisions_host,
        task(DECISIONS_SHIP.task_type, "decisions"),
        &[],
        &[],
    )
    .await;
    let (_, decisions_manifest, _) = world
        .c
        .host
        .store
        .membership(&decisions_id)
        .expect("held")
        .manifest
        .expect("approved");
    let origin = world.served.lock().expect("lock").origins[0].clone();
    let variants = vec![
        Origin {
            membership_id: [0x52; 16],
            ..origin.clone()
        },
        Origin {
            host_id: decisions_host.host.identity.host_id(),
            ..origin.clone()
        },
        Origin {
            host_id: decisions_host.host.identity.host_id(),
            membership_id: decisions_id,
            manifest: decisions_manifest,
        },
    ];
    for variant in variants {
        world.served.lock().expect("lock").origins = vec![variant];
        let engine = Arc::new(Engine::default());
        assert_eq!(world.pass(&engine).await, 0);
        assert!(
            engine.state.lock().expect("lock").is_some(),
            "the checkpoint verified"
        );
        assert!(engine.ingested.lock().expect("lock").is_empty());
    }
}

#[tokio::test]
async fn a_pass_is_bounded_and_an_answer_behind_the_ask_stops_the_run() {
    let world = world_of("import-budget").await;
    world.served.lock().expect("lock").runs[0].acked = MAX_BATCHES_PER_PASS as u64 + 10;
    let engine = Arc::new(Engine::default());
    assert_eq!(world.pass(&engine).await, MAX_BATCHES_PER_PASS);
    assert_eq!(world.pass(&engine).await, 10, "the rest on the next pass");

    // The consumer holds less than what was asked for: nothing more of the run this pass.
    let world = world_of("import-behind").await;
    let engine = Arc::new(Engine::default());
    engine
        .answers
        .lock()
        .expect("lock")
        .push((2, Imported::OutOfOrder { acked: 0 }));
    assert_eq!(world.pass(&engine).await, 1);
    assert_eq!(world.served.lock().expect("lock").asked, vec![1, 2]);
}

/// BUG-0404: a checkpoint is kept once the runs it names are held through it. A pass that stops
/// short keeps the one before, and the batches a pass ingests are read under the one before.
#[tokio::test]
async fn a_checkpoint_is_kept_once_the_runs_it_names_are_held_through_it() {
    let world = world_of("import-adopt").await;
    let engine = Arc::new(Engine::default());
    let acked = |checkpoint: &[u8]| {
        let sign1 = permguard_objects::cose::Sign1::decode(checkpoint).expect("COSE");
        Checkpoint::decode(sign1.payload_unverified())
            .expect("a checkpoint")
            .origins[0]
            .runs[0]
            .acked
    };
    assert_eq!(world.pass(&engine).await, 3);
    let first = engine.state.lock().expect("lock").clone().expect("kept");
    assert_eq!(acked(&first.checkpoint), 3);

    // The coordinator holds the run through 5, and the batch of 4 is answered behind the ask.
    world.served.lock().expect("lock").runs[0].acked = 5;
    engine
        .answers
        .lock()
        .expect("lock")
        .push((4, Imported::OutOfOrder { acked: 3 }));
    engine.seen.lock().expect("lock").clear();
    assert_eq!(world.pass(&engine).await, 0);
    let stopped = engine.state.lock().expect("lock").clone().expect("kept");
    assert_eq!(
        stopped.checkpoint, first.checkpoint,
        "the history held through 3: the checkpoint naming 3 stands"
    );
    assert_eq!(stopped.verified_at, first.verified_at);

    engine.answers.lock().expect("lock").clear();
    engine.seen.lock().expect("lock").clear();
    assert_eq!(world.pass(&engine).await, 2);
    let seen = engine.seen.lock().expect("lock").clone();
    assert_eq!(seen.len(), 2);
    assert!(
        seen.iter()
            .all(|held| held.as_deref().map(acked) == Some(3)),
        "the batches were ingested under the checkpoint naming 3"
    );
    let caught_up = engine.state.lock().expect("lock").clone().expect("kept");
    assert_eq!(acked(&caught_up.checkpoint), 5, "held through 5: kept");
    assert!(caught_up.verified_at >= first.verified_at);

    // A run a gap holds back withholds nothing more: the gap is said on its own.
    {
        let mut served = world.served.lock().expect("lock");
        served.runs[0].acked = 8;
        served.refused = vec![(6, permguard_core::codes::stream::GONE)];
    }
    assert_eq!(world.pass(&engine).await, 0);
    let gapped = engine.state.lock().expect("lock").clone().expect("kept");
    assert_eq!(gapped.gaps.len(), 1, "{:?}", gapped.gaps);
    assert_eq!(acked(&gapped.checkpoint), 8, "the run held back by its gap");
}

#[tokio::test]
async fn a_ledger_two_memberships_import_or_full_of_gaps_is_not_imported() {
    let world = world_of("import-twice").await;
    // Two memberships of one coordinator importing one ledger, as a build before the `control`
    // rule held them (iteration 05).
    world.m.host.store.join_as_before_the_rule();
    active_with(
        &world.c,
        &world.m,
        task(EVENTS_IMPORT.task_type, "import"),
        &[],
        &[],
    )
    .await;
    let engine = Arc::new(Engine::default());
    assert_eq!(world.pass(&engine).await, 0);
    assert_eq!(
        world.served.lock().expect("lock").checkpoints,
        0,
        "nothing asked"
    );

    let world = world_of("import-full").await;
    let engine = Arc::new(Engine::default());
    *engine.state.lock().expect("lock") = Some(State {
        membership_id: world.import_id,
        revision: [0; 32],
        checkpoint: Vec::new(),
        verified_at: 1,
        gaps: (1..=MAX_GAPS as u64)
            .map(|from| Gap {
                origin: HostId::from_bytes([1; 16]),
                run: [1; 16],
                from,
                through: None,
                reason: RETENTION.to_owned(),
                detected_at: 1,
                revision: [0; 32],
                accepted_at: None,
                accepted_by: None,
            })
            .collect(),
    });
    assert_eq!(world.pass(&engine).await, 0);
    assert_eq!(
        world.served.lock().expect("lock").checkpoints,
        0,
        "nothing asked"
    );
}

#[tokio::test]
async fn a_suspended_or_expired_origin_manifest_is_left_out_and_each_pass_refreshes_the_check() {
    use crate::operations::mutation::Applying;

    let world = world_of("import-suspended").await;
    let origin = world.served.lock().expect("lock").origins[0].clone();
    let now = permguard_core::time::unix_now();
    for (status, expired, op) in [(Status::Suspended, false, 91), (Status::Active, true, 92)] {
        let mut next = world
            .c
            .host
            .store
            .check_successor(
                &world.c.host.coordinator(),
                &origin.membership_id,
                status,
                None,
                now,
            )
            .expect("a successor");
        if expired {
            next.not_after = now - 1;
        }
        let (envelope, _) = world
            .c
            .host
            .store
            .transition(
                &Applying::for_tests(op),
                &world.c.host.coordinator(),
                &next,
                now,
            )
            .expect("issued");
        world.served.lock().expect("lock").origins[0].manifest = envelope;
        let engine = Arc::new(Engine::default());
        assert_eq!(world.pass(&engine).await, 0, "{status:?} expired={expired}");
        assert!(engine.ingested.lock().expect("lock").is_empty());
        if status == Status::Suspended {
            let resumed = world
                .c
                .host
                .store
                .check_successor(
                    &world.c.host.coordinator(),
                    &origin.membership_id,
                    Status::Active,
                    None,
                    now,
                )
                .expect("a successor");
            world
                .c
                .host
                .store
                .transition(
                    &Applying::for_tests(93),
                    &world.c.host.coordinator(),
                    &resumed,
                    now,
                )
                .expect("resumed");
        }
    }

    // The checkpoint verified on every pass is the one freshness counts from.
    let world = world_of("import-refreshed").await;
    let engine = Arc::new(Engine::default());
    *engine.state.lock().expect("lock") = Some(State {
        membership_id: world.import_id,
        revision: [0; 32],
        checkpoint: Vec::new(),
        verified_at: 1,
        gaps: Vec::new(),
    });
    world.pass(&engine).await;
    let state = engine.state.lock().expect("lock").clone().expect("kept");
    assert!(
        state.verified_at > 1,
        "the instant of this pass's verification"
    );
    assert!(!state.checkpoint.is_empty());
}
