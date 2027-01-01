// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! F-10 (WP-5.2): a hundred crashes under load. The test binary runs itself as the child: an
//! ignored test opens the Host on the directory the parent names, on a manual clock whose
//! `data.attest` ring rotates every half minute, then appends to a stream fenced by a membership,
//! seals, cuts over to each new key as a coordinator would, and rolls over, writing each
//! acknowledged record to a file after its receipt, until it aborts at the
//! storage library's crash point and pass the parent chose (`PERMGUARD_CRASH_AT`,
//! `PERMGUARD_CRASH_HIT`) with a fixed seed among the immutable publish's, the view's and the
//! journal's. The parent reopens the Host, seals what is left, and requires every batch to verify
//! under the span naming its key, every run's chain to run from genesis without a gap or a fork,
//! and every acknowledged record to be sealed at the run and sequence its receipt named. The next
//! child starts on the same directory, so every round recovers what the one before left.
//!
//! A hundred rounds by default; `PERMGUARD_CRASH_ROUNDS` changes it. Built with the
//! `crash-points` feature only.
//!
//! Beside it, a carry of several runs is stopped at each of its writes, one after the other, and so
//! is the end of a membership whose open run its coordinator holds whole.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use permguard_core::encoding::hex;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use permguard_host::keys::ring::Policy;
use permguard_host::time::{ManualClock, ManualMonotonic, TimeGuard};
use permguard_stream::engine::{Fence, Producer, Sealing};

use support::{Host, every_batch, ledger, unhex};

const CHILD_DIRECTORY: &str = "PERMGUARD_STREAM_CRASH_DIRECTORY";
/// The wall time, in seconds, the child's manual clock starts at.
const CHILD_CLOCK: &str = "PERMGUARD_STREAM_CRASH_CLOCK";
/// Simulated seconds a child's clock moves for each record.
const RECORD_SECONDS: i64 = 3;
/// The membership fencing the stream.
const MEMBERSHIP: [u8; 16] = [0x5e; 16];
const ACKS: &str = "acks.txt";
const DEFAULT_ROUNDS: u32 = 100;

fn rounds() -> u32 {
    std::env::var("PERMGUARD_CRASH_ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(DEFAULT_ROUNDS)
}

fn policy() -> Policy {
    Policy {
        publish_ahead: Duration::from_secs(10),
        rotate_every: Duration::from_secs(30),
        retain: Duration::from_secs(100_000_000),
    }
}

fn fence() -> Fence {
    Fence {
        membership_id: MEMBERSHIP,
        task_id: "decisions".to_owned(),
        epoch: 1,
    }
}

/// The Host on `root`, its clock a manual one at `at`: answers the hands that move it.
fn open(root: &Path, at: i64) -> (Host, Arc<ManualClock>, Arc<ManualMonotonic>) {
    let wall = Arc::new(ManualClock::at(at));
    let mono = Arc::new(ManualMonotonic::default());
    let time = Arc::new(TimeGuard::new(
        wall.clone(),
        mono.clone(),
        Duration::from_secs(30),
    ));
    (Host::open(&root.join("volume"), time, policy()), wall, mono)
}

/// Seals `ledger(1)` once.
fn seal_once(producer: &Producer<support::Text>) -> Sealing {
    producer.seal(&ledger(1), 5).expect("sealed")
}

/// The crash points the seal, the views and the journal pass through.
const POINTS: &[&str] = &[
    "immutable.temp_created",
    "immutable.temp_written",
    "immutable.temp_flushed",
    "immutable.linked",
    "immutable.temp_removed",
    "immutable.parent_flushed",
    "view.temp_written",
    "view.temp_flushed",
    "view.renamed",
    "view.parent_flushed",
    "journal.frame_written",
    "journal.frame_flushed",
];

/// The most passes before the abort: every chosen pass is reached within the child's load.
const MAX_HIT: u64 = 16;

/// A fixed-seed xorshift: the same hundred crashes in every run.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Runs the child told to abort at the `hit`-th pass through `point`; answers whether it died of
/// that abort, a panic or an exit not being one.
fn crash(root: &Path, at: i64, point: &str, hit: u64) -> bool {
    aborted(child(
        "child_appends_and_seals_until_it_crashes",
        root,
        at,
        point,
        hit,
    ))
}

/// Runs the ignored test `named`, told to abort at the `hit`-th pass through `point`.
fn child(named: &str, root: &Path, at: i64, point: &str, hit: u64) -> std::process::ExitStatus {
    Command::new(std::env::current_exe().expect("the test binary is known"))
        .args(["--ignored", "--exact", named, "--nocapture"])
        .env(CHILD_DIRECTORY, root)
        .env(CHILD_CLOCK, at.to_string())
        .env(permguard_host_core::storage::crash::CRASH_AT, point)
        .env(
            permguard_host_core::storage::crash::CRASH_HIT,
            hit.to_string(),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("the child runs")
}

#[cfg(unix)]
fn aborted(status: std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt as _;
    status.signal() == Some(6)
}

#[cfg(not(unix))]
fn aborted(status: std::process::ExitStatus) -> bool {
    matches!(status.code(), Some(3) | Some(-1_073_740_791))
}

/// The records the children acknowledged: `(run, seq) → text`, from every whole line.
fn acknowledged(root: &Path) -> BTreeMap<([u8; 16], u64), Vec<u8>> {
    let text = std::fs::read_to_string(root.join(ACKS)).unwrap_or_default();
    let whole = text.rfind('\n').map_or("", |end| &text[..end]);
    whole
        .lines()
        .map(|line| {
            let mut parts = line.splitn(3, ' ');
            let run = unhex(parts.next().expect("a run"));
            let seq = parts.next().expect("a seq").parse().expect("a number");
            let text = parts.next().expect("a record").as_bytes().to_vec();
            ((run, seq), text)
        })
        .collect()
}

#[test]
fn a_hundred_crashes_under_load_leave_no_fork_gap_or_unverifiable_span() {
    let root: PathBuf = support::scratch("crash");
    let mut sealed_before = 0;
    let mut seed = Seeded(0x5eed_0502_f10a_b0cd);
    // The clock moves on from round to round as far as the child's moved it, so the rings never
    // have a long absence to catch up with.
    let mut clock = i64::try_from(permguard_core::time::unix_now()).expect("in range");
    let mut kids = std::collections::BTreeSet::new();
    for round in 0..rounds() {
        let point = POINTS[(seed.next() % POINTS.len() as u64) as usize];
        let hit = 1 + seed.next() % MAX_HIT;
        let past = acknowledged(&root).len();
        assert!(
            crash(&root, clock, point, hit),
            "round {round}: the child did not abort at pass {hit} of {point}"
        );
        let moved = acknowledged(&root).len() - past + 2;
        clock += RECORD_SECONDS * i64::try_from(moved).expect("in range");
        let (host, ..) = open(&root, clock);
        clock += RECORD_SECONDS;
        let producer = host.sealer();
        // What the death left is sealed now, never refused.
        while let Sealing::Sealed { .. } = seal_once(&producer) {}
        let spans = producer.spans(&ledger(1)).expect("spans");
        // Every batch verifies under the span naming its key alone.
        let batches = every_batch(&host.producer_dir(&ledger(1)), &spans);
        kids.extend(batches.iter().map(|batch| batch.kid.clone()));
        let mut sealed = BTreeMap::new();
        for batch in &batches {
            for (offset, record) in batch.records.iter().enumerate() {
                let seq = batch.envelope.first_seq + offset as u64;
                assert!(
                    sealed.insert((batch.run, seq), record.clone()).is_none(),
                    "round {round}: {}:{seq} sealed twice",
                    hex(&batch.run)
                );
            }
        }
        for (at, text) in acknowledged(&root) {
            assert_eq!(
                sealed.get(&at),
                Some(&text),
                "round {round}: the acknowledged {}:{} is not sealed as it was",
                hex(&at.0),
                at.1
            );
        }
        assert!(
            sealed.len() >= sealed_before,
            "round {round}: sealed records went missing"
        );
        sealed_before = sealed.len();
        // A child that died opening the Host left no run; one that wrote any left STATE sealed.
        if let Some(state) = producer.state(&ledger(1)).expect("state") {
            assert_eq!(
                state.signed_seq, state.durable_seq,
                "round {round}: STATE follows the files"
            );
        }
    }
    assert!(sealed_before > 0);
    assert!(
        kids.len() > 10,
        "{} keys signed: the ring rotated",
        kids.len()
    );
}

/// The membership whose coordinator never took what it was shipped, and the one after it.
const ENDED: [u8; 16] = [0x06; 16];
/// The writes a carry makes: the views it keeps its place in, and the journal it appends to.
const CARRY_POINTS: &[&str] = &[
    "view.temp_flushed",
    "view.renamed",
    "journal.frame_written",
    "journal.frame_flushed",
];

/// A ship task of `membership_id` at `epoch`, covering `selector`.
fn shipping<'a>(
    membership_id: [u8; 16],
    epoch: u64,
    selector: &'a permguard_core::authz::Selector,
) -> permguard_host::composition::Subscribed<'a> {
    permguard_host::composition::Subscribed {
        membership_id,
        task_type: permguard_host::membership::record::TaskType::DECISIONS_SHIP,
        task_id: "decisions",
        required: true,
        epoch,
        selector,
        coordinator_boot_id: None,
    }
}

/// A producer whose Plane carries a record as it is.
fn carrying(host: &Host) -> Producer<support::Text> {
    use permguard_host::composition::StreamAppender as _;
    let producer = host.sealer();
    producer.carry_with(Arc::new(|bytes: &[u8], _, _| Ok(bytes.to_vec())));
    producer
}

/// The membership of two stuck runs ended, and the next one takes the stream: what the child does,
/// and the parent again after it.
fn take_over(producer: &Producer<support::Text>) {
    use permguard_host::composition::StreamShipping as _;
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    producer.retain(&ENDED, &[]).expect("retained");
    producer
        .due(&shipping(MEMBERSHIP, 1, &covering))
        .expect("due");
}

/// Two runs stuck under one membership, one for each of its epochs, then carried into the next
/// one's: wherever the process dies, the restart carries every record of both, in order. The record
/// being carried when it died may be there twice, its place in the first run named by both.
#[test]
fn a_carry_of_two_stuck_runs_goes_on_wherever_it_stopped() {
    use permguard_host::composition::StreamShipping as _;
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let clock = i64::try_from(permguard_core::time::unix_now()).expect("in range");
    let expected: Vec<&[u8]> = vec![b"one-1", b"one-2", b"two-1", b"two-2"];
    let mut stopped = 0;
    for point in CARRY_POINTS {
        for hit in 1.. {
            let root = support::scratch("carry-crash");
            let stuck: Vec<[u8; 16]> = {
                let (host, ..) = open(&root, clock);
                let producer = host.sealer();
                [(1, ["one-1", "one-2"]), (2, ["two-1", "two-2"])]
                    .into_iter()
                    .map(|(epoch, records)| {
                        producer
                            .due(&shipping(ENDED, epoch, &covering))
                            .expect("due");
                        let taken: Vec<[u8; 16]> = records
                            .into_iter()
                            .map(|record| {
                                producer
                                    .append(&ledger(1), &record.to_owned())
                                    .expect("appended")
                                    .run_id
                            })
                            .collect();
                        taken[0]
                    })
                    .collect()
            };
            assert_ne!(stuck[0], stuck[1]);
            let status = child("child_carries_two_stuck_runs", &root, clock, point, hit);
            let died = aborted(status);
            assert!(died || status.success(), "{point} {hit}: {status}");

            let (host, ..) = open(&root, clock);
            let producer = carrying(&host);
            take_over(&producer);
            let mut carried: Vec<Vec<u8>> = producer
                .produced_runs(&ledger(1))
                .expect("read")
                .into_iter()
                .filter(|run| !stuck.contains(&run.run) && run.last_seq > 0)
                .flat_map(|run| {
                    producer
                        .produced_records(&ledger(1), &run.run, 1, 10)
                        .expect("read")
                        .records
                })
                .map(|(_, bytes)| bytes)
                .collect();
            let taken = carried.len();
            carried.dedup();
            assert_eq!(carried, expected, "{point} {hit}");
            assert!(
                taken - carried.len() <= usize::from(died),
                "{point} {hit}: {taken} records"
            );
            assert!(producer.refused().expect("read").is_empty());
            let _ = std::fs::remove_dir_all(&root);
            if !died {
                break;
            }
            stopped += 1;
        }
    }
    assert!(stopped > 20, "{stopped} deaths");
}

/// The child: ends the membership of the two stuck runs and lets the next one take the stream.
#[test]
#[ignore = "started by its parent, with a crash point"]
fn child_carries_two_stuck_runs() {
    let root =
        PathBuf::from(std::env::var(CHILD_DIRECTORY).expect("the parent names the directory"));
    let at: i64 = std::env::var(CHILD_CLOCK)
        .expect("the parent names the clock")
        .parse()
        .expect("seconds");
    let (host, ..) = open(&root, at);
    take_over(&carrying(&host));
}

/// What the local task was done with, and a collection deleted, before the first membership came:
/// wherever the process dies in the carry of what is left of that run, whether a record is left or
/// none, every restart after it says how many its coordinator is not sent, and the run is never
/// named as held by one.
#[test]
fn what_was_deleted_before_a_membership_is_said_wherever_its_carry_stopped() {
    use permguard_host::composition::StreamShipping as _;
    use permguard_host::membership::local::{LOCAL_MEMBERSHIP, LOCAL_TASK};
    use permguard_stream::engine::ingest::{Answer, Outcome};
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let clock = i64::try_from(permguard_core::time::unix_now()).expect("in range");
    let resource = ledger(1).to_string();
    let local = permguard_host::composition::Subscribed {
        task_id: LOCAL_TASK,
        ..shipping(LOCAL_MEMBERSHIP, 1, &covering)
    };
    let mut stopped = 0;
    for left in [0, 1] {
        for point in CARRY_POINTS {
            for hit in 1.. {
                let root = support::scratch("carry-collected-crash");
                let run = {
                    let (host, ..) = open(&root, clock);
                    let producer = host.sealer();
                    producer.due(&local).expect("due");
                    let append = |record: String| {
                        producer
                            .append(&ledger(1), &record)
                            .expect("appended")
                            .run_id
                    };
                    let run = (0..3)
                        .map(|at| append(format!("gone-{at}")))
                        .fold([0; 16], |_, run| run);
                    producer.due(&local).expect("due");
                    let shipment = producer
                        .next(&local, &resource, 448 * 1024, u64::MAX)
                        .expect("next")
                        .expect("a batch");
                    let whole = Answer::of(Outcome::Ok, 3).encode().expect("encodes");
                    producer
                        .answered(&local, &resource, &shipment, &whole)
                        .expect("answered");
                    let passed = permguard_host::streams::Pass::run(&producer, 0, &|_| Ok(()))
                        .expect("a pass")
                        .expect("no other pass");
                    assert!(passed.iter().any(|stream| stream.batches > 0));
                    for at in 0..left {
                        append(format!("kept-{at}"));
                    }
                    run
                };
                let status = child("child_carries_two_stuck_runs", &root, clock, point, hit);
                let died = aborted(status);
                assert!(died || status.success(), "{point} {hit}: {status}");

                let what = format!("{left} left, {point} {hit}");
                for restart in 0..2 {
                    let (host, ..) = open(&root, clock);
                    let producer = carrying(&host);
                    take_over(&producer);
                    let said: Vec<String> = producer
                        .refused()
                        .expect("read")
                        .into_iter()
                        .map(|refused| refused.state)
                        .collect();
                    assert_eq!(said.len(), 1, "{what}, restart {restart}: {said:?}");
                    assert!(
                        said[0].starts_with(&format!("3 record(s) of run {} ", hex(&run)))
                            && said[0].contains("acknowledged_retention"),
                        "{what}, restart {restart}: {said:?}"
                    );
                    assert!(
                        !host.producer_dir(&ledger(1)).join("ACKNOWLEDGED").exists(),
                        "{what}: nobody has it whole"
                    );
                }
                let _ = std::fs::remove_dir_all(&root);
                if !died {
                    break;
                }
                stopped += 1;
            }
        }
    }
    assert!(stopped > 20, "{stopped} deaths");
}

/// The records the child appends once the membership ended.
const LATE: [&str; 2] = ["late-1", "late-2"];

/// The open run of a membership that ended with nothing its coordinator lacks, acknowledged whole
/// or still empty, then appended to, or not, before the next membership fences a run: wherever the
/// process dies, what was appended is carried, in order, nothing acknowledged before is, and
/// nothing is left waiting. A run nothing was appended to is never named carried.
#[test]
fn a_run_with_nothing_to_carry_when_its_membership_ended_is_judged_when_it_is_carried() {
    use permguard_host::composition::StreamShipping as _;
    use permguard_stream::engine::ingest::{Answer, Outcome};
    let covering = permguard_core::authz::Selector::exactly(ledger(1));
    let clock = i64::try_from(permguard_core::time::unix_now()).expect("in range");
    let resource = ledger(1).to_string();
    let mut stopped = 0;
    for (shipped, late) in [(true, true), (false, true), (true, false)] {
        for point in CARRY_POINTS {
            for hit in 1.. {
                let root = support::scratch("carry-late-crash");
                let held = {
                    let (host, ..) = open(&root, clock);
                    let producer = host.sealer();
                    let old = shipping(ENDED, 1, &covering);
                    let held = producer
                        .open_run(
                            &ledger(1),
                            Some(Fence {
                                membership_id: ENDED,
                                ..fence()
                            }),
                        )
                        .expect("opened")
                        .run_id;
                    producer.due(&old).expect("due");
                    if shipped {
                        producer
                            .append(&ledger(1), &"shipped".to_owned())
                            .expect("appended");
                        producer.due(&old).expect("due");
                        let shipment = producer
                            .next(&old, &resource, 448 * 1024, u64::MAX)
                            .expect("next")
                            .expect("a batch");
                        let whole = Answer::of(Outcome::Ok, 1).encode().expect("encodes");
                        producer
                            .answered(&old, &resource, &shipment, &whole)
                            .expect("answered");
                    }
                    held
                };
                let named = if late {
                    "child_appends_after_its_membership_ended"
                } else {
                    "child_carries_two_stuck_runs"
                };
                let status = child(named, &root, clock, point, hit);
                let died = aborted(status);
                assert!(died || status.success(), "{point} {hit}: {status}");

                let (host, ..) = open(&root, clock);
                let producer = carrying(&host);
                take_over(&producer);
                let runs = producer.produced_runs(&ledger(1)).expect("read");
                let records = |run: &[u8; 16]| -> Vec<Vec<u8>> {
                    producer
                        .produced_records(&ledger(1), run, 1, 10)
                        .expect("read")
                        .records
                        .into_iter()
                        .map(|(_, bytes)| bytes)
                        .collect()
                };
                let what = format!("shipped {shipped}, late {late}, {point} {hit}");
                let appended = records(&held).split_off(usize::from(shipped));
                let receipts = acknowledged(&root).len();
                assert!(
                    (receipts..=receipts + usize::from(died)).contains(&appended.len()),
                    "{what}: {receipts} receipts, {} records",
                    appended.len()
                );
                assert!(died || appended.len() == if late { LATE.len() } else { 0 });
                let mut carried: Vec<Vec<u8>> = runs
                    .iter()
                    .filter(|run| run.run != held && run.last_seq > 0)
                    .flat_map(|run| records(&run.run))
                    .collect();
                let taken = carried.len();
                carried.dedup();
                assert_eq!(carried, appended, "{what}");
                assert!(
                    taken - carried.len() <= usize::from(died),
                    "{what}: {taken} records"
                );
                assert!(producer.refused().expect("read").is_empty(), "{what}");
                let _ = std::fs::remove_dir_all(&root);
                if !died {
                    break;
                }
                stopped += 1;
            }
        }
    }
    assert!(stopped > 30, "{stopped} deaths");
}

/// The child: ends the membership, appends to the run it left open, then lets the next one take
/// the stream.
#[test]
#[ignore = "started by its parent, with a crash point"]
fn child_appends_after_its_membership_ended() {
    use permguard_host::composition::StreamShipping as _;
    let root =
        PathBuf::from(std::env::var(CHILD_DIRECTORY).expect("the parent names the directory"));
    let at: i64 = std::env::var(CHILD_CLOCK)
        .expect("the parent names the clock")
        .parse()
        .expect("seconds");
    let (host, ..) = open(&root, at);
    let producer = carrying(&host);
    producer.retain(&ENDED, &[]).expect("retained");
    let mut acks = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join(ACKS))
        .expect("the acknowledgements open");
    for record in LATE {
        let receipt = producer
            .append(&ledger(1), &record.to_owned())
            .expect("appended");
        acks.write_all(format!("{} {} {record}\n", hex(&receipt.run_id), receipt.seq).as_bytes())
            .expect("acknowledged");
    }
    take_over(&producer);
}

/// The child: appends, seals at every third sequence, cutting over to each new key, and rolls over
/// at the fortieth, until it
/// aborts at its crash point; a load that never reached it ends the child without an abort.
#[test]
#[ignore = "started by its parent, with a crash point"]
fn child_appends_and_seals_until_it_crashes() {
    let root =
        PathBuf::from(std::env::var(CHILD_DIRECTORY).expect("the parent names the directory"));
    let at: i64 = std::env::var(CHILD_CLOCK)
        .expect("the parent names the clock")
        .parse()
        .expect("seconds");
    let (host, wall, mono) = open(&root, at);
    let producer = host.sealer();
    producer
        .open_run(&ledger(1), Some(fence()))
        .expect("the run");
    let mut acks = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join(ACKS))
        .expect("the acknowledgements open");
    let pid = std::process::id();
    for n in 0..1000u64 {
        // Three seconds a record: the ring rotates every ten records or so.
        wall.jump(RECORD_SECONDS);
        mono.advance(Duration::from_secs(RECORD_SECONDS.unsigned_abs()));
        if n.is_multiple_of(3) {
            host.maintain();
        }
        let text = format!("{pid}-{n}");
        let receipt = producer.append(&ledger(1), &text).expect("appended");
        acks.write_all(format!("{} {} {text}\n", hex(&receipt.run_id), receipt.seq).as_bytes())
            .expect("acknowledged");
        if receipt.seq.is_multiple_of(3) {
            seal_once(&producer);
        }
        // By the run's sequence, not this child's count: a run rolls over whichever child reaches it.
        if receipt.seq.is_multiple_of(40) {
            producer
                .rollover(&ledger(1), Some(fence()))
                .expect("rolled over");
        }
    }
}
