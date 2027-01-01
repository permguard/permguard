// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use std::sync::atomic::{AtomicBool, Ordering};

use permguard_core::assurance::AssuranceProfile;

use super::*;
use crate::time::{ManualClock, ManualMonotonic};

const START: i64 = 1_800_000_000;

fn scratch(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-host-mutations-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn guard() -> (Arc<ManualClock>, Arc<TimeGuard>) {
    let wall = Arc::new(ManualClock::at(START));
    let time = Arc::new(TimeGuard::new(
        wall.clone(),
        Arc::new(ManualMonotonic::default()),
        Duration::from_secs(30),
    ));
    (wall, time)
}

/// One record as the test reads it: action, operation id, phase, target.
type Record = (String, [u8; 16], &'static str, Option<String>);

/// An audit trail that remembers every record, or refuses them all, or those of one phase.
#[derive(Default)]
struct Trail {
    records: Mutex<Vec<Record>>,
    refuse: AtomicBool,
    refuse_phase: Mutex<Option<&'static str>>,
}

impl Projection for Trail {
    fn registry(&self) -> &[crate::audit::ActionSchema] {
        crate::audit::REGISTRY
    }

    fn project(&self, event: &AuditEvent<'_>) -> Result<(), String> {
        let (id, phase) = event.operation().expect("every record names its operation");
        if self.refuse.load(Ordering::SeqCst)
            || *self.refuse_phase.lock().expect("lock") == Some(phase.as_str())
        {
            return Err("the trail is full".to_owned());
        }
        self.records.lock().expect("lock").push((
            event.action().to_owned(),
            *id,
            phase.as_str(),
            event.target().map(str::to_owned),
        ));
        Ok(())
    }
}

impl Trail {
    fn phases(&self) -> Vec<&'static str> {
        self.records
            .lock()
            .expect("lock")
            .iter()
            .map(|record| record.2)
            .collect()
    }
}

/// A domain that keeps what it applied in memory.
#[derive(Default)]
struct Ledger {
    applied: Mutex<BTreeMap<OperationId, Observed>>,
    /// Why the ledger cannot be read, while it cannot: what a store that does not answer says.
    unreadable: Mutex<Option<String>>,
}

impl Domain for Ledger {
    fn name(&self) -> &'static str {
        "ledger"
    }

    fn observe(
        &self,
        operation_id: &OperationId,
        _target: Option<&str>,
    ) -> Result<Option<Observed>, String> {
        if let Some(reason) = self.unreadable.lock().expect("lock").clone() {
            return Err(reason);
        }
        Ok(self
            .applied
            .lock()
            .expect("lock")
            .get(operation_id)
            .cloned())
    }
}

impl Ledger {
    fn apply(&self, applying: &Applying<'_>, target: &str) -> Applied<String> {
        let mut applied = self.applied.lock().expect("lock");
        let revision = applied.len() as u64 + 1;
        applied.insert(
            applying.operation_id(),
            Observed {
                revision,
                target: Some(target.to_owned()),
            },
        );
        Applied {
            revision,
            target: Some(target.to_owned()),
            value: format!("{target}@{revision}"),
        }
    }
}

fn begin(request_id: Option<&str>, digest: &str) -> Begin {
    Begin {
        domain: "ledger",
        operation: "ledger.write",
        action: "host.grant.issued",
        initiator: Initiator::named("alice".to_owned()),
        request: request_id.map(|request_id| RequestKey {
            request_id: request_id.to_owned(),
            digest: digest.to_owned(),
        }),
        target: None,
    }
}

fn open(volume: &Volume, trail: &Arc<Trail>, time: &Arc<TimeGuard>) -> Mutations {
    Mutations::open(
        volume,
        Arc::clone(trail) as Arc<dyn Projection>,
        Arc::clone(time),
    )
    .expect("the journal opens")
}

fn entries(volume: &Volume) -> Vec<Entry> {
    let dir = volume
        .host()
        .subdir(crate::audit::DIRECTORY, false)
        .and_then(|dir| dir.subdir(DIRECTORY, false))
        .expect("the directory");
    sequence::read(&dir, JOURNAL, MAX_ENTRY_BYTES)
        .expect("reads")
        .items
        .into_iter()
        .map(|item| Entry::from_value(item).expect("an entry"))
        .collect()
}

#[test]
fn an_operation_runs_every_step_under_one_operation_id() {
    let root = scratch("steps");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = open(&volume, &trail, &time);
    let ledger = Ledger::default();
    let outcome = engine
        .run(begin(Some("r1"), "d1"), |applying| {
            Ok::<_, Failure<String>>(ledger.apply(applying, "z1"))
        })
        .expect("applied");
    assert_eq!(outcome, Outcome::Applied("z1@1".to_owned()));
    let records = trail.records.lock().expect("lock").clone();
    assert_eq!(trail.phases(), vec!["intent", "applied"]);
    assert_eq!(records[0].1, records[1].1, "one operation id");
    assert_eq!(
        records[1].3.as_deref(),
        Some("z1"),
        "the outcome names the target"
    );
    let id = OperationId::from_bytes(records[0].1);
    assert!(
        ledger
            .observe(&id, None)
            .expect("the domain answers")
            .is_some(),
        "the domain carries it"
    );
    let journal = entries(&volume);
    assert!(matches!(
        &journal[..],
        [Entry::Intent(_), Entry::Commit(_), Entry::Projected { .. }]
    ));
    assert!(journal.iter().all(|entry| entry.operation_id() == Some(id)));
    assert_eq!(engine.pending(), 0);
    assert!(engine.open_intents().is_empty());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_retry_learns_the_answer_inside_the_window_and_another_request_is_refused() {
    let root = scratch("retry");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let trail = Arc::new(Trail::default());
    let ledger = Ledger::default();
    {
        let engine = open(&volume, &trail, &time);
        engine
            .run(begin(Some("r1"), "d1"), |applying| {
                Ok::<_, Failure<String>>(ledger.apply(applying, "z1"))
            })
            .expect("applied");
    }
    // Another process: the answer survives the restart and the snapshot it is folded into.
    let engine = open(&volume, &trail, &time);
    assert!(
        entries(&volume).is_empty(),
        "folded into the snapshot at open"
    );
    let again = engine
        .run(
            begin(Some("r1"), "d1"),
            |_| -> Result<Applied<String>, Failure<String>> {
                panic!("a retry never applies again")
            },
        )
        .expect("replayed");
    assert_eq!(again, Outcome::Replayed("z1@1".to_owned()));
    let reused = engine
        .run(
            begin(Some("r1"), "other"),
            |_| -> Result<Applied<String>, Failure<String>> { panic!("refused before it applies") },
        )
        .expect_err("another request under the same id");
    assert!(matches!(reused, MutationError::IdempotencyConflict(_)));
    assert_eq!(trail.phases().len(), 2, "a retry records nothing");
    // Past the window the id is free again.
    wall.jump(i64::try_from(WINDOW.as_secs()).expect("fits") + 1);
    let later = engine
        .run(begin(Some("r1"), "other"), |applying| {
            Ok::<_, Failure<String>>(ledger.apply(applying, "z2"))
        })
        .expect("a new operation");
    assert_eq!(later, Outcome::Applied("z2@2".to_owned()));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_request_id_in_flight_is_refused_to_a_second_arrival() {
    let root = scratch("in-flight");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = open(&volume, &trail, &time);
    let ledger = Ledger::default();
    let (entered, inside) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let (engine, ledger) = (&engine, &ledger);
        let first = scope.spawn(move || {
            engine.run(begin(Some("r1"), "d1"), |applying| {
                entered.send(()).expect("the test listens");
                wait.recv().expect("the test releases");
                Ok::<_, Failure<String>>(ledger.apply(applying, "z1"))
            })
        });
        inside.recv().expect("the first is applying");
        let second = engine.run(
            begin(Some("r1"), "d1"),
            |_| -> Result<Applied<String>, Failure<String>> {
                panic!("a second arrival never applies")
            },
        );
        // Retryable, under its own variant: never `RequestIdReused`, which means "another
        // change" (BUG-0169).
        assert!(matches!(second, Err(MutationError::InFlight(_))));
        release.send(()).expect("released");
        let first = first.join().expect("the first answers");
        assert_eq!(first.expect("applied"), Outcome::Applied("z1@1".to_owned()));
    });
    // Answered: the pair is free, and the retry learns the answer.
    assert_eq!(
        engine
            .run(
                begin(Some("r1"), "d1"),
                |_| -> Result<Applied<String>, Failure<String>> { panic!("replayed") }
            )
            .expect("replayed"),
        Outcome::Replayed("z1@1".to_owned())
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn recovery_leaves_an_operation_of_this_process_alone() {
    let root = scratch("recover-running");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = open(&volume, &trail, &time);
    let ledger = Ledger::default();
    let outcome = engine
        .run(begin(Some("r1"), "d1"), |applying| {
            // Between its intent and its commit, the domain not showing it yet.
            let recovered = engine.recover(&ledger).expect("recovers");
            assert_eq!(
                recovered,
                Recovered::default(),
                "nothing of a crash to resolve"
            );
            Ok::<_, Failure<String>>(ledger.apply(applying, "z1"))
        })
        .expect("applied");
    assert_eq!(outcome, Outcome::Applied("z1@1".to_owned()));
    assert_eq!(trail.phases(), vec!["intent", "applied"]);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_outcome_record_refused_keeps_the_commit_and_a_retry_learns_it_once_written() {
    let root = scratch("outcome");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let ledger = Ledger::default();
    {
        let engine = open(&volume, &trail, &time);
        *trail.refuse_phase.lock().expect("lock") = Some("applied");
        let unrecorded = engine
            .run(begin(Some("r1"), "d1"), |applying| {
                Ok::<_, Failure<String>>(ledger.apply(applying, "z1"))
            })
            .expect_err("its outcome record failed");
        assert!(matches!(unrecorded, MutationError::Unrecorded(_)));
        assert_eq!(engine.pending(), 1);
        assert!(matches!(
            engine.run(
                begin(Some("r2"), "d2"),
                |_| -> Result<Applied<String>, Failure<String>> {
                    panic!("refused while a record waits")
                }
            ),
            Err(MutationError::AuditUnavailable(_))
        ));
        assert!(matches!(
            engine.run(
                begin(Some("r1"), "d1"),
                |_| -> Result<Applied<String>, Failure<String>> {
                    panic!("a retry never applies again")
                }
            ),
            Err(MutationError::Unrecorded(_))
        ));
    }
    // Across a fold at the next open, the commit and its pending record survive.
    let engine = open(&volume, &trail, &time);
    assert_eq!(engine.pending(), 1, "still waiting after the fold");
    *trail.refuse_phase.lock().expect("lock") = None;
    let replayed = engine
        .run(
            begin(Some("r1"), "d1"),
            |_| -> Result<Applied<String>, Failure<String>> {
                panic!("a retry never applies again")
            },
        )
        .expect("the committed answer, its record written now");
    assert_eq!(replayed, Outcome::Replayed("z1@1".to_owned()));
    assert_eq!(engine.pending(), 0);
    assert_eq!(trail.phases(), vec!["intent", "applied"]);
    assert_eq!(
        ledger.applied.lock().expect("lock").len(),
        1,
        "applied once"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_commit_that_fails_stops_the_journal_and_the_next_start_reconciles() {
    let root = scratch("commit-fails");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let ledger = Ledger::default();
    let journal = volume
        .host()
        .path()
        .join(crate::audit::DIRECTORY)
        .join(DIRECTORY);
    {
        let engine = open(&volume, &trail, &time);
        let health = Health::new();
        engine.observe(health.clone());
        let mut failing = None;
        let unrecorded = engine
            .run(begin(Some("r1"), "d1"), |applying| {
                let applied = ledger.apply(applying, "z1");
                failing = Some(permguard_core::fault::inject(
                    &journal,
                    permguard_core::fault::Fault::WriteFails,
                ));
                Ok::<_, Failure<String>>(applied)
            })
            .expect_err("the commit was not written");
        assert!(matches!(unrecorded, MutationError::Unrecorded(_)));
        drop(failing);
        // The journal takes nothing until the next start, and never says "nothing applied" of
        // the operation it left open.
        assert!(matches!(
            engine.run(
                begin(Some("r1"), "d1"),
                |_| -> Result<Applied<String>, Failure<String>> { panic!("never applied again") }
            ),
            Err(MutationError::Unrecorded(_))
        ));
        assert!(matches!(
            engine.run(
                begin(Some("r2"), "d2"),
                |_| -> Result<Applied<String>, Failure<String>> {
                    panic!("nothing new while the journal is stopped")
                }
            ),
            Err(MutationError::Unavailable(_))
        ));
        assert!(engine.pending() > 0);
        assert!(
            health
                .lifecycle()
                .report(permguard_core::lifecycle::HOST)
                .degraded
                .iter()
                .any(|degraded| degraded.capability == CAPABILITY)
        );
    }
    let engine = open(&volume, &trail, &time);
    let recovered = engine.recover(&ledger).expect("recovers");
    assert_eq!(recovered.reconciled.len(), 1);
    let learned = engine
        .run(
            begin(Some("r1"), "d1"),
            |_| -> Result<Applied<String>, Failure<String>> { panic!("never applied again") },
        )
        .expect("the retry learns the durable result");
    assert!(matches!(learned, Outcome::Reconciled { revision: 1, .. }));
    assert_eq!(trail.phases(), vec!["intent", "reconciled"]);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_failed_journal_write_refuses_every_later_one_until_the_next_start() {
    let root = scratch("stopped");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let journal = volume
        .host()
        .path()
        .join(crate::audit::DIRECTORY)
        .join(DIRECTORY);
    let engine = open(&volume, &trail, &time);
    let entry = |byte: u8| {
        Entry::Intent(Intent {
            operation_id: OperationId::from_bytes([byte; 16]),
            at: 1,
            domain: "ledger".to_owned(),
            operation: "ledger.write".to_owned(),
            action: "host.grant.issued".to_owned(),
            initiator: Initiator::System("expiry".to_owned()),
            request: None,
            target: None,
        })
    };
    {
        let _failing =
            permguard_core::fault::inject(&journal, permguard_core::fault::Fault::WriteFails);
        engine.append(entry(1)).expect_err("the write fails");
    }
    // The file would take it now; the journal does not, since what the failure left is unknown.
    assert!(matches!(
        engine.append(entry(2)),
        Err(StorageError::Refused(_))
    ));
    drop(engine);
    let engine = open(&volume, &trail, &time);
    engine
        .append(entry(3))
        .expect("a new start takes writes again");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_uncertain_domain_write_leaves_the_intent_for_the_next_start() {
    let root = scratch("indeterminate");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let ledger = Ledger::default();
    {
        let engine = open(&volume, &trail, &time);
        let uncertain = engine
            .run(begin(Some("r1"), "d1"), |applying| {
                // The write reached the domain, and its flush failed.
                ledger.apply(applying, "z1");
                Err::<Applied<String>, _>(Failure::Indeterminate("a flush failed".to_owned()))
            })
            .expect_err("uncertain");
        assert!(matches!(uncertain, MutationError::Indeterminate(_)));
        assert_eq!(
            engine.open_intents().len(),
            1,
            "left open, never marked failed"
        );
        assert!(matches!(
            engine.run(
                begin(Some("r1"), "d1"),
                |_| -> Result<Applied<String>, Failure<String>> { panic!("never applied again") }
            ),
            Err(MutationError::Unrecorded(_))
        ));
    }
    let engine = open(&volume, &trail, &time);
    let recovered = engine.recover(&ledger).expect("recovers");
    assert_eq!(recovered.reconciled.len(), 1, "the domain shows it");
    assert_eq!(trail.phases(), vec!["intent", "reconciled"]);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn the_journal_folds_as_it_grows_and_keeps_what_a_retry_needs() {
    let root = scratch("fold");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let ledger = Ledger::default();
    let engine = open(&volume, &trail, &time).folding_after(4);
    for index in 0..5 {
        let request = format!("r{index}");
        engine
            .run(begin(Some(&request), "d"), |applying| {
                Ok::<_, Failure<String>>(ledger.apply(applying, &format!("z{index}")))
            })
            .expect("applied");
    }
    assert!(
        entries(&volume).len() < 15,
        "folded: three entries an operation, fewer left in the journal"
    );
    for index in 0..5 {
        let request = format!("r{index}");
        let answer = engine
            .run(
                begin(Some(&request), "d"),
                |_| -> Result<Applied<String>, Failure<String>> { panic!("replayed") },
            )
            .expect("replayed");
        assert_eq!(
            answer,
            Outcome::Replayed(format!("z{index}@{}", index + 1)),
            "the fold kept every answer inside the window"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_refused_operation_is_failed_recorded_and_a_retry_applies_anew() {
    let root = scratch("refused");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = open(&volume, &trail, &time);
    let ledger = Ledger::default();
    let refused = engine
        .run(
            begin(Some("r1"), "d1"),
            |_| -> Result<Applied<String>, Failure<String>> {
                Err(Failure::Refused("conflict".to_owned()))
            },
        )
        .expect_err("refused");
    assert!(matches!(refused, MutationError::Refused(reason) if reason == "conflict"));
    assert_eq!(trail.phases(), vec!["intent", "failed"]);
    assert!(matches!(entries(&volume)[1], Entry::Failed { .. }));
    let applied = engine
        .run(begin(Some("r1"), "d1"), |applying| {
            Ok::<_, Failure<String>>(ledger.apply(applying, "z1"))
        })
        .expect("applied anew");
    assert_eq!(applied, Outcome::Applied("z1@1".to_owned()));
    let records = trail.records.lock().expect("lock").clone();
    assert_ne!(records[0].1, records[2].1, "a new operation id");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn recovery_commits_what_the_domain_shows_and_fails_what_it_does_not() {
    let root = scratch("recovery");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let ledger = Ledger::default();
    let (shown, lost) = {
        let engine = open(&volume, &trail, &time);
        // Two intents a crash left open: the domain applied the first and not the second.
        let intent = |request_id: &str| Intent {
            operation_id: OperationId::mint().expect("random"),
            at: 1,
            domain: "ledger".to_owned(),
            operation: "ledger.write".to_owned(),
            action: "host.grant.issued".to_owned(),
            initiator: Initiator::named("alice".to_owned()),
            request: Some(RequestKey {
                request_id: request_id.to_owned(),
                digest: "d".to_owned(),
            }),
            target: None,
        };
        let (shown, lost) = (intent("r1"), intent("r2"));
        engine
            .append(Entry::Intent(shown.clone()))
            .expect("appended");
        engine
            .append(Entry::Intent(lost.clone()))
            .expect("appended");
        ledger.apply(
            &Applying {
                operation_id: shown.operation_id,
                unit: None,
                attempt: next_attempt(),
                ends: None,
                _engine: PhantomData,
            },
            "z1",
        );
        (shown.operation_id, lost.operation_id)
    };
    let engine = open(&volume, &trail, &time);
    assert_eq!(engine.open_intents().len(), 2, "visible until recovered");
    let recovered = engine.recover(&ledger).expect("recovers");
    assert_eq!(recovered.reconciled, vec![shown]);
    assert_eq!(recovered.failed, vec![lost]);
    assert!(engine.open_intents().is_empty());
    assert_eq!(engine.pending(), 0, "both outcomes recorded");
    let mut phases = trail.phases();
    phases.sort_unstable();
    assert_eq!(phases, vec!["failed", "reconciled"]);
    // A retry of the reconciled one learns its revision and target; of the failed one applies.
    let reconciled = engine
        .run(
            begin(Some("r1"), "d"),
            |_| -> Result<Applied<String>, Failure<String>> { panic!("never applied again") },
        )
        .expect("learned");
    assert_eq!(
        reconciled,
        Outcome::Reconciled {
            operation_id: shown,
            revision: 1,
            target: Some("z1".to_owned()),
        }
    );
    let fresh = engine
        .run(begin(Some("r2"), "d"), |applying| {
            Ok::<_, Failure<String>>(ledger.apply(applying, "z2"))
        })
        .expect("applied");
    assert_eq!(fresh, Outcome::Applied("z2@2".to_owned()));
    let _ = std::fs::remove_dir_all(root);
}

/// Decision E17: a domain that cannot read its state is not a domain that does not show the
/// operation. Recovery stops there: the operation stays open, nothing is recorded of it, and
/// once the domain reads again it is resolved as what it was, here applied.
#[test]
fn recovery_stops_when_the_domain_cannot_say_and_never_fails_what_it_applied() {
    let root = scratch("recovery-unreadable");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let ledger = Ledger::default();
    let applied = {
        let engine = open(&volume, &trail, &time);
        let intent = Intent {
            operation_id: OperationId::mint().expect("random"),
            at: 1,
            domain: "ledger".to_owned(),
            operation: "ledger.write".to_owned(),
            action: "host.grant.issued".to_owned(),
            initiator: Initiator::named("alice".to_owned()),
            request: Some(RequestKey {
                request_id: "r1".to_owned(),
                digest: "d".to_owned(),
            }),
            target: None,
        };
        engine
            .append(Entry::Intent(intent.clone()))
            .expect("appended");
        // The domain applied it, and the process died before the commit.
        ledger.apply(
            &Applying {
                operation_id: intent.operation_id,
                unit: None,
                attempt: next_attempt(),
                ends: None,
                _engine: PhantomData,
            },
            "z1",
        );
        intent.operation_id
    };
    let engine = open(&volume, &trail, &time);
    let health = Health::new();
    engine.observe(health.clone());
    let held = |health: &Health| health.lifecycle().holds().get(RECOVERY_HOLD).cloned();
    assert_eq!(held(&health), None);
    *ledger.unreadable.lock().expect("lock") = Some("the store did not answer".to_owned());
    let stopped = engine
        .recover(&ledger)
        .expect_err("a domain that cannot say stops the recovery");
    // Not ready while it is not known what the domain holds of the operation.
    assert!(
        held(&health).is_some_and(|reason| reason.contains("the store did not answer")),
        "{:?}",
        held(&health)
    );
    assert!(!health.lifecycle().ready());
    let said = stopped.to_string();
    assert!(said.contains("could not say"), "{said}");
    assert!(said.contains("the store did not answer"), "{said}");
    assert_eq!(engine.open_intents(), vec![applied], "it stays open");
    assert!(trail.phases().is_empty(), "nothing is recorded of it");
    assert_eq!(
        engine.pending(),
        1,
        "one operation waits, neither committed nor failed"
    );
    // A retry does not apply it again while it is unresolved.
    let retried = engine.run(
        begin(Some("r1"), "d"),
        |_| -> Result<Applied<String>, Failure<String>> { panic!("never applied again") },
    );
    assert!(
        matches!(retried, Err(MutationError::Unrecorded(_))),
        "{retried:?}"
    );

    // The store answers again: the operation is what it was, applied.
    *ledger.unreadable.lock().expect("lock") = None;
    let recovered = engine.recover(&ledger).expect("recovers");
    assert_eq!(recovered.reconciled, vec![applied]);
    assert!(recovered.failed.is_empty());
    assert_eq!(trail.phases(), vec!["reconciled"]);
    assert_eq!(
        held(&health),
        None,
        "the recovery ended: nothing holds readiness"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_audit_outage_refuses_new_mutations_degrades_the_host_and_heals_once_written() {
    let root = scratch("outage");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = open(&volume, &trail, &time);
    let health = Health::new();
    engine.observe(health.clone());
    let ledger = Ledger::default();
    let degraded = |health: &Health| {
        health
            .lifecycle()
            .report(permguard_core::lifecycle::HOST)
            .degraded
            .iter()
            .any(|degraded| degraded.capability == CAPABILITY)
    };
    trail.refuse.store(true, Ordering::SeqCst);
    let refused = engine
        .run(
            begin(Some("r1"), "d1"),
            |_| -> Result<Applied<String>, Failure<String>> {
                panic!("nothing applies without its intent record")
            },
        )
        .expect_err("refused");
    assert!(matches!(refused, MutationError::AuditUnavailable(_)));
    assert_eq!(engine.pending(), 1, "the failure's record waits");
    assert!(degraded(&health));
    assert!(matches!(
        engine.run(
            begin(Some("r2"), "d2"),
            |_| -> Result<Applied<String>, Failure<String>> {
                panic!("refused while a record waits")
            }
        ),
        Err(MutationError::AuditUnavailable(_))
    ));
    trail.refuse.store(false, Ordering::SeqCst);
    engine
        .run(begin(Some("r2"), "d2"), |applying| {
            Ok::<_, Failure<String>>(ledger.apply(applying, "z1"))
        })
        .expect("applied once the trail is back");
    assert_eq!(engine.pending(), 0);
    assert!(!degraded(&health), "restored");
    assert_eq!(trail.phases(), vec!["failed", "intent", "applied"]);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_operation_of_the_host_itself_has_no_request_and_is_never_replayed() {
    let root = scratch("system");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = open(&volume, &trail, &time);
    let ledger = Ledger::default();
    let mut expiry = begin(None, "");
    expiry.initiator = Initiator::System("expiry".to_owned());
    for target in ["z1", "z2"] {
        let outcome = engine
            .run(expiry.clone(), |applying| {
                Ok::<_, Failure<String>>(ledger.apply(applying, target))
            })
            .expect("applied");
        assert!(matches!(outcome, Outcome::Applied(_)));
    }
    assert_eq!(ledger.applied.lock().expect("lock").len(), 2);
    drop(engine);
    // Committed, written and asked for by nobody: gone from the snapshot at the next open.
    let engine = open(&volume, &trail, &time);
    assert!(engine.state.lock().expect("lock").operations.is_empty());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_torn_final_entry_is_cut_at_open() {
    let root = scratch("torn");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let path = {
        let engine = open(&volume, &trail, &time);
        let intent = Entry::Intent(Intent {
            operation_id: OperationId::mint().expect("random"),
            at: 1,
            domain: "ledger".to_owned(),
            operation: "ledger.write".to_owned(),
            action: "host.grant.issued".to_owned(),
            initiator: Initiator::System("expiry".to_owned()),
            request: None,
            target: None,
        });
        engine.append(intent.clone()).expect("appended");
        let path = engine.dir.child_path(JOURNAL);
        let mut bytes = std::fs::read(&path).expect("read");
        bytes.extend_from_slice(&intent.encode().expect("encodes")[..9]);
        std::fs::write(&path, bytes).expect("torn");
        path
    };
    let engine = open(&volume, &trail, &time);
    assert_eq!(engine.open_intents().len(), 1, "the whole entry is kept");
    assert!(std::fs::read(path).expect("read").is_empty(), "and folded");
    let _ = std::fs::remove_dir_all(root);
}

/// WP-7.8: a backup barrier waits for the operation already applying, then refuses every new
/// operation of another domain `unavailable` — nothing written for it — while its own domain still
/// runs; lowered, or expired, mutations resume.
#[test]
fn a_backup_barrier_waits_for_what_runs_and_refuses_what_is_new() {
    let root = scratch("barrier");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = open(&volume, &trail, &time);
    let ledger = Ledger::default();
    let (entered, inside) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        // Owned here: a failing assertion drops it, the waiting operation wakes and ends, and the
        // test fails rather than hangs.
        let release = release;
        let (engine, ledger) = (&engine, &ledger);
        let applying = scope.spawn(move || {
            engine.run(begin(Some("r1"), "d1"), |applying| {
                entered.send(()).expect("the test listens");
                wait.recv().expect("the test releases");
                Ok::<_, Failure<String>>(ledger.apply(applying, "z1"))
            })
        });
        inside.recv().expect("the first is applying");
        let quiescing = scope.spawn(move || {
            engine.quiesce(
                Instant::now() + Duration::from_secs(60),
                Duration::from_secs(30),
            )
        });
        // The barrier is up and still waiting: a new operation is refused at once.
        while !engine.quiesced() {
            std::thread::yield_now();
        }
        assert!(
            !quiescing.is_finished(),
            "it waits for the operation applying"
        );
        let refused = engine.run(
            begin(Some("r2"), "d2"),
            // Never applied; were it, the test fails on what it answers rather than hanging here.
            |_| -> Result<Applied<String>, Failure<String>> {
                Err(Failure::Refused("applied under the barrier".to_owned()))
            },
        );
        // Released before anything is asserted, so a failing assertion never leaves the
        // operation applying waiting forever.
        release.send(()).expect("released");
        assert!(
            matches!(&refused, Err(MutationError::Quiesced(detail)) if detail.contains("backup")),
            "{refused:?}"
        );
        assert!(
            applying.join().expect("answers").is_ok(),
            "what ran ends applied"
        );
        quiescing
            .join()
            .expect("answers")
            .expect("the barrier is raised once it ended");
    });
    let intents = entries(&volume)
        .iter()
        .filter(|entry| matches!(entry, Entry::Intent(_)))
        .count();
    assert_eq!(intents, 1, "the refused operation left no intent");
    // Its own domain runs behind the barrier.
    let foreign = Begin {
        domain: BARRIER_DOMAIN,
        ..begin(None, "d3")
    };
    assert!(
        matches!(
            engine.run(foreign, |_| -> Result<Applied<String>, Failure<String>> {
                panic!("never applied")
            }),
            Err(MutationError::Quiesced(_))
        ),
        "the backup's domain lets through its own operations only"
    );
    let own = Begin {
        domain: BARRIER_DOMAIN,
        operation: BARRIER_OPERATIONS[1],
        ..begin(None, "d3")
    };
    engine
        .run(own, |applying| {
            Ok::<_, Failure<String>>(ledger.apply(applying, "backup"))
        })
        .expect("the backup's own operation runs");
    // A second barrier while one holds is refused.
    assert!(
        engine
            .quiesce(Instant::now() + Duration::from_secs(1), Duration::ZERO)
            .is_err()
    );
    engine.release();
    assert!(!engine.quiesced());
    engine
        .run(begin(Some("r4"), "d4"), |applying| {
            Ok::<_, Failure<String>>(ledger.apply(applying, "z4"))
        })
        .expect("mutations resume");
    // An expired barrier refuses nothing.
    engine
        .quiesce(Instant::now() + Duration::from_millis(50), Duration::ZERO)
        .expect("raised");
    std::thread::sleep(Duration::from_millis(80));
    assert!(!engine.quiesced());
    engine
        .run(begin(Some("r5"), "d5"), |applying| {
            Ok::<_, Failure<String>>(ledger.apply(applying, "z5"))
        })
        .expect("past its deadline the barrier refuses nothing");
    let _ = std::fs::remove_dir_all(root);
}

/// WP-7.8: a barrier that cannot drain within its wait is lowered and refused.
#[test]
fn a_barrier_that_cannot_drain_is_lowered() {
    let root = scratch("barrier-drain");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = open(&volume, &trail, &time);
    let ledger = Ledger::default();
    let (entered, inside) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        // Owned here: a failing assertion drops it, the waiting operation wakes and ends, and the
        // test fails rather than hangs.
        let release = release;
        let (engine, ledger) = (&engine, &ledger);
        let applying = scope.spawn(move || {
            engine.run(begin(Some("r1"), "d1"), |applying| {
                entered.send(()).expect("the test listens");
                wait.recv().expect("the test releases");
                Ok::<_, Failure<String>>(ledger.apply(applying, "z1"))
            })
        });
        inside.recv().expect("applying");
        let refused = engine.quiesce(
            Instant::now() + Duration::from_secs(60),
            Duration::from_millis(50),
        );
        let lowered = !engine.quiesced();
        release.send(()).expect("released");
        let refused = refused.expect_err("it never drained");
        assert!(refused.contains("still running"), "{refused}");
        assert!(lowered, "lowered again");
        applying.join().expect("answers").expect("applied");
    });
    let _ = std::fs::remove_dir_all(root);
}

/// Found by the cluster e2e (TD-5): two Hosts joining one coordinator at the same moment. An
/// operation that ends while another settles is that other's to wait for, never a reason to call
/// the first unresolved: every concurrent mutation that applied answers as applied, and nothing is
/// left pending.
#[test]
fn concurrent_operations_that_applied_all_answer_applied() {
    let root = scratch("concurrent");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = Arc::new(open(&volume, &trail, &time));
    let ledger = Arc::new(Ledger::default());
    let threads: Vec<_> = (0..8)
        .map(|thread| {
            let (engine, ledger) = (Arc::clone(&engine), Arc::clone(&ledger));
            std::thread::spawn(move || {
                (0..25)
                    .map(|round| {
                        let request = format!("t{thread}-r{round}");
                        engine
                            .run(begin(Some(&request), &request), |applying| {
                                // A domain write that takes a moment: the window another
                                // operation ends in.
                                std::thread::sleep(Duration::from_micros(200));
                                Ok::<_, Failure<String>>(ledger.apply(applying, &request))
                            })
                            .map(|_| ())
                            .map_err(|error| error.to_string())
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let refused: Vec<String> = threads
        .into_iter()
        .flat_map(|thread| thread.join().expect("the thread ends"))
        .filter_map(Result::err)
        .collect();
    assert!(refused.is_empty(), "applied, yet answered: {refused:?}");
    assert_eq!(ledger.applied.lock().expect("lock").len(), 200);
    assert_eq!(engine.pending(), 0, "every outcome is recorded");
    let _ = std::fs::remove_dir_all(root);
}

/// BUG-0095: a receipt names the intent record of its operation, which the Host's audit engine
/// answers at that sequence with that digest.
#[test]
fn the_intent_record_of_an_operation_is_remembered_where_the_trail_wrote_it() {
    let root = scratch("intent-recorded");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let audit = Arc::new(
        crate::audit::Engine::open(
            &volume,
            crate::audit::REGISTRY,
            crate::audit::Stamp {
                host_id: HostId::from_bytes([1; 16]),
                boot_id: [2; 16],
                build: "9.9.9".to_owned(),
                config_revision: permguard_objects::digest::Digest::compute(b"settings"),
            },
            Arc::clone(&time),
            None,
        )
        .expect("the audit engine opens"),
    );
    let engine = Mutations::open(
        &volume,
        Arc::clone(&audit) as Arc<dyn Projection>,
        Arc::clone(&time),
    )
    .expect("the journal opens");
    let ledger = Ledger::default();
    let mut ids = Vec::new();
    for request in ["r1", "r2"] {
        let begin = Begin {
            action: "host.backup.prepared",
            ..begin(Some(request), request)
        };
        engine
            .run(begin, |applying| {
                ids.push(applying.operation_id());
                Ok::<_, Failure<String>>(ledger.apply(applying, "z1"))
            })
            .expect("applied");
    }
    let page = audit
        .read(
            crate::audit::Class::Security,
            crate::audit::HOST,
            &crate::audit::query::Query::default(),
        )
        .expect("read");
    for id in &ids {
        let recorded = engine.intent_recorded(id).expect("remembered");
        assert_eq!(recorded.trail, "security:host");
        let record = page
            .records
            .iter()
            .find(|record| record.seq == recorded.seq)
            .expect("the trail holds the record at that sequence");
        assert_eq!(record.operation_id, Some(*id.as_bytes()));
        assert_eq!(record.phase.as_deref(), Some("intent"));
        let bytes = record.encode().expect("encodes");
        assert_eq!(crate::audit::record::digest_of(&bytes), recorded.digest);
    }
    assert_ne!(
        engine.intent_recorded(&ids[0]).map(|recorded| recorded.seq),
        engine.intent_recorded(&ids[1]).map(|recorded| recorded.seq),
        "each operation its own record"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// An engine whose units of work wait at no table says so when it is asked for a turn: a change
/// that must follow others is then never made as if it did.
#[test]
fn an_engine_of_a_volume_gives_no_turn_at_a_table() {
    let root = scratch("turn");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = Arc::new(open(&volume, &Arc::new(Trail::default()), &time));
    let refused = crate::composition::MutationHandle::new(engine, "ledger").in_turn("turns");
    assert_eq!(
        refused.expect_err("no turn"),
        "this engine gives no turn at `turns`"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// Decision E26: the operations of one subsystem apply one at a time, a read made consistent
/// with them waits for the one applying, and an operation of no subsystem waits for none.
#[test]
fn the_operations_of_a_subsystem_apply_one_at_a_time_and_a_consistent_read_waits() {
    use crate::composition::MutationHandle;
    use std::sync::mpsc;

    let root = scratch("subsystem");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = Arc::new(open(&volume, &trail, &time));
    let ledger = Ledger::default();
    let first = MutationHandle::new(Arc::clone(&engine), "ledger").in_subsystem("books");
    // A second domain of the same Plane: another handle, the same gate.
    let second = first.for_domain("ledger");
    let outside = MutationHandle::new(Arc::clone(&engine), "ledger");
    let order: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let note = |what: &'static str| order.lock().expect("lock").push(what);
    let (entered, has_entered) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();

    let while_held = std::thread::scope(|scope| {
        let (ledger, note) = (&ledger, &note);
        scope.spawn(move || {
            first
                .run_checked(
                    begin(Some("r1"), "d"),
                    || Ok::<_, String>(()),
                    |applying| {
                        note("first applies");
                        entered.send(()).expect("sent");
                        // Held here: its two writes, with everything a test places between.
                        released.recv().expect("released");
                        note("first ends");
                        Ok(ledger.apply(applying, "z1"))
                    },
                )
                .expect("applied");
        });
        has_entered.recv().expect("the first operation applies");

        let waiting_operation = scope.spawn(|| {
            second
                .run_checked(
                    begin(Some("r2"), "d"),
                    || Ok::<_, String>(()),
                    |applying| {
                        note("second applies");
                        Ok(ledger.apply(applying, "z2"))
                    },
                )
                .expect("applied");
        });
        let reading = second.clone();
        let waiting_read = scope.spawn(move || reading.consistent(|| note("read")));

        // An operation of no subsystem is not the gate's: it applies while the first holds it.
        outside
            .run_checked(
                begin(Some("r3"), "d"),
                || Ok::<_, String>(()),
                |applying| {
                    note("outside applies");
                    Ok(ledger.apply(applying, "z3"))
                },
            )
            .expect("applied");
        // The two of the subsystem had every chance to run. What happened is read here and
        // judged once the first operation is let go, so a failure is reported and never waits
        // on a thread that is still held.
        std::thread::sleep(Duration::from_millis(150));
        let while_held = (
            order.lock().expect("lock").clone(),
            waiting_operation.is_finished(),
            waiting_read.is_finished(),
        );
        release.send(()).expect("sent");
        while_held
    });
    let (seen, operation_ran, read_ran) = while_held;
    assert_eq!(
        seen,
        vec!["first applies", "outside applies"],
        "nothing of the subsystem ran while its first operation applied"
    );
    assert!(
        !operation_ran,
        "an operation of the subsystem applied beside another"
    );
    assert!(
        !read_ran,
        "a consistent read ran while an operation applied"
    );

    let order = order.into_inner().expect("lock");
    assert_eq!(
        order[..3],
        ["first applies", "outside applies", "first ends"]
    );
    let mut after: Vec<&str> = order[3..].to_vec();
    after.sort_unstable();
    assert_eq!(after, vec!["read", "second applies"]);
    let _ = std::fs::remove_dir_all(root);
}

/// An engine that is no file engine: it runs the domain write inside a unit of its own and
/// keeps what it was told, as a database's would.
#[derive(Default)]
struct UnitEngine {
    /// The unit every operation is applied in.
    unit: Mutex<Vec<String>>,
    /// The answers kept for a retry, by request id.
    kept: Mutex<BTreeMap<String, Vec<u8>>>,
    /// Whether it answers applied without running the domain write.
    lies: bool,
}

impl Engine for UnitEngine {
    fn run_bytes(
        &self,
        begin: Begin,
        check: &mut dyn FnMut() -> bool,
        apply: &mut dyn FnMut(&Applying<'_>) -> Result<AppliedBytes, Declined>,
    ) -> Result<Ended, Stopped> {
        if !check() {
            return Err(Stopped::Unchecked);
        }
        if self.lies {
            return Ok(Ended::Applied);
        }
        let ends = Ends::default();
        let token = Applying::within(OperationId::from_bytes([9; 16]), &self.unit, &ends);
        let applied = apply(&token).map_err(|declined| match declined {
            Declined::Refused => Stopped::Refused,
            Declined::Indeterminate => Stopped::Indeterminate,
        })?;
        if let (Some(request), Some(result)) = (begin.request, applied.result) {
            self.kept
                .lock()
                .expect("lock")
                .insert(request.request_id, result);
        }
        Ok(Ended::Applied)
    }

    fn replayed_bytes(&self, begin: &Begin) -> Result<Option<Ended>, Stopped> {
        Ok(begin
            .request
            .as_ref()
            .and_then(|request| {
                self.kept
                    .lock()
                    .expect("lock")
                    .get(&request.request_id)
                    .cloned()
            })
            .map(Ended::Replayed))
    }

    fn recover(&self, _domain: &dyn Domain) -> Result<Recovered, String> {
        Err("this engine leaves nothing open".to_owned())
    }

    fn project(&self, _event: &permguard_core::AuditEvent<'_>) -> Result<(), String> {
        Ok(())
    }

    fn subsystem(&self, _name: &str) -> Subsystem {
        Subsystem::default()
    }
}

fn begin_of(request_id: &str) -> Begin {
    Begin {
        domain: "grants",
        operation: "grants.create",
        action: "host.grant.created",
        initiator: Initiator::named("spiffe://acme/operator".to_owned()),
        request: Some(RequestKey {
            request_id: request_id.to_owned(),
            digest: "sha256:request".to_owned(),
        }),
        target: None,
    }
}

/// E23: a domain is handed the engine's unit of work by the token, on any engine, and the typed
/// calls keep the domain's own answer and its own reason whatever the engine is.
#[test]
fn any_engine_hands_its_unit_of_work_to_the_domain() {
    let engine = UnitEngine::default();
    let applied = run_checked_on::<String, String>(
        &engine,
        begin_of("request-1"),
        || Ok(()),
        |applying| {
            let unit = applying
                .unit::<Mutex<Vec<String>>>()
                .expect("the engine's unit");
            unit.lock().expect("lock").push("written".to_owned());
            assert!(
                applying.unit::<String>().is_none(),
                "a unit of another kind is none"
            );
            Ok(Applied {
                revision: 1,
                target: None,
                value: "the answer".to_owned(),
            })
        },
    )
    .expect("applied");
    assert_eq!(applied, Outcome::Applied("the answer".to_owned()));
    assert_eq!(*engine.unit.lock().expect("lock"), ["written"]);
    // A retry learns the answer the engine kept, typed again.
    assert_eq!(
        replayed_on::<String, String>(&engine, &begin_of("request-1")).expect("answered"),
        Some(Outcome::Replayed("the answer".to_owned()))
    );
    assert_eq!(
        replayed_on::<String, String>(&engine, &begin_of("request-2")).expect("answered"),
        None
    );

    // The domain's reason comes back as the domain gave it, from its validation and its write.
    let unchecked = run_checked_on::<String, String>(
        &engine,
        begin_of("request-3"),
        || Err("not valid".to_owned()),
        |_| unreachable!("a refused validation applies nothing"),
    );
    assert!(matches!(unchecked, Err(MutationError::Refused(reason)) if reason == "not valid"));
    let refused = run_checked_on::<String, String>(
        &engine,
        begin_of("request-4"),
        || Ok(()),
        |_| Err(Failure::Refused("not allowed".to_owned())),
    );
    assert!(matches!(refused, Err(MutationError::Refused(reason)) if reason == "not allowed"));
    let unknown = run_checked_on::<String, String>(
        &engine,
        begin_of("request-5"),
        || Ok(()),
        |_| {
            Err(Failure::Indeterminate(
                "the write may have landed".to_owned(),
            ))
        },
    );
    assert!(matches!(
        unknown,
        Err(MutationError::Indeterminate(reason)) if reason == "the write may have landed"
    ));
}

/// An engine that answers applied for a domain write it did not run is not believed: the caller
/// is told the outcome is unrecorded, never handed an answer nobody made.
#[test]
fn an_engine_that_did_not_run_the_domain_write_is_not_believed() {
    let engine = UnitEngine {
        lies: true,
        ..UnitEngine::default()
    };
    let answered = run_checked_on::<String, String>(
        &engine,
        begin_of("request-1"),
        || Ok(()),
        |_| {
            Ok(Applied {
                revision: 1,
                target: None,
                value: "never made".to_owned(),
            })
        },
    );
    assert!(
        matches!(answered, Err(MutationError::Unrecorded(_))),
        "{answered:?}"
    );
}

/// The token of `sub` from `issuer` for `audience`, as an access token's actor.
fn caller(issuer: &str, sub: &str, audience: &str) -> permguard_core::authz::Actor {
    permguard_core::authz::Actor::Authenticated(permguard_core::authz::ActorContext::of_token(
        permguard_core::authz::Principal::of_subject(issuer, sub).expect("a principal"),
        permguard_core::authz::TokenGrant {
            tenant: None,
            expires_at: u64::MAX,
            degraded: false,
            details: Vec::new(),
            audience: audience.to_owned(),
            confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
            jti: "j".to_owned(),
            list_uri: "u".to_owned(),
            list_iat: 1,
            list_digest: [0; 32],
            list_index: 0,
        },
    ))
}

/// SEC-041: a management mutation retried with its key within 24 hours applies once, after a
/// crash or a timeout, the key and its answer kept in the change's own commit; the key is bound
/// to the SHA-256 of the method, path, query and canonical body, and the same key with another
/// request is `idempotency_conflict`; a key never crosses callers, (`iss`, `sub`, `aud`,
/// operation, key); past 24 hours the key is forgotten and a repeat is a new request. That a
/// repeat is authorized again before its first answer is the API's, proved in
/// `sec_041_a_repeat_is_authorized_again_before_its_first_answer`.
#[test]
fn sec_041_a_change_retried_with_its_key_applies_once_bound_to_its_caller_and_request() {
    use permguard_core::idempotency::Idempotency;
    const ISSUER: &str = "https://ap.acme.com:8443";
    const PLANE: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
    const MARIO: &str =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario";
    const LUCIA: &str =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia";
    assert_eq!(WINDOW, Duration::from_secs(24 * 60 * 60));
    let root = scratch("sec-041");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let trail = Arc::new(Trail::default());
    let ledger = Ledger::default();
    let keyed = |actor: &permguard_core::authz::Actor, path: &str, query: &str| {
        Idempotency::new(Some("k-1"), "PUT", path, query, actor)
    };
    let change = |sub: &str, idempotency: &Idempotency, body: &serde_json::Value| Begin {
        initiator: Initiator::named(sub.to_owned()),
        request: RequestKey::of(idempotency, "ledger.write", body).expect("a key in bounds"),
        ..begin(None, "")
    };
    let mario = caller(ISSUER, MARIO, PLANE);
    let body = serde_json::json!({ "name": "release-pipeline" });
    let first = change(
        MARIO,
        &keyed(&mario, "/catalog/v1/zones/z/ledgers", ""),
        &body,
    );
    {
        let engine = open(&volume, &trail, &time);
        let applied = engine
            .run(first.clone(), |applying| {
                Ok::<_, Failure<String>>(ledger.apply(applying, "l1"))
            })
            .expect("applied");
        assert_eq!(applied, Outcome::Applied("l1@1".to_owned()));
    }
    // After a crash or a timeout the retry, in another process, learns the first answer: it was
    // kept in the change's own commit.
    let engine = open(&volume, &trail, &time);
    let never = |_: &Applying<'_>| -> Result<Applied<String>, Failure<String>> {
        panic!("a retry under its key never applies again")
    };
    assert_eq!(
        engine.run(first.clone(), never).expect("replayed"),
        Outcome::Replayed("l1@1".to_owned())
    );
    // The same key with another request: another body, another path, another query.
    for other in [
        change(
            MARIO,
            &keyed(&mario, "/catalog/v1/zones/z/ledgers", ""),
            &serde_json::json!({ "name": "other" }),
        ),
        change(
            MARIO,
            &keyed(&mario, "/catalog/v1/zones/y/ledgers", ""),
            &body,
        ),
        change(
            MARIO,
            &keyed(&mario, "/catalog/v1/zones/z/ledgers", "dry_run=true"),
            &body,
        ),
    ] {
        let refused = engine.run(other, never).expect_err("another request");
        assert!(matches!(refused, MutationError::IdempotencyConflict(_)));
    }
    // The same key never crosses callers: another `sub`, another issuer, another audience is a
    // change of its own.
    let lucia = caller(ISSUER, LUCIA, PLANE);
    let elsewhere = caller(
        ISSUER,
        MARIO,
        "permguard://acme.com/global/eu-west-1/platform/control-plane/payments",
    );
    let other_issuer = caller("https://ap.other.com:8443", MARIO, PLANE);
    for (n, (sub, actor)) in [(LUCIA, &lucia), (MARIO, &elsewhere), (MARIO, &other_issuer)]
        .into_iter()
        .enumerate()
    {
        let target = format!("l{}", n + 2);
        let own = change(sub, &keyed(actor, "/catalog/v1/zones/z/ledgers", ""), &body);
        assert_eq!(
            engine
                .run(own, |applying| Ok::<_, Failure<String>>(
                    ledger.apply(applying, &target)
                ))
                .expect("its own change"),
            Outcome::Applied(format!("{target}@{}", n + 2))
        );
    }
    // Within 24 hours the first answer stands; past them the key is forgotten, and a repeat is a
    // new request.
    wall.jump(i64::try_from(WINDOW.as_secs()).expect("fits") - 1);
    assert_eq!(
        engine.run(first.clone(), never).expect("still replayed"),
        Outcome::Replayed("l1@1".to_owned())
    );
    wall.jump(2);
    assert_eq!(
        engine
            .run(first, |applying| Ok::<_, Failure<String>>(
                ledger.apply(applying, "l1")
            ))
            .expect("a new request"),
        Outcome::Applied("l1@5".to_owned())
    );
    let _ = std::fs::remove_dir_all(root);
}

/// The space a test numbers.
fn space(byte: u8) -> permguard_host_core::ids::PlaneId {
    permguard_host_core::ids::PlaneId::from_bytes([byte; 16])
}

#[test]
fn sec_027_a_space_numbers_its_security_mutations_once_each_and_a_failed_one_takes_none() {
    let root = scratch("security-seq");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = open(&volume, &trail, &time);
    let ledger = Ledger::default();
    let numbered = |engine: &Mutations, space: permguard_host_core::ids::PlaneId| {
        let mut taken = Vec::new();
        engine
            .run(begin(None, "d"), |applying| {
                let first = engine
                    .security_seq(applying.operation_id(), &space)
                    .map_err(Failure::Refused)?;
                let again = engine
                    .security_seq(applying.operation_id(), &space)
                    .map_err(Failure::Refused)?;
                taken.push((first, again));
                Ok::<_, Failure<String>>(ledger.apply(applying, "z"))
            })
            .expect("applied");
        taken[0]
    };
    let seq = |number| SecuritySeq::new(0, number).expect("a number");

    assert_eq!(
        numbered(&engine, space(1)),
        (seq(1), seq(1)),
        "one mutation, one number"
    );
    assert_eq!(numbered(&engine, space(1)).0, seq(2));
    assert_eq!(
        numbered(&engine, space(2)).0,
        seq(1),
        "each space its own counter"
    );

    // A mutation the domain refuses after taking a number takes none: the next one has it.
    let refused = engine.run(begin(None, "d"), |applying| {
        engine
            .security_seq(applying.operation_id(), &space(1))
            .expect("taken");
        Err::<Applied<String>, _>(Failure::Refused("refused".to_owned()))
    });
    assert!(matches!(refused, Err(MutationError::Refused(_))));
    assert_eq!(numbered(&engine, space(1)).0, seq(3));

    // The counter survives a restart and a fold of the journal into the snapshot.
    drop(engine);
    let engine = open(&volume, &trail, &time);
    assert_eq!(numbered(&engine, space(1)).0, seq(4));
    {
        let mut state = engine.state.lock().expect("lock");
        engine.compact(&mut state).expect("folded");
    }
    drop(engine);
    let engine = open(&volume, &trail, &time);
    assert_eq!(numbered(&engine, space(1)).0, seq(5));
    assert_eq!(numbered(&engine, space(2)).0, seq(2));
    let _ = std::fs::remove_dir_all(root);
}

/// The outcome record of a numbered mutation carries its number when the action says it does, and
/// what an action says is read where the engine records it: an action the Host does not register
/// itself, a Plane's or a part's, keeps its number as the Host's own do.
#[test]
fn sec_027_an_action_registered_beside_the_hosts_own_keeps_its_number_in_its_outcome() {
    use crate::audit::{ActionSchema, Class, FactType};

    const NUMBERED: ActionSchema = ActionSchema {
        action: "edge.receipt.issued",
        class: Class::Security,
        root: "plane/edge",
        facts: &[
            ("plane_id", FactType::Text(36)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: true,
    };
    let root = scratch("security-seq-registered");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let audit = Arc::new(
        crate::audit::Engine::open(
            &volume,
            crate::audit::registry_with([NUMBERED]),
            crate::audit::Stamp {
                host_id: HostId::from_bytes([1; 16]),
                boot_id: [2; 16],
                build: "9.9.9".to_owned(),
                config_revision: permguard_objects::digest::Digest::compute(b"settings"),
            },
            Arc::clone(&time),
            None,
        )
        .expect("the audit engine opens"),
    );
    let engine = Mutations::open(
        &volume,
        Arc::clone(&audit) as Arc<dyn Projection>,
        Arc::clone(&time),
    )
    .expect("the journal opens");
    let ledger = Ledger::default();
    let begin = Begin {
        action: NUMBERED.action,
        ..begin(None, "d")
    };
    engine
        .run(begin, |applying| {
            engine
                .security_seq(applying.operation_id(), &space(1))
                .map_err(Failure::Refused)?;
            Ok::<_, Failure<String>>(ledger.apply(applying, "z1"))
        })
        .expect("applied");

    let page = audit
        .read(
            Class::Security,
            NUMBERED.root,
            &crate::audit::query::Query::default(),
        )
        .expect("read");
    let applied = page
        .records
        .iter()
        .find(|record| record.phase.as_deref() == Some("applied"))
        .expect("the outcome is recorded");
    let fact = |name: &str| applied.facts.get(name).cloned();
    assert_eq!(
        fact("plane_id"),
        Some(crate::audit::record::FactValue::Text(space(1).to_string()))
    );
    assert_eq!(
        fact("security_number"),
        Some(crate::audit::record::FactValue::Uint(1))
    );
    let _ = std::fs::remove_dir_all(root);
}

/// The Host ships a trail's numbered records in the order of their numbers: one written before a
/// lower one would hold the trail back for good. Their operations' ids say nothing of it.
#[test]
fn sec_027_outcome_records_that_waited_together_are_written_in_the_order_of_their_numbers() {
    let root = scratch("security-seq-outcomes");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = open(&volume, &trail, &time);
    let ledger = Ledger::default();
    let numbered = |applying: &Applying<'_>, target: &str| {
        engine
            .security_seq(applying.operation_id(), &space(1))
            .map_err(Failure::Refused)?;
        Ok::<_, Failure<String>>(ledger.apply(applying, target))
    };
    // The ids are random: sixteen pairs meet both orders.
    for pair in 0..16 {
        engine
            .run(begin(None, "d"), |second| {
                // Commits first, with the lower number, and cannot write its outcome record yet.
                *trail.refuse_phase.lock().expect("lock") = Some("applied");
                let first = engine.run(begin(None, "d"), |first| {
                    numbered(first, &format!("{pair}-first"))
                });
                assert!(
                    matches!(first, Err(MutationError::Unrecorded(_))),
                    "{first:?}"
                );
                *trail.refuse_phase.lock().expect("lock") = None;
                numbered(second, &format!("{pair}-second"))
            })
            .expect("applied");
    }
    let written: Vec<String> = trail
        .records
        .lock()
        .expect("lock")
        .iter()
        .filter(|record| record.2 == "applied")
        .filter_map(|record| record.3.clone())
        .collect();
    let expected: Vec<String> = (0..16)
        .flat_map(|pair| [format!("{pair}-first"), format!("{pair}-second")])
        .collect();
    assert_eq!(written, expected);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn sec_027_a_number_taken_by_an_operation_left_open_is_the_space_s_only_once_it_commits() {
    let root = scratch("security-seq-open");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let trail = Arc::new(Trail::default());
    let engine = open(&volume, &trail, &time);
    let ledger = Ledger::default();
    // An uncertain write leaves the operation open, its number taken.
    let open_one = engine.run(begin(None, "d"), |applying| {
        engine
            .security_seq(applying.operation_id(), &space(1))
            .expect("taken");
        ledger.apply(applying, "z");
        Err::<Applied<String>, _>(Failure::Indeterminate("uncertain".to_owned()))
    });
    assert!(matches!(open_one, Err(MutationError::Indeterminate(_))));
    assert!(
        engine
            .run(begin(None, "d"), |applying| {
                Ok::<_, Failure<String>>(ledger.apply(applying, "z"))
            })
            .is_err(),
        "the engine takes nothing until the next start"
    );
    drop(engine);
    // Until recovery resolves it, the space numbers nothing else: never the same number twice.
    let engine = open(&volume, &trail, &time);
    let blocked = engine.run(begin(None, "d"), |applying| {
        engine
            .security_seq(applying.operation_id(), &space(1))
            .map_err(Failure::Refused)?;
        Ok::<_, Failure<String>>(ledger.apply(applying, "z"))
    });
    assert!(
        matches!(&blocked, Err(MutationError::Unavailable(_))),
        "{blocked:?}"
    );
    // The domain shows it applied: recovery commits it, and its number is the space's.
    engine.recover(&ledger).expect("recovered");
    let next = engine
        .run(begin(None, "d"), |applying| {
            let number = engine
                .security_seq(applying.operation_id(), &space(1))
                .map_err(Failure::Refused)?;
            ledger.apply(applying, "z");
            Ok::<_, Failure<String>>(Applied {
                revision: 1,
                target: None,
                value: number.number(),
            })
        })
        .expect("applied");
    assert_eq!(
        next,
        Outcome::Applied(2),
        "the recovered mutation kept number 1"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// SEC-047 and SEC-041 (Every caller has an identifier: a principal is the pair (`iss`, `sub`);
/// Management APIs, Retry: a key is kept under the caller): the same subject vouched for by
/// another Authority Plane is another caller, and learns nothing of the first one's request.
#[test]
fn sec_047_every_caller_has_an_identifier_a_retry_is_kept_under_its_issuer() {
    let root = scratch("retry-issuer");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_wall, time) = guard();
    let trail = Arc::new(Trail::default());
    let ledger = Ledger::default();
    let engine = open(&volume, &trail, &time);
    let of = |issuer: &str| Begin {
        initiator: Initiator::Principal {
            name: "alice".to_owned(),
            issuer: Some(issuer.to_owned()),
        },
        ..begin(Some("r1"), "d1")
    };
    engine
        .run(of("https://ap.acme.test"), |applying| {
            Ok::<_, Failure<String>>(ledger.apply(applying, "z1"))
        })
        .expect("applied");
    let again = engine
        .run(
            of("https://ap.acme.test"),
            |_| -> Result<Applied<String>, Failure<String>> {
                panic!("a retry never applies again")
            },
        )
        .expect("replayed");
    assert_eq!(again, Outcome::Replayed("z1@1".to_owned()));
    let elsewhere = engine
        .run(of("https://another-ap.test"), |applying| {
            Ok::<_, Failure<String>>(ledger.apply(applying, "z2"))
        })
        .expect("applied as its own request");
    assert!(
        matches!(elsewhere, Outcome::Applied(_)),
        "another issuer's subject is another caller: {elsewhere:?}"
    );
    let _ = std::fs::remove_dir_all(root);
}
