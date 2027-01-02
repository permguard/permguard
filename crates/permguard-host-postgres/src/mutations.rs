// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The mutation engine on PostgreSQL (iteration 03, decisions E23 to E25): a security mutation
//! is one `SERIALIZABLE` transaction.
//!
//! ```text
//! BEGIN
//!   its turn, when the domain's operations take one: waited for before anything is read
//!   the answer a retry learns, when the request id was applied inside the window
//!   the caller's validation
//!   the backup barrier: its scope held shared to the commit, refused while a backup holds it
//!   the operation's row
//!   the domain write, inside this transaction: the token carries it
//!     a security mutation's number, its space's `permguard_security_seq` row raised
//!   the revision and the answer in the operation's row
//!   its audit records `intent` and `applied`, one after the other
//! COMMIT
//! ```
//!
//! The change, its record, its audit records and its idempotency key are kept together or not
//! at all, so nothing is left open and there is nothing to recover: the three answers of the
//! file engine's recovery are the file engine's alone. A domain write that refuses is undone and
//! the operation is kept as `failed`, with its audit record, as the file engine keeps it.
//!
//! A transaction the database could not serialize with another kept nothing, and the operation
//! is run again, validation and domain write, a bounded number of times after a wait spread at
//! random (decision E25). A domain write is therefore a function that may run more than once:
//! everything it does through the stores of this backend is undone with the transaction, and
//! what it does outside them it must be able to do again. Two instances that apply one request
//! id at the same moment cannot both commit: the second finds the first's row, and is answered
//! what the first was.
//!
//! An audit record is written through the Host's projection, as the file engine writes it: a
//! record of the `security` trail, with the privacy policy and the destination the Host gives
//! every other. The trails of this backend are held inside the transaction of whoever holds
//! them, so the record is in the operation's transaction; the projection is therefore one over
//! the trails of this engine's own database. Since a trail is held from its first record to the
//! end of the transaction, the records are written at the end, after the domain write: the
//! operations of one trail wait for each other only for that end, never for each other's write.
//! Inside one transaction the order of the writes changes nothing of what is kept: the records,
//! the change and the operation's row are kept together or none of them.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_core::security::SecuritySeq;
use permguard_core::{AuditEvent, AuditOutcome, AuditPhase, Subject};
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{
    AppliedBytes, Applying, Begin, Declined, Domain, Ended, Ends, Engine, OutcomeNumber,
    Projection, RecentIntents, Recovered, Stopped, Subsystem,
};
use permguard_host_core::ids::OperationId;
use permguard_host_core::storage::crash;
use permguard_postgres::SqlState;

use permguard_postgres::database::{
    ATTEMPTS, Database, DbError, OPTIMISTIC, SqlError, Turn, Unit, again, pause, scope_key,
};

/// How long an applied answer is kept for a retry: the file engine's window.
pub const WINDOW: Duration = permguard_host::operations::mutation::WINDOW;

/// The crash points of an operation, in the order it reaches them: its transaction written whole
/// and not yet committed, then committed. The only durable step is the commit, so a crash on either
/// side of it is every case a crash leaves (SEC-006: nothing is signed for a change not committed).
pub const CRASH_POINTS: [&str; 2] = ["postgres.mutation.written", "postgres.mutation.committed"];

/// The operation this thread is applying, while its write runs: what a record of its own facts
/// is written beside.
struct Running {
    action: &'static str,
    /// Its mutation domain: a space's own when qualified by its plane id.
    domain: &'static str,
    initiator: Initiator,
    target: Option<String>,
    operation_id: OperationId,
    /// Whether its intent is written already: by a record of its facts, which it precedes.
    intent: bool,
    /// Where that intent record was written, when the projection says.
    intent_recorded: Option<permguard_host::audit::Recorded>,
    /// The number of each space's `security_seq` it took, so it asks again and gets the same.
    numbered: Vec<([u8; 16], SecuritySeq)>,
}

thread_local! {
    static RUNNING: std::cell::RefCell<Option<Running>> = const { std::cell::RefCell::new(None) };
}

/// The audit event of an operation's phase, in the domain `domain`: kept in the trails of the
/// space whose domain applies it when the domain is a space's own, as the file engine keeps it, so
/// the records of two Planes of one kind never meet in one trail.
fn phase_event<'a>(
    domain: &str,
    action: &'a str,
    initiator: &'a Initiator,
    operation_id: &'a OperationId,
    phase: AuditPhase,
    target: Option<&'a str>,
) -> AuditEvent<'a> {
    let subject = match initiator {
        Initiator::Principal { name, .. } => Subject::Principal(name),
        Initiator::System(name) => Subject::System(name),
    };
    let event = AuditEvent::new(action, subject)
        .issued_by(initiator.issuer())
        .in_operation(operation_id.as_bytes(), phase)
        .with_outcome(match phase {
            AuditPhase::Failed => AuditOutcome::Failed,
            AuditPhase::Intent | AuditPhase::Applied | AuditPhase::Reconciled => AuditOutcome::Ok,
        });
    let event = match target {
        Some(target) => event.on(target),
        None => event,
    };
    match permguard_host::spaces::qualified_space(domain) {
        Some(space) => event.in_space(*space.as_bytes()),
        None => event,
    }
}

/// The point the transaction goes back to when the domain write refuses.
const BEFORE_THE_WRITE: &str = "before_the_domain_write";

/// The mutation engine of one database.
#[derive(Clone)]
pub struct PostgresMutations {
    database: Database,
    /// Where the audit record of each phase is written.
    projection: Arc<dyn Projection>,
    /// Whether the backend does not answer: no operation is begun while it does not (BUG-0383).
    outage: permguard_host::backend::Outage,
    /// Where the intent records of the operations this engine committed last were written: what
    /// a receipt names, as on a volume (BUG-0095).
    intents: Arc<Mutex<RecentIntents>>,
    /// What each attempt waits for before it reads anything ([`Engine::in_turn`]).
    turn: Option<Turn>,
}

impl std::fmt::Debug for PostgresMutations {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PostgresMutations")
            .field("database", &self.database)
            .finish_non_exhaustive()
    }
}

fn unavailable(error: impl std::fmt::Display) -> Stopped {
    Stopped::Unavailable(error.to_string())
}

/// An attempt that did not begin: one whose turn was not given in time is asked again by the
/// caller, which holds the same answer as under a backup barrier.
fn not_begun(error: DbError) -> Stopped {
    match error {
        DbError::NoTurn { .. } => Stopped::Quiesced(error.to_string()),
        error => unavailable(error),
    }
}

fn kind(initiator: &Initiator) -> (&'static str, &str) {
    match initiator {
        Initiator::Principal { name, .. } => ("principal", name),
        Initiator::System(name) => ("system", name),
    }
}

/// The key a retry is recognized by: only a principal's request is one a caller may retry.
fn key(begin: &Begin) -> Option<(&str, &str, &str)> {
    match (&begin.initiator, &begin.request) {
        (
            Initiator::Principal {
                name: principal, ..
            },
            Some(request),
        ) => Some((principal, &request.request_id, &request.digest)),
        _ => None,
    }
}

/// The answer a retry of `begin` learns in `unit`, when its request id was applied inside the
/// window; the same id under another request is refused.
fn lookup(unit: &Unit, begin: &Begin) -> Result<Option<Ended>, Stopped> {
    let Some((principal, request_id, digest)) = key(begin) else {
        return Ok(None);
    };
    let held = unit
        .query_opt(
            "SELECT operation_id, operation, request_digest, revision, result, target
             FROM permguard_mutations
             WHERE initiator_kind = 'principal' AND initiator = $1 AND request_id = $2
               AND initiator_issuer IS NOT DISTINCT FROM $4
               AND state = 'applied' AND at > now() - make_interval(secs => $3)",
            &[
                &principal,
                &request_id,
                &WINDOW.as_secs_f64(),
                &begin.initiator.issuer(),
            ],
        )
        .map_err(unavailable)?;
    let Some(row) = held else {
        return Ok(None);
    };
    let (operation, held_digest): (String, String) = (row.get(1), row.get(2));
    if operation != begin.operation || held_digest != digest {
        return Err(Stopped::IdempotencyConflict(
            "this idempotency key was already used for another request inside its 24 hours",
        ));
    }
    let result: Option<Vec<u8>> = row.get(4);
    match result {
        Some(bytes) => Ok(Some(Ended::Replayed(bytes))),
        None => {
            let id: Vec<u8> = row.get(0);
            let id: [u8; 16] = id
                .try_into()
                .map_err(|_| unavailable("an operation id that is not 16 bytes"))?;
            let revision: Option<i64> = row.get(3);
            Ok(Some(Ended::Reconciled {
                operation_id: OperationId::from_bytes(id),
                revision: revision
                    .and_then(|revision| u64::try_from(revision).ok())
                    .unwrap_or(0),
                target: row.get(5),
            }))
        }
    }
}

impl PostgresMutations {
    /// The engine of `database`, whose schema is this build's, writing the audit record of
    /// each phase through `projection`: the Host's, over the trails of this same database.
    pub fn new(database: Database, projection: Arc<dyn Projection>) -> Self {
        Self {
            database,
            projection,
            outage: permguard_host::backend::Outage::default(),
            intents: Arc::default(),
            turn: None,
        }
    }

    /// Begins no operation while `outage` is held, but one that cuts a credential off
    /// (BUG-0383).
    #[must_use]
    pub fn with_outage(mut self, outage: permguard_host::backend::Outage) -> Self {
        self.outage = outage;
        self
    }

    /// Writes the audit record of `begin` at `phase`, inside the operation's transaction, with the
    /// number it carries of those its operation took, `numbered`. A record the database could not
    /// serialize with another's is the operation to run again; any other that is not written stops
    /// it, and nothing of it is kept.
    fn project(
        &self,
        unit: &Unit,
        begin: &Begin,
        operation_id: &OperationId,
        phase: AuditPhase,
        target: Option<&str>,
        numbered: &[([u8; 16], SecuritySeq)],
    ) -> Result<Option<permguard_host::audit::Recorded>, Attempted> {
        let mut event = phase_event(
            begin.domain,
            begin.action,
            &begin.initiator,
            operation_id,
            phase,
            target,
        );
        let number =
            OutcomeNumber::carried(self.projection.registry(), begin.action, phase, numbered);
        let facts = number.as_ref().map(OutcomeNumber::facts);
        if let Some(facts) = &facts {
            event = event.with_facts(facts);
        }
        self.projection
            .project_recorded(&event)
            .map_err(|error| match unit.failure() {
                Some(failure) if again(&failure) => Attempted::Sql(failure),
                _ => Attempted::Stopped(Stopped::AuditUnavailable(error)),
            })
    }

    /// One attempt at the whole operation, in one transaction. An attempt of an operation that
    /// does not hold its domain's queue first takes the domain's scope shared, in its
    /// transaction, without waiting: while an operation that kept losing holds the scope alone,
    /// an attempt of its domain is not made, and is made again later, so the holder's turn is
    /// never lost to a newcomer, and no connection waits on its lock.
    fn attempt(
        &self,
        begin: &Begin,
        queued: bool,
        check: &mut dyn FnMut() -> bool,
        apply: &mut dyn FnMut(&Applying<'_>) -> Result<AppliedBytes, Declined>,
    ) -> Result<Ended, Attempted> {
        let unit = match self.turn {
            Some(turn) => self.database.begin_in_turn(turn),
            None => self.database.begin(),
        }
        .map_err(not_begun)?;
        if !queued {
            let shared: bool = unit
                .query_one(
                    &format!(
                        "SELECT pg_try_advisory_xact_lock_shared({})",
                        scope_key("$1")
                    ),
                    &[&queue_of(begin)],
                )?
                .get(0);
            if !shared {
                return Err(Attempted::Queued);
            }
        }
        if let Some(answer) = lookup(&unit, begin)? {
            return Ok(answer);
        }
        // From here to the commit this thread is inside the operation's unit of work: what a
        // store of this database reads or changes on it, it reads and changes in the operation.
        let _inside = self.database.enter(&unit);
        let checked = check();
        // A check that read through a store and could not be serialized decided on nothing:
        // the operation is run again, whatever the check answered.
        if let Some(failure) = unit.failure()
            && again(&failure)
        {
            return Err(failure.into());
        }
        if !checked {
            return Err(Stopped::Unchecked.into());
        }
        // A backup barrier refuses what is new, on every instance; what was admitted before it
        // holds the barrier's scope to its commit, and the raise waits for it.
        if let Some(held) = crate::backups::admit(&unit, begin)? {
            return Err(Stopped::Quiesced(held.to_owned()).into());
        }
        let operation_id = OperationId::mint()
            .ok_or_else(|| unavailable("the OS random source refused an operation id"))?;
        let (initiator_kind, initiator) = kind(&begin.initiator);
        let (request_id, digest) = match key(begin) {
            Some((_, request_id, digest)) => (Some(request_id), Some(digest)),
            None => (None, None),
        };
        // A request id applied before the window, by this principal, is free again: its row
        // keeps the operation and gives the id back.
        if let Some(request_id) = request_id {
            unit.execute(
                "UPDATE permguard_mutations SET request_id = NULL, request_digest = NULL
                 WHERE initiator_kind = 'principal' AND initiator = $1 AND request_id = $2
                   AND initiator_issuer IS NOT DISTINCT FROM $4
                   AND state = 'applied' AND at <= now() - make_interval(secs => $3)",
                &[
                    &initiator,
                    &request_id,
                    &WINDOW.as_secs_f64(),
                    &begin.initiator.issuer(),
                ],
            )?;
        }
        unit.execute(
            "INSERT INTO permguard_mutations
                 (operation_id, domain, operation, action, initiator_kind, initiator,
                  initiator_issuer, request_id, request_digest, target, state)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'applied')",
            &[
                &operation_id.as_bytes().as_slice(),
                &begin.domain,
                &begin.operation,
                &begin.action,
                &initiator_kind,
                &initiator,
                &begin.initiator.issuer(),
                &request_id,
                &digest,
                &begin.target,
            ],
        )?;
        unit.mark(BEFORE_THE_WRITE)?;

        RUNNING.with(|running| {
            *running.borrow_mut() = Some(Running {
                domain: begin.domain,
                action: begin.action,
                initiator: begin.initiator.clone(),
                target: begin.target.clone(),
                operation_id,
                intent: false,
                intent_recorded: None,
                numbered: Vec::new(),
            });
        });
        // What the domain write asks done when the attempt ends: told `true` after the commit,
        // and `false`, by its drop, on any other way out of the attempt.
        let ends = Ends::default();
        let answered = apply(&Applying::within(operation_id, unit.as_ref(), &ends));
        let (intent_written, mut intent_recorded, numbered) = RUNNING
            .with(|running| running.borrow_mut().take())
            .map_or((false, None, Vec::new()), |running| {
                (running.intent, running.intent_recorded, running.numbered)
            });
        // Whatever the write answered: when one of its statements could not be serialized, the
        // database kept nothing of the transaction and the whole operation is run again.
        if let Some(failure) = unit.failure()
            && again(&failure)
        {
            return Err(failure.into());
        }
        let applied = match answered {
            Ok(applied) => applied,
            Err(Declined::Refused) => {
                // The write is undone and the operation kept as failed, with its record.
                unit.back_to(BEFORE_THE_WRITE)?;
                unit.execute(
                    "UPDATE permguard_mutations
                     SET state = 'failed', request_id = NULL, request_digest = NULL
                     WHERE operation_id = $1",
                    &[&operation_id.as_bytes().as_slice()],
                )?;
                self.project(
                    &unit,
                    begin,
                    &operation_id,
                    AuditPhase::Intent,
                    begin.target.as_deref(),
                    &[],
                )?;
                self.project(
                    &unit,
                    begin,
                    &operation_id,
                    AuditPhase::Failed,
                    begin.target.as_deref(),
                    &[],
                )?;
                unit.commit()?;
                return Err(Stopped::Refused.into());
            }
            // The transaction is dropped: nothing of the write is kept, whatever it reached.
            Err(Declined::Indeterminate) => return Err(Stopped::Indeterminate.into()),
        };
        let revision = i64::try_from(applied.revision)
            .map_err(|_| unavailable("a revision past the range the database keeps"))?;
        unit.execute(
            "UPDATE permguard_mutations SET revision = $2, result = $3, target = $4
             WHERE operation_id = $1",
            &[
                &operation_id.as_bytes().as_slice(),
                &revision,
                &applied.result,
                &applied.target.as_deref().or(begin.target.as_deref()),
            ],
        )?;
        // The intent and the outcome are written last, together: a record takes its place in
        // the trail by holding the trail until the transaction ends, and written first it
        // would hold every other operation of the trail out for the whole domain write. An
        // operation that recorded facts of its own wrote its intent before them.
        if !intent_written {
            intent_recorded = self.project(
                &unit,
                begin,
                &operation_id,
                AuditPhase::Intent,
                begin.target.as_deref(),
                &[],
            )?;
        }
        self.project(
            &unit,
            begin,
            &operation_id,
            AuditPhase::Applied,
            applied.target.as_deref().or(begin.target.as_deref()),
            &numbered,
        )?;
        crash::point("postgres.mutation.written");
        match unit.commit() {
            Ok(()) => {
                crash::point("postgres.mutation.committed");
                ends.end(true);
                if let Some(recorded) = intent_recorded {
                    self.intents
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remember(operation_id, recorded);
                }
                Ok(Ended::Applied)
            }
            // No answer: the connection went before the database said what it did, and the
            // operation may be kept whole. The caller reads the state before it retries; a
            // retry of the same request learns the answer from the operation's row.
            Err(error @ SqlError::Unanswered(_)) => {
                Err(Stopped::Unrecorded(error.to_string()).into())
            }
            // The database answered with an error of its own, or was not asked: it kept nothing.
            Err(error) => Err(error.into()),
        }
    }
}

/// Whether `attempted` is made again: it lost to another operation, or was not made while one
/// of its domain held the queue.
fn attempted_again(attempted: &Result<Ended, Attempted>) -> bool {
    match attempted {
        Err(Attempted::Sql(error)) => again(error),
        Err(Attempted::Queued) => true,
        _ => false,
    }
}

/// The scope an operation of `begin`'s domain queues on once it keeps losing to the others.
fn queue_of(begin: &Begin) -> String {
    format!("mutation/{}", begin.domain)
}

/// Why an attempt did not end: what the caller is told, or the database's failure to read.
enum Attempted {
    Stopped(Stopped),
    Sql(SqlError),
    /// Not made: an operation of its domain that kept losing holds the domain's queue.
    Queued,
}

impl From<Stopped> for Attempted {
    fn from(stopped: Stopped) -> Self {
        Self::Stopped(stopped)
    }
}

impl From<SqlError> for Attempted {
    fn from(error: SqlError) -> Self {
        Self::Sql(error)
    }
}

impl PostgresMutations {
    /// What [`Engine::run_bytes`] does, on the thread it is called on.
    fn run_here(
        &self,
        begin: Begin,
        check: &mut dyn FnMut() -> bool,
        apply: &mut dyn FnMut(&Applying<'_>) -> Result<AppliedBytes, Declined>,
    ) -> Result<Ended, Stopped> {
        // While the database or the bucket does not answer, nothing is changed: the operation is
        // refused before it begins, as under a barrier. One that cuts a credential off is tried
        // still, as a barrier lets it through, since it never waits (BUG-0383).
        if let Some(reason) = self.outage.held()
            && !permguard_host::operations::mutation::CUT_OFF_OPERATIONS.contains(&begin.operation)
        {
            return Err(Stopped::Quiesced(format!(
                "the database or the bucket does not answer, and no change is made until both do: \
                 {reason}"
            )));
        }
        let mut attempt = 0;
        // Optimistic first: most operations meet no other. One that keeps losing to others of its
        // domain stops racing them and queues: it holds the domain's scope, on any instance, for
        // the attempts it has left, so operations that all change one row are applied one after
        // the other rather than run again until they give up. In this process the queue is the
        // pool's, so waiting holds no connection the holder's transaction needs.
        let mut queued = None;
        let ended = loop {
            attempt += 1;
            let attempted = self.attempt(&begin, queued.is_some(), check, apply);
            match attempted {
                Err(Attempted::Sql(_) | Attempted::Queued)
                    if attempted_again(&attempted) && attempt < ATTEMPTS =>
                {
                    self.database.retried();
                    if attempt >= OPTIMISTIC && queued.is_none() {
                        queued = Some(
                            self.database
                                .hold_queued(&queue_of(&begin))
                                .map_err(unavailable)?,
                        );
                    } else {
                        std::thread::sleep(pause(attempt));
                    }
                }
                other => break other,
            }
        };
        drop(queued);
        let ended = match ended {
            Ok(ended) => Ok(ended),
            Err(Attempted::Stopped(stopped)) => Err(stopped),
            // The same request id, applied by another instance while this one was applying:
            // nothing of this attempt is kept, and the first's answer is this one's.
            Err(Attempted::Sql(error)) if error.code() == Some(&SqlState::UNIQUE_VIOLATION) => {
                let unit = self.database.begin().map_err(unavailable)?;
                match lookup(&unit, &begin)? {
                    Some(answer) => Ok(answer),
                    None => Err(unavailable(error)),
                }
            }
            Err(Attempted::Queued) => Err(Stopped::Unavailable(format!(
                "the mutation waited {ATTEMPTS} attempts for an operation of its domain that \
                 holds its queue, and kept nothing"
            ))),
            Err(Attempted::Sql(error)) if again(&error) => Err(Stopped::Unavailable(format!(
                "the mutation could not be serialized with another in {ATTEMPTS} attempts and \
                 kept nothing: {error}"
            ))),
            Err(Attempted::Sql(error)) => Err(unavailable(error)),
        };
        self.database.ended(match &ended {
            Ok(_) => "committed",
            Err(Stopped::Unchecked | Stopped::Refused) => "refused",
            Err(_) => "failed",
        });
        ended
    }
}

impl Engine for PostgresMutations {
    fn run_bytes(
        &self,
        begin: Begin,
        check: &mut dyn FnMut() -> bool,
        apply: &mut dyn FnMut(&Applying<'_>) -> Result<AppliedBytes, Declined>,
    ) -> Result<Ended, Stopped> {
        // The operation waits on the database, its turn and its pauses between attempts included,
        // holding no worker of the runtime (BUG-0382).
        permguard_postgres::database::blocking(|| self.run_here(begin, check, apply))
    }

    fn replayed_bytes(&self, begin: &Begin) -> Result<Option<Ended>, Stopped> {
        let unit = self.database.begin().map_err(unavailable)?;
        lookup(&unit, begin)
    }

    /// Nothing is left open by a transaction: there is nothing to resolve.
    fn recover(&self, _domain: &dyn Domain) -> Result<Recovered, String> {
        Ok(Recovered::default())
    }

    /// A record of the operation's own facts, in its transaction: its intent first, when it is
    /// not written yet, so the trail reads intent, facts, outcome as on files. Written from here
    /// to the commit, it holds the trail for the rest of the write, which only an operation that
    /// records facts of its own pays. A write that refuses goes back before both.
    fn project(&self, event: &AuditEvent<'_>) -> Result<(), String> {
        let intent = RUNNING.with(|running| {
            running
                .borrow_mut()
                .as_mut()
                .filter(|running| !running.intent)
                .map(|running| {
                    running.intent = true;
                    (
                        running.domain,
                        running.action,
                        running.initiator.clone(),
                        running.target.clone(),
                        running.operation_id,
                    )
                })
        });
        if let Some((domain, action, initiator, target, operation_id)) = intent {
            let recorded = self.projection.project_recorded(&phase_event(
                domain,
                action,
                &initiator,
                &operation_id,
                AuditPhase::Intent,
                target.as_deref(),
            ))?;
            RUNNING.with(|running| {
                if let Some(running) = running.borrow_mut().as_mut() {
                    running.intent_recorded = recorded;
                }
            });
        }
        self.projection.project(event)
    }

    fn intent_recorded(
        &self,
        operation_id: &OperationId,
    ) -> Option<permguard_host::audit::Recorded> {
        self.intents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(operation_id)
    }

    fn subsystem(&self, name: &str) -> Subsystem {
        crate::gate::PostgresGate::subsystem(self.database.clone(), name)
    }

    fn in_turn(&self, table: &'static str) -> Result<Arc<dyn Engine>, String> {
        Ok(Arc::new(Self {
            turn: Some(Turn::alone(table)),
            ..self.clone()
        }))
    }

    /// Whether a backup barrier holds now, on any instance: read from the database, never kept,
    /// so it lowers when the backup ends whichever instance ends it. A database that does not
    /// answer holds none: the write it guards fails on it anyway.
    fn quiesced(&self) -> bool {
        crate::backups::barrier(&self.database).is_ok_and(|held| held.is_some())
    }

    /// Runs `write` unless a backup barrier holds (D-589): each such write is a transaction of
    /// its own, whole or absent in any snapshot of the database, so only its admission is held;
    /// one that raced a raise is a row the snapshot's verification names.
    fn beside(&self, write: &mut dyn FnMut()) -> Result<(), String> {
        if self.quiesced() {
            return Err(crate::backups::HELD.to_owned());
        }
        write();
        Ok(())
    }

    /// The next number of `space`'s `security_seq`: its row of `permguard_security_seq` raised in
    /// the operation's transaction, never a database sequence, so a mutation rolled back takes no
    /// number. The row stays locked to the commit: the security mutations of one space take their
    /// numbers one at a time, in the order they commit. An operation asks once per space and is
    /// answered the same number again.
    fn continue_security_seq(
        &self,
        applying: &Applying<'_>,
        space: &permguard_host_core::ids::PlaneId,
        watermark: SecuritySeq,
    ) -> Result<(), String> {
        let unit = applying
            .unit::<Unit>()
            .ok_or("the operation is not applied by this backend's engine")?;
        let (epoch, number) = i64::try_from(watermark.epoch())
            .ok()
            .zip(i64::try_from(watermark.number()).ok())
            .ok_or("the watermark is out of range")?;
        // Never lowered: the row keeps a place above the watermark.
        unit.execute(
            "INSERT INTO permguard_security_seq AS held (plane_id, epoch, number)
             VALUES ($1, $2, $3)
             ON CONFLICT (plane_id) DO UPDATE SET epoch = $2, number = $3
             WHERE (held.epoch, held.number) < ($2, $3)",
            &[&space.as_bytes().as_slice(), &epoch, &number],
        )
        .map_err(|error| format!("raising the space's security_seq: {error}"))?;
        Ok(())
    }

    fn security_seq(
        &self,
        applying: &Applying<'_>,
        space: &permguard_host_core::ids::PlaneId,
    ) -> Result<Option<SecuritySeq>, String> {
        let space = *space.as_bytes();
        let running = |numbered: Option<SecuritySeq>| {
            RUNNING.with(|running| {
                let mut running = running.borrow_mut();
                let running = running
                    .as_mut()
                    .filter(|running| running.operation_id == applying.operation_id())
                    .ok_or("no operation of this engine is being applied")?;
                if let Some(taken) = numbered {
                    running.numbered.push((space, taken));
                }
                Ok::<_, String>(
                    running
                        .numbered
                        .iter()
                        .find(|(held, _)| *held == space)
                        .map(|(_, taken)| *taken),
                )
            })
        };
        if let Some(taken) = running(None)? {
            return Ok(Some(taken));
        }
        let unit = applying
            .unit::<Unit>()
            .ok_or("the operation is not applied by this backend's engine")?;
        let row = unit
            .query_one(
                "INSERT INTO permguard_security_seq AS held (plane_id, epoch, number)
                 VALUES ($1, 0, 1)
                 ON CONFLICT (plane_id) DO UPDATE SET number = held.number + 1
                 RETURNING epoch, number",
                &[&space.as_slice()],
            )
            .map_err(|error| format!("raising the space's security_seq: {error}"))?;
        let (epoch, number): (i64, i64) = (row.get(0), row.get(1));
        let taken = u64::try_from(epoch)
            .ok()
            .zip(u64::try_from(number).ok())
            .and_then(|(epoch, number)| SecuritySeq::new(epoch, number))
            .ok_or("the space's security_seq holds no place")?;
        running(Some(taken)).map(|_| Some(taken))
    }
}
