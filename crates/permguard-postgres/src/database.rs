// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The connections to PostgreSQL and the unit of work.
//!
//! # The unit of work
//!
//! [`Database::transaction`] runs a piece of work in one transaction at `SERIALIZABLE` isolation
//! (iteration 03, decision E25): what the work read cannot have changed under it when it commits,
//! so a check and the write it guards are one step without a lock of this process. A transaction
//! the database could not serialize with another, or chose as the victim of a deadlock, changed
//! nothing and is run again, a bounded number of times; the work is therefore a function that may
//! run more than once, and everything it does is inside the transaction.
//!
//! # A request's statements end with the request
//!
//! A unit of work a request opens takes the request's bound as its `statement_timeout` when it
//! begins (`req5-startup-and-lab-robustness.md`, P12): the pool the surface runs the request's
//! store calls in sets it on the thread ([`permguard_core::statement_bound`]), so it is
//! `limits.request_timeout`, past which no caller waits for the answer. It is set once the unit's
//! scope is taken and the scope's `lock_timeout` reset, never over the scope's wait, so a scope is
//! still waited for its `scope_wait` and refused with its own words. A statement it cancels,
//! SQLSTATE `57014`, is [`DbError::Unavailable`], never run again, and its unit is rolled back.
//! Background work, migrations and the offline commands run outside any request and set none:
//! their statements wait as any statement does. A scope held across units ([`Database::hold`])
//! is no unit of work and takes no bound either.
//!
//! # A turn taken before anything is read
//!
//! A `SERIALIZABLE` transaction reads from the moment of its first statement that reads, so one
//! that reads and then waits for the work of others decides on what was there before they ended,
//! and is run again for as long as others keep ending. A unit that must follow the work under way
//! takes a [`Turn`] first: `LOCK TABLE` on a table of its own, which reads nothing, so what the
//! unit reads is what they committed. The turns of one table are given in the order they are
//! asked: a unit alone is never passed over by those side by side that come after it. The lock is
//! the transaction's, so whatever ends the unit gives it back.
//!
//! # Fail closed
//!
//! A database that does not answer is [`DbError::Unavailable`], and nothing is answered from a
//! copy in memory, because there is none (decision E28).

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use permguard_core::Metrics;
use permguard_core::metrics::{Metric, labels};
use tokio_postgres::Row;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::{FromSql, ToSql};

use crate::client::{
    AT_ONCE, Bound, Client, KEEPALIVE_IDLE, KEEPALIVE_INTERVAL, KEEPALIVE_RETRIES,
    ends_the_connection,
};

/// The units of work this process ended, by how: `committed`, `refused` by their own rule, or
/// `failed` when the database did.
pub const TRANSACTIONS: Metric = Metric::counter(
    "permguard_postgres_transactions_total",
    "Units of work on PostgreSQL, by outcome.",
);

/// How many times a unit of work was run again because the database could not serialize it.
pub const RETRIES: Metric = Metric::counter(
    "permguard_postgres_transaction_retries_total",
    "Units of work on PostgreSQL run again after a serialization failure or a deadlock.",
);

/// How many times a unit of work is run when the database could not serialize it, and the
/// longest it waits before running it again. The wait doubles from a millisecond and is spread
/// at random, so the transactions that collided do not collide again in step.
pub const ATTEMPTS: u32 = 16;
/// How many attempts a unit of work, or an operation, makes racing the others before it queues
/// (X113).
pub const OPTIMISTIC: u32 = 3;
/// The scope a unit of work that keeps losing queues on, across the instances.
const QUEUE: &str = "unit-of-work/queue";
const LONGEST_WAIT: Duration = Duration::from_millis(200);

/// How long the attempt `attempt`, counted from 1, waits before the next: between half of its
/// step and the whole of it.
pub fn pause(attempt: u32) -> Duration {
    let step = Duration::from_millis(1 << attempt.min(10)).min(LONGEST_WAIT);
    // Spread by the clock's low bits and the thread: enough to take colliding work out of step,
    // and nothing here needs a random number nobody could guess.
    let mut hasher = std::hash::DefaultHasher::new();
    std::hash::Hash::hash(&std::thread::current().id(), &mut hasher);
    std::hash::Hash::hash(&Instant::now(), &mut hasher);
    let spread = std::hash::Hasher::finish(&hasher) % 512;
    step / 2 + step.mul_f64(spread as f64 / 1024.0)
}

/// The connections one process keeps open at most, unless its configuration says otherwise.
pub const DEFAULT_POOL: usize = 16;

/// How long a connection is waited for, to be opened or to be free, before the database is said
/// unavailable.
pub const DEFAULT_WAIT: Duration = Duration::from_secs(10);

/// How long a scope another holds is waited for before the wait is refused (iteration 05, C12):
/// a holder at work longer, or one whose host is gone, is the caller's to hear about, never a
/// wait without end. Work queued behind a domain's scope waits half of it.
pub const DEFAULT_SCOPE_WAIT: Duration = Duration::from_secs(60);

/// How the connection to PostgreSQL is protected.
#[derive(Clone)]
pub enum Tls {
    /// No TLS: a database on the loopback interface of a development machine, and nowhere else.
    Disabled,
    /// TLS, the server's certificate verified against these roots and its name against the host.
    Verified(std::sync::Arc<rustls::RootCertStore>),
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Disabled => "disabled",
            Self::Verified(_) => "verified",
        })
    }
}

/// Where the database is and how it is reached. Never printed: it holds the password.
#[derive(Clone)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub user: String,
    pub password: Option<String>,
    /// The schema the tables live in; the database's own search path when none is named.
    pub schema: Option<String>,
    pub tls: Tls,
    /// The connections kept open at most.
    pub pool: usize,
    /// How long a connection is waited for.
    pub wait: Duration,
    /// How long a scope another holds is waited for.
    pub scope_wait: Duration,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Config")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("user", &self.user)
            .field("schema", &self.schema)
            .field("tls", &self.tls)
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

/// The point a unit of work goes back to when work that joined it refuses.
const JOINED: &str = "permguard_joined";

/// Why the database did not do what it was asked.
#[derive(Debug)]
pub enum DbError {
    /// The database could not be reached, or did not answer in time, or failed: the caller's
    /// subsystem is not ready, and a retry is reasonable. A unit of work whose commit the
    /// database did not answer may have been kept all the same: a caller whose change cannot
    /// be made twice reads the state before it makes it again.
    Unavailable(String),
    /// The schema the database holds is newer than this build knows: the start is refused.
    SchemaNewer { found: i32, known: i32 },
    /// The database answered something this build does not read as it expects.
    Record(String),
    /// The work runs under a lease that is no longer this instance's (decision E27): it expired
    /// and another took it, so nothing is written under it.
    Fenced(String),
    /// The unit's [`Turn`] was not given within its bound: nothing was read or written.
    NoTurn { turn: Turn, waited: Duration },
}

impl std::fmt::Display for DbError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(detail) => write!(formatter, "PostgreSQL is not available: {detail}"),
            Self::SchemaNewer { found, known } => write!(
                formatter,
                "the database's schema is at version {found} and this build knows up to \
                 {known}: an older build never serves a newer schema"
            ),
            Self::Record(detail) => {
                write!(formatter, "PostgreSQL holds what does not read: {detail}")
            }
            Self::Fenced(lease) => write!(
                formatter,
                "the lease `{lease}` is no longer this instance's: nothing is written under it"
            ),
            Self::NoTurn { turn, waited } => write!(
                formatter,
                "the work that holds `{}` did not end within {waited:?}: nothing was read or \
                 written, and the same request may be made again",
                turn.table
            ),
        }
    }
}

impl std::error::Error for DbError {}

/// Why a statement of a unit of work failed.
#[derive(Debug)]
pub enum SqlError {
    /// The database refused it or could not be reached.
    Db(tokio_postgres::Error),
    /// The unit's connection was given up: the unit was abandoned.
    Closed,
    /// The database did not answer in the time this crate waits for a statement of its own; the
    /// connection is closed.
    Silent(Duration),
    /// The database did not answer the commit of a unit of work: the connection was lost first, and
    /// the unit may be kept whole. Who made it reads the state before making it again.
    Unanswered(Box<SqlError>),
    /// A statement of the unit failed before, and the database keeps nothing of the unit: what
    /// that statement was answered.
    Failed {
        code: Option<SqlState>,
        detail: String,
    },
}

impl std::fmt::Display for SqlError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // The server's message, never the statement's parameters: a parameter may be a
            // secret.
            Self::Db(error) => match error.as_db_error() {
                Some(server) => {
                    write!(formatter, "{} ({})", server.message(), server.code().code())
                }
                None => write!(formatter, "{error}"),
            },
            Self::Closed => formatter.write_str("the unit of work was abandoned"),
            Self::Silent(bound) => {
                write!(formatter, "the database did not answer in {bound:?}")
            }
            Self::Unanswered(lost) => write!(
                formatter,
                "the database did not answer the commit, and may have kept what the unit of work \
                 did: {lost}"
            ),
            Self::Failed { detail, .. } => {
                write!(
                    formatter,
                    "a statement of the unit of work failed: {detail}"
                )
            }
        }
    }
}

impl std::error::Error for SqlError {}

impl From<tokio_postgres::Error> for SqlError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Db(error)
    }
}

impl SqlError {
    /// The SQLSTATE the database answered, when it answered one.
    pub fn code(&self) -> Option<&SqlState> {
        match self {
            Self::Db(error) => error.code(),
            Self::Closed | Self::Silent(_) | Self::Unanswered(_) => None,
            Self::Failed { code, .. } => code.as_ref(),
        }
    }
}

impl From<SqlError> for DbError {
    fn from(error: SqlError) -> Self {
        if cancelled(&error) {
            return Self::Unavailable(format!(
                "a statement ran past its request's bound (`limits.request_timeout`) and was \
                 cancelled, its unit of work rolled back: {error}"
            ));
        }
        Self::Unavailable(error.to_string())
    }
}

impl From<tokio_postgres::Error> for DbError {
    fn from(error: tokio_postgres::Error) -> Self {
        SqlError::Db(error).into()
    }
}

/// What ends a unit of work without its result: the database, or the work's own refusal.
#[derive(Debug)]
pub enum Failure<E> {
    /// The database failed. One it could not serialize is run again, not answered.
    Db(SqlError),
    /// The work refused, with its own reason: nothing it did is kept.
    Refused(E),
}

impl<E> From<SqlError> for Failure<E> {
    fn from(error: SqlError) -> Self {
        Self::Db(error)
    }
}

impl<E> From<tokio_postgres::Error> for Failure<E> {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Db(error.into())
    }
}

/// Whether the database rolled the transaction back for a reason that running it again cures:
/// it could not be serialized with another, or was the victim of a deadlock.
pub fn again(error: &SqlError) -> bool {
    matches!(
        error.code(),
        Some(code) if *code == SqlState::T_R_SERIALIZATION_FAILURE
            || *code == SqlState::T_R_DEADLOCK_DETECTED
    )
}

/// Whether the database cancelled the statement, as a request's `statement_timeout` does: the
/// unit is unavailable, and never run again, since the bound it ran past is the request's whole.
pub fn cancelled(error: &SqlError) -> bool {
    error.code() == Some(&SqlState::QUERY_CANCELED)
}

/// Bounds the statements of `unit` by the bound of the request this thread runs, when it runs one
/// ([`permguard_core::statement_bound`]): for the rest of the unit, never past it.
fn bound_statements(unit: &Unit) -> Result<(), SqlError> {
    match permguard_core::statement_bound::current() {
        Some(bound) => unit.set(&format!(
            "SET LOCAL statement_timeout = {}",
            bound.as_millis().max(1)
        )),
        None => Ok(()),
    }
}

/// Whether this thread runs a task of a multi-thread runtime: one of its workers, which the
/// runtime can be moved off while the thread blocks.
fn on_worker() -> bool {
    tokio::task::try_id().is_some()
        && tokio::runtime::Handle::try_current().is_ok_and(|handle| {
            handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        })
}

/// Runs `wait`, which blocks until the database or the pool answers, holding no worker of the
/// runtime: on a worker, the worker's other tasks move to another thread for as long as it
/// waits. A database that accepts and never answers would otherwise hold every worker, and the
/// listeners they drive, health and readiness among them (BUG-0382).
pub fn blocking<T>(wait: impl FnOnce() -> T) -> T {
    if on_worker() {
        tokio::task::block_in_place(wait)
    } else {
        wait()
    }
}

/// Runs `work`, which calls the synchronous client, where the client may block: on this thread
/// when it drives no asynchronous task or is a worker the runtime moves off ([`blocking`]), and
/// on a thread of its own otherwise. The client blocks on a runtime it owns, which a thread
/// still inside a runtime may not do; the caller's thread waits either way, as it waits on a
/// file. `None` when no thread could be had for it, or the work panicked.
fn apart<T: Send>(work: impl FnOnce() -> T + Send) -> Option<T> {
    if tokio::runtime::Handle::try_current().is_err() {
        return Some(work());
    }
    if on_worker() {
        return tokio::task::block_in_place(|| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).ok()
        });
    }
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("permguard-postgres".to_owned())
            .spawn_scoped(scope, work)
            .ok()?
            .join()
            .ok()
    })
}

/// How often a statement waiting on the server checks its client is still connected.
const CONNECTION_CHECK: Duration = Duration::from_secs(5);
/// The first server version, as `server_version_num`, that checks it: PostgreSQL 14.
const CONNECTION_CHECK_SINCE: i32 = 140_000;

/// What [`apart`] answers when the work was not run to its end.
fn no_thread() -> DbError {
    DbError::Unavailable("no thread could run the work on the database".to_owned())
}

thread_local! {
    /// The units of work open on this thread, the innermost last, each with the pool it is on.
    static OPEN: std::cell::RefCell<Vec<(usize, Arc<Unit>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

thread_local! {
    /// The leases the work of this thread runs under, each with the pool it is on: every unit of
    /// work the thread opens on that pool checks it first (decision E27).
    static FENCES: std::cell::RefCell<Vec<(usize, crate::lease::Lease)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// A lease made the fence of this thread's units of work until this is dropped
/// ([`Database::fenced`]).
pub struct Fenced {
    pool: usize,
}

impl Drop for Fenced {
    fn drop(&mut self) {
        FENCES.with(|fences| {
            let mut fences = fences.borrow_mut();
            if let Some(at) = fences.iter().rposition(|(pool, _)| *pool == self.pool) {
                fences.remove(at);
            }
        });
    }
}

/// A channel listened on ([`Database::listen`]); dropping it stops listening.
pub struct Listening {
    stopped: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Listening {
    fn drop(&mut self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A unit of work made the thread's own until this is dropped ([`Database::enter`]).
pub struct Entered {
    pool: usize,
}

impl Drop for Entered {
    fn drop(&mut self) {
        OPEN.with(|open| {
            let mut open = open.borrow_mut();
            if let Some(at) = open.iter().rposition(|(pool, _)| *pool == self.pool) {
                open.remove(at);
            }
        });
    }
}

/// The connections of one process to one database.
#[derive(Clone)]
pub struct Database {
    pool: Arc<Pool>,
}

struct Pool {
    config: Config,
    /// The connections, free and open, and who waits for one: one lock, so a connection given
    /// back is never missed by a taker about to wait.
    slots: Mutex<Slots>,
    /// Told when a connection comes back, is closed, or a taker gives up its turn.
    returned: Condvar,
    /// Where the numbers go; a handle that may hold nothing.
    metrics: Mutex<Metrics>,
    /// The queue of the work of this pool that waits for a scope held across units of work:
    /// one waits on the database at a time, so waiting holds no more than one connection.
    queued: Mutex<()>,
    /// The scopes a unit of work of this pool holds, or waits for on the database: of the units
    /// of this pool that take one scope, one waits on the database at a time, holding one
    /// connection, and the others wait here, holding none, so waiting for a scope never takes
    /// the connections the pool's other work needs (D-WP83-9). They wait in the order they came,
    /// so none waits behind every later one.
    scopes: Mutex<ScopeTurns>,
    /// Told when a unit of work gives its scope back.
    scope_given_back: Condvar,
    /// The connection readiness asks the database on, apart from the work's: a pool every
    /// connection of which is busy is a database that answers (WP-29.1).
    health: Mutex<Option<Client>>,
}

/// The turns of a pool's units of work at each scope, in the order they were asked: the first of
/// a scope's holds it.
#[derive(Default)]
struct ScopeTurns {
    next: u64,
    queues: std::collections::HashMap<String, std::collections::VecDeque<u64>>,
}

impl ScopeTurns {
    /// The turn `ticket` leaves `scope`'s queue, held or given up.
    fn leave(&mut self, scope: &str, ticket: u64) {
        if let Some(queue) = self.queues.get_mut(scope) {
            queue.retain(|turn| *turn != ticket);
            if queue.is_empty() {
                self.queues.remove(scope);
            }
        }
    }

    fn holds(&self, scope: &str, ticket: u64) -> bool {
        self.queues
            .get(scope)
            .and_then(std::collections::VecDeque::front)
            == Some(&ticket)
    }
}

/// A unit of work's turn at a scope in its pool: the scope given back when dropped.
struct ScopeTurn {
    pool: Arc<Pool>,
    scope: String,
    ticket: u64,
}

impl Drop for ScopeTurn {
    fn drop(&mut self) {
        self.pool
            .scopes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .leave(&self.scope, self.ticket);
        self.pool.scope_given_back.notify_all();
    }
}

/// The pool's connections and its takers' turns.
#[derive(Default)]
struct Slots {
    /// The connections that are open and free.
    free: Vec<Client>,
    /// How many connections are open, free or in use.
    open: usize,
    /// The takers that wait, by turn, oldest first: a connection given back goes to the oldest,
    /// never to a taker that came after it, so no taker is starved by others that give back and
    /// take again at once.
    waiting: std::collections::VecDeque<u64>,
    /// The turn the next taker gets.
    next: u64,
}

impl Pool {
    fn slots(&self) -> std::sync::MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives `client` back: a closed one is closed apart and its place freed.
    fn give_back(&self, client: Client) {
        if client.is_closed() {
            self.forget(client);
            return;
        }
        self.slots().free.push(client);
        self.returned.notify_all();
    }

    /// Closes `client` apart and frees its place in the pool.
    fn forget(&self, client: Client) {
        // Closing a connection is the client's work too.
        let _ = apart(move || drop(client));
        self.slots().open -= 1;
        self.returned.notify_all();
    }
}

impl std::fmt::Debug for Database {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Database")
            .field("config", &self.pool.config)
            .finish_non_exhaustive()
    }
}

/// A connection taken from the pool, given back when dropped unless it was found broken or was
/// left inside a transaction.
struct Held {
    pool: Arc<Pool>,
    client: Option<Client>,
}

impl Held {
    /// Runs `ask` on the connection, its answer waited for within `bound`.
    fn ask<T: Send>(
        &mut self,
        bound: Bound,
        ask: impl AsyncFnOnce(&tokio_postgres::Client) -> Result<T, tokio_postgres::Error> + Send,
    ) -> Result<T, SqlError> {
        match self.client.as_mut() {
            Some(client) => apart(|| client.ask(bound, ask)).ok_or(SqlError::Closed)?,
            None => Err(SqlError::Closed),
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            self.pool.give_back(client);
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // Every client closed apart, the readiness one too: a client blocks on its runtime as it
        // closes, which panics inside an asynchronous task, as a start refused after its backend
        // was opened drops it (BUG-0368).
        let free = std::mem::take(
            &mut self
                .slots
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .free,
        );
        let health = self
            .health
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let _ = apart(move || drop((free, health)));
    }
}

/// What a unit of work waits for before it reads anything: its turn at a table that holds no row
/// and is locked for this alone. Units side by side run together; a unit alone runs when they
/// ended, and they after it.
///
/// A unit alone is `SERIALIZABLE`, as every unit that takes no turn is. Units side by side are
/// `READ COMMITTED`: what only a unit alone writes stays as it is while they run, whatever
/// statement reads it, and a rule between two of them is kept by a lock each takes before the
/// statement that reads what the rule judges, which then reads what the other committed.
/// Serializability would keep no rule more, and would run again every two that overlap on a table
/// small enough to be read whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Turn {
    table: &'static str,
    alone: bool,
}

impl Turn {
    /// A turn at `table` beside every other that is not alone.
    pub const fn side_by_side(table: &'static str) -> Self {
        Self {
            table,
            alone: false,
        }
    }

    /// A turn at `table` beside no other.
    pub const fn alone(table: &'static str) -> Self {
        Self { table, alone: true }
    }

    fn isolation(self) -> Isolation {
        if self.alone {
            Isolation::Serializable
        } else {
            Isolation::ReadCommitted
        }
    }

    /// The lock that is this turn: `ROW SHARE` conflicts with `EXCLUSIVE` and not with itself.
    fn statement(self) -> String {
        let mode = if self.alone { "EXCLUSIVE" } else { "ROW SHARE" };
        format!("LOCK TABLE {} IN {mode} MODE", self.table)
    }
}

/// How a transaction reads what others commit while it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Isolation {
    Serializable,
    ReadCommitted,
}

/// What a unit of work does before the work it is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum First<'a> {
    Reads,
    /// Takes this scope, and holds it to its end.
    Holds(&'a str),
    /// Waits for this turn.
    Takes(Turn),
}

/// One unit of work: a transaction that is open on a connection of its own, until it is
/// committed or dropped. Everything a store does of one operation it does through the unit it
/// is given; a unit dropped without a commit keeps nothing.
///
/// It is a value with no borrow in it, so the mutation engine can hand it to a domain write
/// inside the token the write takes (`Applying::unit`, iteration 03 decision E23).
pub struct Unit {
    held: Mutex<Held>,
    /// The turn the transaction took, held to its end.
    turn: std::sync::OnceLock<Turn>,
    /// Whether the transaction was ended, by a commit or a rollback.
    ended: std::sync::atomic::AtomicBool,
    /// What the first statement that failed was answered. The database then keeps nothing of
    /// the transaction, and answers a `COMMIT` of it by undoing it without a word: the unit
    /// remembers, so that its commit says what happened.
    failed: Mutex<Option<(Option<SqlState>, String)>>,
}

impl std::fmt::Debug for Unit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Unit")
    }
}

impl Unit {
    fn begin(mut held: Held, isolation: Isolation) -> Result<Self, SqlError> {
        let statement = match isolation {
            Isolation::Serializable => "BEGIN ISOLATION LEVEL SERIALIZABLE",
            Isolation::ReadCommitted => "BEGIN ISOLATION LEVEL READ COMMITTED",
        };
        held.ask(AT_ONCE, async |client| {
            client.batch_execute(statement).await
        })?;
        Ok(Self {
            held: Mutex::new(held),
            turn: std::sync::OnceLock::new(),
            ended: std::sync::atomic::AtomicBool::new(false),
            failed: Mutex::new(None),
        })
    }

    /// Waits for `turn`, `wait` at most, as the first thing the unit does: neither statement
    /// reads, so the unit reads from after the wait.
    fn take_turn(&self, turn: Turn, wait: Duration) -> Result<(), DbError> {
        self.set(&format!(
            "SET LOCAL lock_timeout = {}",
            wait.as_millis().max(1)
        ))?;
        let lock = turn.statement();
        match self.with(Bound::Beyond(wait), async |client| {
            client.batch_execute(&lock).await
        }) {
            Err(error) if error.code() == Some(&SqlState::LOCK_NOT_AVAILABLE) => {
                return Err(DbError::NoTurn { turn, waited: wait });
            }
            taken => taken?,
        }
        self.turn.get_or_init(|| turn);
        Ok(self.set("SET LOCAL lock_timeout = 0")?)
    }

    /// What a statement of the unit failed with, when the database could not serialize it with
    /// another's or chose it as a deadlock's victim: a failure running the unit again cures.
    fn raced(&self) -> Option<SqlError> {
        let failed = self.failed.lock().unwrap_or_else(PoisonError::into_inner);
        let (code, detail) = failed.as_ref()?;
        let error = SqlError::Failed {
            code: code.clone(),
            detail: detail.clone(),
        };
        again(&error).then_some(error)
    }

    /// Runs `ask` on the unit's connection, its answer waited for within `bound`.
    fn with<T>(
        &self,
        bound: Bound,
        ask: impl AsyncFnOnce(&tokio_postgres::Client) -> Result<T, tokio_postgres::Error> + Send,
    ) -> Result<T, SqlError>
    where
        T: Send,
    {
        let answered = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ask(bound, ask);
        if let Err(error) = &answered {
            let mut failed = self.failed.lock().unwrap_or_else(PoisonError::into_inner);
            if failed.is_none() {
                *failed = Some((error.code().cloned(), error.to_string()));
            }
        }
        answered
    }

    /// Runs a statement and answers how many rows it changed.
    pub fn execute(
        &self,
        statement: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<u64, SqlError> {
        self.with(Bound::Server, async |client| {
            client.execute(statement, parameters).await
        })
    }

    /// Runs a query and answers its rows.
    pub fn query(
        &self,
        statement: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, SqlError> {
        self.with(Bound::Server, async |client| {
            client.query(statement, parameters).await
        })
    }

    /// Runs a query that answers one row or none.
    pub fn query_opt(
        &self,
        statement: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<Option<Row>, SqlError> {
        self.with(Bound::Server, async |client| {
            client.query_opt(statement, parameters).await
        })
    }

    /// Runs a query that answers exactly one row.
    pub fn query_one(
        &self,
        statement: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<Row, SqlError> {
        self.with(Bound::Server, async |client| {
            client.query_one(statement, parameters).await
        })
    }

    /// Runs statements that take no parameter, one after another.
    pub fn batch_execute(&self, statements: &str) -> Result<(), SqlError> {
        self.with(Bound::Server, async |client| {
            client.batch_execute(statements).await
        })
    }

    /// Runs a statement the server answers at once.
    fn set(&self, statement: &str) -> Result<(), SqlError> {
        self.with(AT_ONCE, async |client| {
            client.batch_execute(statement).await
        })
    }

    /// Marks a point the unit can go back to with [`Unit::back_to`], keeping what came before.
    pub fn mark(&self, name: &str) -> Result<(), SqlError> {
        self.batch_execute(&format!("SAVEPOINT {name}"))
    }

    /// Undoes everything since [`Unit::mark`] of `name`; the unit goes on, a statement that
    /// failed since the mark undone with the rest. A unit the database could not serialize does
    /// not go on: nothing of it can be kept, whatever it goes back to.
    /// Neither does one whose connection is lost: it answers what lost it.
    pub fn back_to(&self, name: &str) -> Result<(), SqlError> {
        if let Some(failure) = self.failure()
            && (again(&failure) || self.lost())
        {
            return Err(failure);
        }
        *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = None;
        self.batch_execute(&format!("ROLLBACK TO SAVEPOINT {name}"))
    }

    /// Whether nothing more can be asked on the unit's connection.
    fn lost(&self) -> bool {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .client
            .as_ref()
            .is_none_or(Client::is_closed)
    }

    /// What the first statement that failed in the unit was answered, when one did.
    pub fn failure(&self) -> Option<SqlError> {
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .map(|(code, detail)| SqlError::Failed { code, detail })
    }

    /// Commits the unit: what it did is kept, all of it. Nothing is done through it afterwards.
    ///
    /// A unit one of whose statements failed is not committed: the database would undo it and
    /// say nothing, so the unit answers what that statement was answered.
    ///
    /// A commit the connection was lost at is [`SqlError::Unanswered`]: the unit may be kept.
    pub fn commit(&self) -> Result<(), SqlError> {
        if let Some(failure) = self.failure() {
            return Err(failure);
        }
        self.batch_execute("COMMIT").map_err(|error| match error {
            // Never asked: nothing of the unit is kept.
            SqlError::Closed => error,
            // The commit refused: the database kept nothing.
            SqlError::Db(ref said)
                if said.as_db_error().is_some() && !ends_the_connection(said) =>
            {
                error
            }
            // No answer, or the word of a server that ends the connection, which says nothing of
            // the commit: one shut down while it waits for a replica has made it.
            lost => SqlError::Unanswered(Box::new(lost)),
        })?;
        self.ended.store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }
}

impl Drop for Unit {
    fn drop(&mut self) {
        if self.ended.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        // Not committed: nothing is kept. A connection that cannot be rolled back is closed,
        // never given back inside a transaction.
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let rolled = held
            .ask(AT_ONCE, async |client| {
                client.batch_execute("ROLLBACK").await
            })
            .is_ok();
        if !rolled && let Some(client) = held.client.take() {
            // Closed apart, and its place in the pool given back.
            held.pool.forget(client);
        }
    }
}

/// A scope held by [`Database::hold_queued`]: the scope first let go, then the queue's turn.
pub struct Queued<'a> {
    _hold: Hold,
    _turn: std::sync::MutexGuard<'a, ()>,
}

/// A named scope held on a connection of its own, for as long as the value lives: of the
/// holders of one scope, on any instance, one holds it at a time and the others wait. What the
/// holder reads and writes under it, it does on that connection, each statement kept when it
/// is answered. The scope and the statements share the connection, so a holder whose
/// connection went holds nothing and writes nothing: it cannot write under a scope it lost.
pub struct Hold {
    held: Mutex<Held>,
}

impl std::fmt::Debug for Hold {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Hold")
    }
}

impl Hold {
    fn with<T: Send>(
        &self,
        bound: Bound,
        ask: impl AsyncFnOnce(&tokio_postgres::Client) -> Result<T, tokio_postgres::Error> + Send,
    ) -> Result<T, SqlError> {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ask(bound, ask)
    }

    /// Runs a statement the server answers at once.
    fn set(&self, statement: &str) -> Result<(), SqlError> {
        self.with(AT_ONCE, async |client| {
            client.batch_execute(statement).await
        })
    }

    /// Runs a statement and answers how many rows it changed.
    pub fn execute(
        &self,
        statement: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<u64, SqlError> {
        self.with(Bound::Server, async |client| {
            client.execute(statement, parameters).await
        })
    }

    /// Runs a query and answers its rows.
    pub fn query(
        &self,
        statement: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, SqlError> {
        self.with(Bound::Server, async |client| {
            client.query(statement, parameters).await
        })
    }

    /// Runs a query that answers one row or none.
    pub fn query_opt(
        &self,
        statement: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<Option<Row>, SqlError> {
        self.with(Bound::Server, async |client| {
            client.query_opt(statement, parameters).await
        })
    }

    /// The one value of the one row `statement` answers at once.
    fn query_one_value<T: for<'a> FromSql<'a> + Send>(
        &self,
        statement: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<T, SqlError> {
        self.with(AT_ONCE, async |client| {
            client
                .query_one(statement, parameters)
                .await
                .map(|row| row.get(0))
        })
    }

    /// Whether the scope is still held: its connection answers, and the server still grants it
    /// the advisory lock it took. A connection the network or the server dropped let it go.
    pub fn held(&self) -> bool {
        self.query_one_value::<i64>(
            "SELECT count(*) FROM pg_locks
             WHERE locktype = 'advisory' AND pid = pg_backend_pid() AND granted",
            &[],
        )
        .is_ok_and(|held| held > 0)
    }

    /// Asks the server to keep the connection alive as the client does: a holder or a waiter
    /// whose host died is told apart within half a minute, rather than after the kernel's own
    /// keepalive, two hours on Linux (iteration 03, X171; iteration 05, C12). From PostgreSQL
    /// 14, a statement waiting on the server also checks that its client is still there.
    fn keep_alive(&self) -> Result<(), SqlError> {
        self.set(&format!(
            "SET tcp_keepalives_idle = {}; SET tcp_keepalives_interval = {}; \
             SET tcp_keepalives_count = {KEEPALIVE_RETRIES}",
            KEEPALIVE_IDLE.as_secs(),
            KEEPALIVE_INTERVAL.as_secs(),
        ))?;
        let version: i32 =
            self.query_one_value("SELECT current_setting('server_version_num')::int", &[])?;
        if version >= CONNECTION_CHECK_SINCE {
            self.set(&format!(
                "SET client_connection_check_interval = {}",
                CONNECTION_CHECK.as_millis()
            ))?;
        }
        Ok(())
    }

    /// Who holds the advisory lock `key` names, as the server says it: its process, its
    /// application, its address and since when; or that the server does not say.
    fn holder_of(&self, key: &str) -> String {
        let asked = "SELECT a.pid, a.application_name, host(a.client_addr), a.backend_start::text
             FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
             WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1
               AND ((l.classid::bigint << 32) | l.objid::bigint) = hashtextextended($1, 0)
             LIMIT 1";
        let holder = self.with(AT_ONCE, async |client| {
            client.query_opt(asked, &[&key]).await
        });
        match holder {
            Ok(Some(row)) => {
                let pid: i32 = row.get(0);
                let application: Option<String> = row.get(1);
                let address: Option<String> = row.get(2);
                let since: Option<String> = row.get(3);
                format!(
                    "the server process {pid} of `{}` from {}, connected since {}",
                    application
                        .filter(|name| !name.is_empty())
                        .as_deref()
                        .unwrap_or("an unnamed client"),
                    address.as_deref().unwrap_or("a local socket"),
                    since.as_deref().unwrap_or("an unknown time"),
                )
            }
            // Let go meanwhile, or not shown to this role: the wait was still past its bound.
            Ok(None) | Err(_) => "a server process this role is not shown".to_owned(),
        }
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        // The scope is let go. A connection that cannot say it let it go is closed, which lets
        // it go, and is never given back holding it.
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let released = held
            .ask(AT_ONCE, async |client| {
                client
                    .batch_execute("SELECT pg_advisory_unlock_all()")
                    .await
            })
            .is_ok();
        if !released && let Some(client) = held.client.take() {
            held.pool.forget(client);
        }
    }
}

impl Database {
    /// The database `config` names, one connection opened to prove it answers.
    pub fn connect(config: Config) -> Result<Self, DbError> {
        if config.pool == 0 {
            return Err(DbError::Unavailable(
                "a pool of no connection serves nothing".to_owned(),
            ));
        }
        // A schema's name goes into the connection's options as it is: only a plain identifier.
        if let Some(schema) = &config.schema
            && !(schema.starts_with(|first: char| first.is_ascii_lowercase())
                && schema
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
        {
            return Err(DbError::Unavailable(format!(
                "`{schema}` is no schema name: lowercase letters, digits and `_`, a letter first"
            )));
        }
        let database = Self {
            pool: Arc::new(Pool {
                config,
                slots: Mutex::new(Slots::default()),
                returned: Condvar::new(),
                metrics: Mutex::new(Metrics::none()),
                queued: Mutex::new(()),
                scopes: Mutex::new(ScopeTurns::default()),
                scope_given_back: Condvar::new(),
                health: Mutex::new(None),
            }),
        };
        database.ready()?;
        Ok(database)
    }

    /// This database, counting its units of work in `metrics`.
    #[must_use]
    pub fn with_metrics(self, metrics: Metrics) -> Self {
        *self
            .pool
            .metrics
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = metrics;
        self
    }

    fn metrics(&self) -> Metrics {
        self.pool
            .metrics
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Counts a unit of work that ended `outcome`: `committed`, `refused` or `failed`.
    pub fn ended(&self, outcome: &str) {
        self.metrics()
            .count(&TRANSACTIONS, &[(labels::OUTCOME, outcome)]);
    }

    /// Counts a unit of work run again.
    pub fn retried(&self) {
        self.metrics().count(&RETRIES, &[]);
    }

    /// Opens one connection, within the configuration's wait.
    fn open(&self) -> Result<Client, DbError> {
        apart(|| Client::open(&self.pool.config)).ok_or_else(no_thread)?
    }

    /// Listens on `channel` on a connection of its own, and hands `heard` each payload the
    /// database notifies on it, until the answer is dropped (iteration 03, WP-28.4). A lost
    /// connection is told to `lost` and opened again after a pause: what was notified meanwhile
    /// is not heard, so what listens holds nothing that only a notification would bring.
    pub fn listen(
        &self,
        channel: &str,
        heard: Box<dyn Fn(&str) + Send + Sync>,
        lost: Box<dyn Fn(&DbError) + Send + Sync>,
    ) -> Result<Listening, DbError> {
        if channel.is_empty()
            || !channel
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(DbError::Unavailable(format!(
                "`{channel}` is no channel name: lowercase letters, digits and `_`"
            )));
        }
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (database, channel, stopping) =
            (self.clone(), channel.to_owned(), Arc::clone(&stopped));
        let thread = std::thread::Builder::new()
            .name(format!("pg-listen-{channel}"))
            .spawn(move || {
                let stopped = || stopping.load(std::sync::atomic::Ordering::SeqCst);
                while !stopped() {
                    let listened = database.open().and_then(|mut client| {
                        let listen = format!("LISTEN {channel}");
                        client.ask(AT_ONCE, async |client| client.batch_execute(&listen).await)?;
                        // Asked between two notifications too: some that never pause for the wait
                        // would keep a stopping process listening (BUG-0432).
                        while !stopped() {
                            if let Some(payload) = client.notified(Duration::from_millis(500))? {
                                heard(&payload);
                            }
                        }
                        Ok(())
                    });
                    if let Err(error) = listened {
                        lost(&error);
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            })
            .map_err(|error| DbError::Unavailable(format!("a listening thread: {error}")))?;
        Ok(Listening {
            stopped,
            thread: Some(thread),
        })
    }

    /// A connection, free or newly opened, taken in turn: a taker waits behind every taker that
    /// came before it, so one that gives a connection back and takes one again at once never
    /// starves the others of the pool past their wait, and a connection given back between a
    /// taker's look and its wait is never missed, the slots and the turns being one lock.
    fn take(&self) -> Result<Held, DbError> {
        let pool = &self.pool;
        let deadline = Instant::now() + pool.config.wait;
        let mut slots = pool.slots();
        let turn = slots.next;
        slots.next += 1;
        slots.waiting.push_back(turn);
        loop {
            if slots.waiting.front() == Some(&turn) {
                if let Some(client) = slots.free.pop() {
                    slots.waiting.pop_front();
                    drop(slots);
                    pool.returned.notify_all();
                    if client.is_closed() {
                        pool.forget(client);
                        slots = pool.slots();
                        slots.waiting.push_front(turn);
                        continue;
                    }
                    return Ok(Held {
                        pool: Arc::clone(pool),
                        client: Some(client),
                    });
                }
                if slots.open < pool.config.pool {
                    slots.open += 1;
                    slots.waiting.pop_front();
                    drop(slots);
                    pool.returned.notify_all();
                    return match self.open() {
                        Ok(client) => Ok(Held {
                            pool: Arc::clone(pool),
                            client: Some(client),
                        }),
                        Err(error) => {
                            pool.slots().open -= 1;
                            pool.returned.notify_all();
                            Err(error)
                        }
                    };
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                slots.waiting.retain(|waiting| *waiting != turn);
                drop(slots);
                pool.returned.notify_all();
                return Err(DbError::Unavailable(format!(
                    "every one of the {} connections stayed in use for {:?}",
                    pool.config.pool, pool.config.wait
                )));
            }
            slots = blocking(|| {
                pool.returned
                    .wait_timeout(slots, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
            });
        }
    }

    /// Whether the database answers now: what readiness asks, on a connection of its own, never
    /// one of the work's, so a pool whose every connection is busy is not a database down. A
    /// connection that failed is closed, and the next ask opens another.
    pub fn ready(&self) -> Result<(), DbError> {
        let mut health = self
            .pool
            .health
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if health.is_none() {
            *health = Some(self.open()?);
        }
        let answered = match health.as_mut() {
            Some(client) => apart(|| {
                client.ask(AT_ONCE, async |client| {
                    client.simple_query("SELECT 1").await.map(|_| ())
                })
            })
            .ok_or_else(no_thread)
            .and_then(|answered| answered.map_err(DbError::from)),
            None => Err(DbError::Unavailable("no connection".to_owned())),
        };
        if answered.is_err()
            && let Some(client) = health.take()
        {
            // Closed apart: a client blocks on its runtime as it closes.
            let _ = apart(move || drop(client));
        }
        answered
    }

    /// Opens one `SERIALIZABLE` unit of work for a caller that ends it itself: the mutation
    /// engine, which commits the unit a domain wrote in.
    pub fn begin(&self) -> Result<Arc<Unit>, DbError> {
        let unit = Arc::new(Unit::begin(self.take()?, Isolation::Serializable)?);
        bound_statements(&unit)?;
        self.fence(&unit)?;
        Ok(unit)
    }

    /// [`Database::begin`], the unit first waiting for `turn`.
    pub fn begin_in_turn(&self, turn: Turn) -> Result<Arc<Unit>, DbError> {
        let unit = Arc::new(Unit::begin(self.take()?, turn.isolation())?);
        unit.take_turn(turn, self.turn_wait())?;
        bound_statements(&unit)?;
        self.fence(&unit)?;
        Ok(unit)
    }

    /// How long a [`Turn`] is waited for: as a scope is, and for half of the request's bound at
    /// most when a request waits, so that the refusal is answered before the request ends.
    fn turn_wait(&self) -> Duration {
        let wait = self.pool.config.scope_wait;
        permguard_core::statement_bound::current().map_or(wait, |bound| wait.min(bound / 2))
    }

    /// Opens one `READ COMMITTED` unit of work for a caller that ends it itself: a subsystem's
    /// gate, whose holder waits for the one before it and then reads what that one committed.
    pub fn begin_read_committed(&self) -> Result<Arc<Unit>, DbError> {
        let unit = Arc::new(Unit::begin(self.take()?, Isolation::ReadCommitted)?);
        bound_statements(&unit)?;
        self.fence(&unit)?;
        Ok(unit)
    }

    /// Makes `lease` the fence of every unit of work this thread opens on this database until
    /// the answer is dropped (decision E27): each checks, first, that the lease is still this
    /// holding, and keeps it so until it ends, so a unit commits only while the lease was held.
    /// What a single job does on its own thread is written under its lease, or not at all.
    #[must_use]
    pub fn fenced(&self, lease: crate::lease::Lease) -> Fenced {
        let pool = self.identity();
        FENCES.with(|fences| fences.borrow_mut().push((pool, lease)));
        Fenced { pool }
    }

    /// Checks, in `unit`, the lease this thread's work runs under on this database, if any.
    fn fence(&self, unit: &Unit) -> Result<(), DbError> {
        let pool = self.identity();
        let Some(lease) = FENCES.with(|fences| {
            fences
                .borrow()
                .iter()
                .rev()
                .find(|(of, _)| *of == pool)
                .map(|(_, lease)| lease.clone())
        }) else {
            return Ok(());
        };
        match crate::lease::held(unit, &lease, ()) {
            Ok(()) => Ok(()),
            Err(Failure::Refused(())) => Err(DbError::Fenced(lease.name)),
            Err(Failure::Db(error)) => Err(error.into()),
        }
    }

    /// This pool's turn at `scope`, waited for in the process within `wait`, holding no
    /// connection, after every turn asked before it: given back when the answer is dropped. The
    /// scope itself is then taken on the database, where the other instances' units wait for it.
    fn scope_turn(&self, scope: &str, wait: Duration) -> Result<ScopeTurn, DbError> {
        let deadline = Instant::now() + wait;
        let mut turns = self
            .pool
            .scopes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ticket = turns.next;
        turns.next += 1;
        turns
            .queues
            .entry(scope.to_owned())
            .or_default()
            .push_back(ticket);
        while !turns.holds(scope, ticket) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                turns.leave(scope, ticket);
                drop(turns);
                self.pool.scope_given_back.notify_all();
                return Err(DbError::Unavailable(format!(
                    "the scope `{scope}` stayed held in this process for {wait:?}"
                )));
            }
            turns = self
                .pool
                .scope_given_back
                .wait_timeout(turns, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        Ok(ScopeTurn {
            pool: Arc::clone(&self.pool),
            scope: scope.to_owned(),
            ticket,
        })
    }

    /// Takes the scope `scope` on a connection of its own and holds it until the answer is
    /// dropped, waiting for the holder before it: for work that spans more than one unit of
    /// work and must be one holder's at a time, on whatever instance. The wait is bounded by
    /// the configuration's `scope_wait`: past it the answer is unavailable, naming the scope and
    /// the process that holds it.
    pub fn hold(&self, scope: &str) -> Result<Hold, DbError> {
        self.hold_within(scope, self.pool.config.scope_wait)
    }

    /// [`Database::hold`], waited for `wait` at most rather than the configuration's
    /// `scope_wait`: for a holder whose wait has a bound of its own, a backup's barrier draining
    /// the operations in flight.
    pub fn hold_for(&self, scope: &str, wait: Duration) -> Result<Hold, DbError> {
        self.hold_within(scope, wait)
    }

    fn hold_within(&self, scope: &str, wait: Duration) -> Result<Hold, DbError> {
        let hold = Hold {
            held: Mutex::new(self.take()?),
        };
        hold.keep_alive()?;
        let key = self.scope_key(scope);
        // The bound is the wait's alone: what the holder then does on the connection waits as
        // any statement does.
        hold.set(&format!("SET lock_timeout = {}", wait.as_millis().max(1)))?;
        let taken = hold.with(Bound::Beyond(wait), async |client| {
            client
                .execute("SELECT pg_advisory_lock(hashtextextended($1, 0))", &[&key])
                .await
        });
        // Asked whatever the lock was answered, for the connection may go back to the pool. Its own
        // failure is told only when the lock was taken: on a connection the lock's wait ended, it
        // says nothing of why.
        let reset = hold.set("RESET lock_timeout");
        match taken {
            Ok(_) => {
                reset?;
                Ok(hold)
            }
            Err(error) if error.code() == Some(&SqlState::LOCK_NOT_AVAILABLE) => {
                Err(DbError::Unavailable(format!(
                    "the scope `{scope}` stayed held for {wait:?} by {}",
                    hold.holder_of(&key)
                )))
            }
            Err(error) => Err(error.into()),
        }
    }

    /// [`Database::hold`] taken alone and waited for `wait` at most: `None` when another holder,
    /// alone or shared, still has the scope then. Its connection asks the server to tell a
    /// holder that is gone within half a minute, so a holder whose host died lets the scope go
    /// rather than holding it until the server's own keepalives notice (iteration 03, X171).
    pub fn try_hold(&self, scope: &str, wait: Duration) -> Result<Option<Hold>, DbError> {
        blocking(|| self.try_hold_here(scope, wait))
    }

    fn try_hold_here(&self, scope: &str, wait: Duration) -> Result<Option<Hold>, DbError> {
        let hold = Hold {
            held: Mutex::new(self.take()?),
        };
        hold.keep_alive()?;
        let deadline = Instant::now() + wait;
        let key = self.scope_key(scope);
        loop {
            let taken: bool = hold.query_one_value(
                "SELECT pg_try_advisory_lock(hashtextextended($1, 0))",
                &[&key],
            )?;
            if taken {
                return Ok(Some(hold));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// [`Database::hold`], taken in this pool's queue: of the work of this pool that waits for a
    /// scope, one waits on the database at a time, holding one connection, and the others wait
    /// in the process, holding none. The answer holds the scope and the queue's turn.
    pub fn hold_queued(&self, scope: &str) -> Result<Queued<'_>, DbError> {
        let turn = blocking(|| {
            self.pool
                .queued
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        });
        Ok(Queued {
            _hold: self.hold_within(scope, self.pool.config.scope_wait / 2)?,
            _turn: turn,
        })
    }

    /// The key the database holds `scope` under: the scope within the schema the tables live
    /// in, so two deployments in one database, each its own schema, never hold each other's
    /// scopes; an advisory lock is the database's, whatever schema asks for it (WP-29.2).
    pub fn scope_key(&self, scope: &str) -> String {
        match &self.pool.config.schema {
            Some(schema) => format!("{schema}/{scope}"),
            None => scope.to_owned(),
        }
    }

    /// Whether this thread is inside a unit of work on this database.
    pub fn inside(&self) -> bool {
        self.entered().is_some()
    }

    fn identity(&self) -> usize {
        Arc::as_ptr(&self.pool) as usize
    }

    /// Makes `unit` this thread's unit of work on this database until the answer is dropped:
    /// everything a store of this database does on this thread meanwhile, a read or a change,
    /// it does inside `unit`. An operation's domain write thereby reads what it wrote, and
    /// every store it changes changes with it or not at all.
    #[must_use]
    pub fn enter(&self, unit: &Arc<Unit>) -> Entered {
        let pool = self.identity();
        OPEN.with(|open| open.borrow_mut().push((pool, Arc::clone(unit))));
        Entered { pool }
    }

    /// The unit of work this thread is inside on this database, when it is inside one.
    fn entered(&self) -> Option<Arc<Unit>> {
        let pool = self.identity();
        OPEN.with(|open| {
            open.borrow()
                .iter()
                .rev()
                .find(|(of, _)| *of == pool)
                .map(|(_, unit)| Arc::clone(unit))
        })
    }

    /// Runs `work` in one `SERIALIZABLE` unit of work and commits it. A unit the database could
    /// not serialize changed nothing and is run again; `work` may therefore run more than once
    /// and does everything inside the unit it is given. A refusal of `work` keeps nothing and
    /// is answered as it is.
    pub fn transaction<T, E>(
        &self,
        work: impl Fn(&Unit) -> Result<T, Failure<E>>,
    ) -> Result<Result<T, E>, DbError> {
        self.run(Isolation::Serializable, First::Reads, &work)
    }

    /// [`Database::transaction`] in `turn`, which each attempt waits for first and whose isolation
    /// the unit has ([`Turn`]). Inside a unit of work of this thread that holds `turn`, `work` is
    /// part of that unit; inside one that does not, nothing is run: the unit has read already, and
    /// would do beside the others what is done in its turn.
    pub fn transaction_in_turn<T, E>(
        &self,
        turn: Turn,
        work: impl Fn(&Unit) -> Result<T, Failure<E>>,
    ) -> Result<Result<T, E>, DbError> {
        self.run(turn.isolation(), First::Takes(turn), &work)
    }

    /// Runs `work` in one unit of work that holds `scope` from its first statement to its end:
    /// of the units that take one scope, one runs at a time, and each sees what the ones before
    /// it committed. For a rule the rows do not state, and for work that many do at once on one
    /// row, where running it again and again would cost more than waiting in turn.
    ///
    /// The unit is at `READ COMMITTED`, not `SERIALIZABLE`: a serializable transaction reads
    /// from the moment of its first statement, which is the statement that waits for the scope,
    /// so it would decide on what was there before the holder it waited for committed.
    pub fn under_scope<T, E>(
        &self,
        scope: &str,
        work: impl Fn(&Unit) -> Result<T, Failure<E>>,
    ) -> Result<Result<T, E>, DbError> {
        self.run(Isolation::ReadCommitted, First::Holds(scope), &work)
    }

    fn run<T, E>(
        &self,
        isolation: Isolation,
        first: First<'_>,
        work: &dyn Fn(&Unit) -> Result<T, Failure<E>>,
    ) -> Result<Result<T, E>, DbError> {
        blocking(|| self.run_here(isolation, first, work))
    }

    fn run_here<T, E>(
        &self,
        isolation: Isolation,
        first: First<'_>,
        work: &dyn Fn(&Unit) -> Result<T, Failure<E>>,
    ) -> Result<Result<T, E>, DbError> {
        // Inside a unit of work of this thread, the work is part of it: it is not committed
        // here and not run again. What it refuses keeps nothing, as when it runs alone: the
        // unit goes back to where the work began, and goes on from there.
        if let Some(unit) = self.entered() {
            let joins = match first {
                First::Reads => true,
                First::Holds(_) => false,
                First::Takes(turn) => unit.turn.get() == Some(&turn),
            };
            if !joins {
                return Err(DbError::Unavailable(
                    "a scope or a turn is not taken inside a unit of work".to_owned(),
                ));
            }
            unit.mark(JOINED)?;
            return match work(&unit) {
                Ok(value) => {
                    unit.batch_execute(&format!("RELEASE SAVEPOINT {JOINED}"))?;
                    Ok(Ok(value))
                }
                // A refusal that follows a statement the database could not serialize is that
                // failure's: the unit it joined is run again, not kept without it (BUG-0433).
                Err(Failure::Refused(_)) if let Some(raced) = unit.raced() => Err(raced.into()),
                Err(Failure::Refused(refusal)) => {
                    unit.back_to(JOINED)?;
                    Ok(Err(refusal))
                }
                Err(Failure::Db(error)) => Err(error.into()),
            };
        }
        {
            let (scope, turn) = match first {
                First::Reads => (None, None),
                First::Holds(scope) => (Some(scope), None),
                First::Takes(turn) => (None, Some(turn)),
            };
            // A scoped unit takes its place in this process first, holding no connection.
            let _turn = scope
                .map(|scope| self.scope_turn(scope, self.pool.config.scope_wait))
                .transpose()?;
            let mut last = None;
            // As an operation does (X113): a unit of work that keeps losing to others stops
            // racing them and queues, in this process first, then across the instances, for
            // the attempts it has left; a scoped one waits on its scope already.
            let mut queued = None;
            for attempt in 1..=ATTEMPTS {
                let attempted = (|| {
                    let unit = Arc::new(Unit::begin(
                        self.take().map_err(|error| Failure::Refused(Err(error)))?,
                        isolation,
                    )?);
                    if let Some(scope) = scope {
                        // Waited for within the bound, which then lets the work's own
                        // statements wait as any statement does.
                        let (key, wait) = (self.scope_key(scope), self.pool.config.scope_wait);
                        unit.set(&format!(
                            "SET LOCAL lock_timeout = {}",
                            wait.as_millis().max(1)
                        ))?;
                        match unit.with(Bound::Beyond(wait), async |client| {
                            client
                                .execute(
                                    "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                                    &[&key],
                                )
                                .await
                        }) {
                            Err(error) if error.code() == Some(&SqlState::LOCK_NOT_AVAILABLE) => {
                                return Err(Failure::Refused(Err(DbError::Unavailable(format!(
                                    "the scope `{scope}` stayed held for {wait:?}"
                                )))));
                            }
                            taken => taken?,
                        };
                        unit.set("SET LOCAL lock_timeout = 0")?;
                    }
                    if let Some(turn) = turn {
                        unit.take_turn(turn, self.turn_wait())
                            .map_err(|error| Failure::Refused(Err(error)))?;
                    }
                    // A request's bound from here, once the scope is held: it never shortens
                    // the scope's wait, nor changes how a scope held too long is refused.
                    bound_statements(&unit)?;
                    // Under a lease, the unit is written only while the lease is this holding.
                    self.fence(&unit)
                        .map_err(|error| Failure::Refused(Err(error)))?;
                    // The unit is this thread's while the work runs: a store the work calls
                    // reads and writes in it, on its connection, and is kept or not with it.
                    let inside = self.enter(&unit);
                    let mut worked = work(&unit);
                    drop(inside);
                    // A refusal that follows a statement the database could not serialize is
                    // that failure's, and the unit is run again (BUG-0433).
                    if matches!(worked, Err(Failure::Refused(_)))
                        && let Some(raced) = unit.raced()
                    {
                        worked = Err(Failure::Db(raced));
                    }
                    let value = worked.map_err(|failure| match failure {
                        Failure::Db(error) => Failure::Db(error),
                        Failure::Refused(refusal) => Failure::Refused(Ok(refusal)),
                    })?;
                    unit.commit()?;
                    Ok::<T, Failure<Result<E, DbError>>>(value)
                })();
                match attempted {
                    Ok(value) => {
                        self.ended("committed");
                        return Ok(Ok(value));
                    }
                    Err(Failure::Refused(Ok(refusal))) => {
                        self.ended("refused");
                        return Ok(Err(refusal));
                    }
                    Err(Failure::Refused(Err(unavailable))) => {
                        self.ended("failed");
                        return Err(unavailable);
                    }
                    Err(Failure::Db(error)) if again(&error) => {
                        self.retried();
                        last = Some(error);
                        if scope.is_none() && attempt >= OPTIMISTIC && queued.is_none() {
                            queued = Some(self.hold_queued(QUEUE)?);
                        } else {
                            std::thread::sleep(pause(attempt));
                        }
                    }
                    Err(Failure::Db(error)) => {
                        self.ended("failed");
                        return Err(error.into());
                    }
                }
            }
            self.ended("failed");
            Err(DbError::Unavailable(format!(
                "a unit of work could not be serialized in {ATTEMPTS} attempts: {}",
                last.map_or_else(String::new, |error| error.to_string())
            )))
        }
    }

    /// Runs `work` as [`Self::transaction`] does, for work that has no refusal of its own.
    pub fn write<T>(&self, work: impl Fn(&Unit) -> Result<T, SqlError>) -> Result<T, DbError> {
        match self
            .transaction::<T, std::convert::Infallible>(|unit| work(unit).map_err(Failure::Db))?
        {
            Ok(value) => Ok(value),
            Err(never) => match never {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ScopeTurns;

    /// BUG-0433 under load: a pool's units of work take a scope in the order they asked for it,
    /// so none waits behind every later one; one that gives up leaves the order of the others.
    #[test]
    fn the_turns_at_a_scope_are_taken_in_the_order_they_were_asked() {
        let mut turns = ScopeTurns::default();
        let tickets: Vec<u64> = (0..4)
            .map(|_| {
                let ticket = turns.next;
                turns.next += 1;
                turns
                    .queues
                    .entry("trail".to_owned())
                    .or_default()
                    .push_back(ticket);
                ticket
            })
            .collect();
        assert!(turns.holds("trail", tickets[0]));
        assert!(!turns.holds("trail", tickets[1]));
        // The third gives up while the first holds: the second is still next.
        turns.leave("trail", tickets[2]);
        turns.leave("trail", tickets[0]);
        assert!(turns.holds("trail", tickets[1]));
        turns.leave("trail", tickets[1]);
        assert!(turns.holds("trail", tickets[3]));
        turns.leave("trail", tickets[3]);
        assert!(
            turns.queues.is_empty(),
            "a scope no turn waits for is forgotten"
        );
    }
}
