// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Running blocking work under an async runtime, with a bound on how much of it there can be.
//!
//! # Why a bound, when `spawn_blocking` already exists
//!
//! A journal append is a write, an `fsync`, and a wait on a condition variable; a history replay is
//! a file scan; a policy evaluation is arithmetic. None of that yields, so none of it may run on a
//! runtime worker: a worker inside an `fsync` is a worker not polling anything, and enough of them
//! is a process whose health endpoint stops answering while its disk is busy.
//!
//! `tokio::task::spawn_blocking` moves the work off the workers, which is the first half. The half
//! it does not do is refuse. Its pool queues without limit, so a plane under more load than its
//! disk can take does not slow down — it accumulates, and every queued task holds whatever the
//! caller was holding. What looks like backpressure is a queue growing until memory decides.
//!
//! So the bound is here, and it is a bound on *concurrency*, not a queue: a permit is taken before
//! the work is handed over, and when none is free the caller is refused immediately with an error
//! it can return. Refusing is the honest answer — the plane is at capacity, saying so now is worth
//! more than saying it later — and it is fail-closed: no permit, no work, no answer invented.
//!
//! # Pools, so none starves another (TS-3, P5)
//!
//! A policy evaluation is CPU that does not yield; a decision record is an append and the group
//! flush that settles it; a load is a few reads of the ledger's state. Sharing one bound let a
//! stalled disk hold every permit while evaluations, which needed only a core, were refused — and,
//! under `required` evidence, let the records waiting for their flush take every permit the next
//! request's load needed. So each kind of work has its own permits:
//!
//! | Pool                      | Runs                                                     | Bound                                 |
//! | ------------------------- | -------------------------------------------------------- | ------------------------------------- |
//! | [`Blocking::evaluation`]  | policy evaluation                                        | the Host's cores, and a bounded queue |
//! | [`Blocking::evidence`]    | decision-record appends and the group flush they wait on | `max_blocking`, no queue              |
//! | [`Blocking::new`]         | ledger loads, temporal staging and replay                | `max_blocking`, no queue              |
//!
//! The Data Plane holds one of each for its process (`permguard_data_plane::blocking`).
//!
//! The evaluation pool runs as many evaluations as there are cores — more at once would only make
//! each slower — and lets a burst wait in a queue of its own size, each waiter no longer than its
//! request's deadline; past the queue it refuses at once. The disk pools keep their immediate
//! refusal: a disk that is not keeping up does not get faster by being queued for.
//!
//! # The store pools of the surfaces (req5 P1, P8, P10)
//!
//! A surface that serves the Control Plane's catalog and policy transfers, the Authority, Audit and
//! Inventory Planes, the Operations API, or the Peer API with a coordinator's peer sessions runs its store calls in a pool
//! of its own, [`Store`], of `max_blocking` slots and no queue: S3's exchange, a file's `fsync` and
//! a PostgreSQL statement all block, and a pool per surface keeps a slow store behind one from
//! holding another's, or the async workers every listener runs on. A full pool refuses at once;
//! the surface answers that refusal as its own budget answers one, `overloaded` (503), through
//! [`Refused::refusal`]. The work a request hands a store pool runs with the request's statement
//! bound ([`permguard_core::statement_bound`]), so a statement it makes ends with the request.
//!
//! # What it deliberately does not do
//!
//! It does not order anything. Ordering within a ledger is the journal's sequencer's job and stays
//! there; this only decides how many pieces of blocking work exist at once, across every ledger.
//! Two ledgers are unrelated and both may hold permits; two submissions to one ledger are ordered
//! by the sequencer whichever permit they got.

use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use permguard_core::metrics::{Label, Metric, Metrics, SECONDS as BUCKETS, labels};
use permguard_core::{ApiError, ErrorClass, codes};

pub use followed::{Followed, followed, hand_over};

mod followed;

/// The metrics of one pool.
#[derive(Debug)]
struct Instruments {
    /// What the pool's messages call its work.
    work: &'static str,
    in_flight: Metric,
    capacity: Metric,
    refused: Metric,
    seconds: Metric,
    /// How many wait for a slot, for a pool with a queue.
    queued: Option<Metric>,
}

/// The storage pool: disk work, refused at its bound.
static STORAGE: Instruments = Instruments {
    work: "blocking",
    // How many pieces of blocking work are in flight.
    in_flight: Metric::gauge(
        "permguard_blocking_in_flight",
        "Blocking operations currently running, against the configured bound.",
    ),
    // The bound itself, so a dashboard can draw the ceiling beside the line.
    capacity: Metric::gauge(
        "permguard_blocking_capacity",
        "How many blocking operations may run at once.",
    ),
    // Refusals. The number worth alerting on: it is the plane saying it is at capacity.
    refused: Metric::counter(
        "permguard_blocking_refused_total",
        "Blocking operations refused because the bound was reached.",
    ),
    // How long the work itself took, once it had a permit.
    seconds: Metric::histogram(
        "permguard_blocking_seconds",
        "How long one blocking operation ran.",
        BUCKETS,
    ),
    queued: None,
};

/// The evidence pool: decision records and the flush they wait on, refused at its bound.
static EVIDENCE: Instruments = Instruments {
    work: "evidence",
    in_flight: Metric::gauge(
        "permguard_evidence_in_flight",
        "Decision records being appended or waiting for their group flush.",
    ),
    capacity: Metric::gauge(
        "permguard_evidence_capacity",
        "How many decision records may be appended or awaiting their flush at once.",
    ),
    refused: Metric::counter(
        "permguard_evidence_refused_total",
        "Decision records refused because the evidence pool's bound was reached.",
    ),
    seconds: Metric::histogram(
        "permguard_evidence_seconds",
        "How long one decision record took to append and settle.",
        BUCKETS,
    ),
    queued: None,
};

/// The evaluation pool: CPU work, as many at once as the cores, a burst queued in front.
static EVALUATION: Instruments = Instruments {
    work: "evaluation",
    in_flight: Metric::gauge(
        "permguard_evaluation_in_flight",
        "Policy evaluations currently running, against the evaluation pool's size.",
    ),
    capacity: Metric::gauge(
        "permguard_evaluation_capacity",
        "How many policy evaluations may run at once.",
    ),
    refused: Metric::counter(
        "permguard_evaluation_refused_total",
        "Policy evaluations refused: the queue was full, or the request's deadline passed waiting.",
    ),
    seconds: Metric::histogram(
        "permguard_evaluation_seconds",
        "How long one policy evaluation ran, once it had a slot.",
        BUCKETS,
    ),
    queued: Some(Metric::gauge(
        "permguard_evaluation_queued",
        "Policy evaluations waiting for a slot.",
    )),
};

/// The store pools of the surfaces: store calls, refused at their bound, each series by its pool.
static STORE: Instruments = Instruments {
    work: "store",
    in_flight: Metric::gauge(
        "permguard_store_pool_in_flight",
        "Store calls a surface's pool is running, against its bound, by pool.",
    ),
    capacity: Metric::gauge(
        "permguard_store_pool_capacity",
        "How many store calls a surface's pool may run at once, by pool.",
    ),
    refused: Metric::counter(
        "permguard_store_pool_refused_total",
        "Requests a surface refused `overloaded` because its store pool was full, by pool.",
    ),
    seconds: Metric::histogram(
        "permguard_store_pool_seconds",
        "How long one store call ran in a surface's pool, once it had a slot, by pool.",
        BUCKETS,
    ),
    queued: None,
};

/// The surface a store pool serves: one pool each, so none holds another's slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Store {
    /// The Control Plane: its catalog, its policy transfers, its decision and event reads.
    ControlPlane,
    /// The Authority Plane's changes and token issuance.
    AuthorityPlane,
    /// The Audit Plane's reads.
    AuditPlane,
    /// The Inventory Plane's reads.
    InventoryPlane,
    /// The Operations API, `admin`: the Host's own operations.
    OperationsApi,
    /// The Peer API, `peer`: a coordinator's peer sessions, which write the membership store and
    /// append the records members ship, and the registrations and shipments it takes.
    PeerApi,
}

impl Store {
    /// Every kind, as many as a server's runtime is sized for
    /// ([`permguard_core::config::STORE_POOL_KINDS`]).
    const ALL: [Self; permguard_core::config::STORE_POOL_KINDS] = [
        Self::ControlPlane,
        Self::AuthorityPlane,
        Self::AuditPlane,
        Self::InventoryPlane,
        Self::OperationsApi,
        Self::PeerApi,
    ];

    /// The name its series and its log lines carry.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ControlPlane => "control-plane",
            Self::AuthorityPlane => "authority-plane",
            Self::AuditPlane => "audit-plane",
            Self::InventoryPlane => "inventory-plane",
            Self::OperationsApi => "operations-api",
            Self::PeerApi => "peer-api",
        }
    }

    /// The label every series of the pool carries.
    fn labels(self) -> &'static [Label<'static>] {
        const CONTROL: &[Label<'static>] = &[(labels::POOL, "control-plane")];
        const AUTHORITY: &[Label<'static>] = &[(labels::POOL, "authority-plane")];
        const AUDIT: &[Label<'static>] = &[(labels::POOL, "audit-plane")];
        const INVENTORY: &[Label<'static>] = &[(labels::POOL, "inventory-plane")];
        const OPERATIONS_API: &[Label<'static>] = &[(labels::POOL, "operations-api")];
        const PEER_API: &[Label<'static>] = &[(labels::POOL, "peer-api")];
        match self {
            Self::ControlPlane => CONTROL,
            Self::AuthorityPlane => AUTHORITY,
            Self::AuditPlane => AUDIT,
            Self::InventoryPlane => INVENTORY,
            Self::OperationsApi => OPERATIONS_API,
            Self::PeerApi => PEER_API,
        }
    }

    fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|store| *store == self)
            .unwrap_or_default()
    }
}

/// The process's store pools, one per surface, made at the first composition that asks.
static STORES: [OnceLock<Blocking>; permguard_core::config::STORE_POOL_KINDS] =
    [const { OnceLock::new() }; permguard_core::config::STORE_POOL_KINDS];

/// The process's pool for `store`: `max_blocking` slots, no queue, each piece of work bounded by
/// `limits.request_timeout` for its statements. One per process, however many spaces of a kind
/// the Host runs, as the Data Plane's disk pools are, so that the pools together ask the runtime
/// for no more threads than one of each.
pub fn store(store: Store, config: &permguard_core::Config, metrics: &Metrics) -> Blocking {
    STORES[store.index()]
        .get_or_init(|| {
            Blocking::store(store, config.max_blocking(), metrics.clone())
                .bounding_statements(config.limits().request_timeout())
        })
        .clone()
}

/// A pool for `store` of a test: the default bound, `max_blocking`'s, no statement bound and no
/// series, apart from the process's.
#[cfg(any(test, feature = "test-support"))]
pub fn for_tests(store: Store) -> Blocking {
    Blocking::store(
        store,
        permguard_core::config::default_max_blocking(),
        Metrics::none(),
    )
}

/// What a surface's tests prove of its store pool behind a slow store (req5 P1, P8, P10).
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    #![allow(clippy::expect_used)]

    use std::future::Future;
    use std::time::{Duration, Instant};

    use super::Blocking;

    /// What one request answered: its status and its body.
    pub type Answered = (u16, Vec<u8>);

    /// Proves that `ask`, a request of a surface whose store answers each call after `slow`,
    /// holds a thread of the surface's `pool` and never an async worker, on a runtime of two
    /// workers or fewer: as many requests at once as the pool holds take every slot; a task of the
    /// runtime runs meanwhile; one more is refused at once, 503 saying `shed`, never queued; each
    /// held one is answered, neither shed nor failed, once its store call returns, and every slot
    /// comes back.
    /// Called from a `#[tokio::test]`'s body, which runs on a thread of its own, never a worker.
    /// `shed` is what the surface's refusal of a full pool says: the pool's `overloaded` message
    /// in a Permguard refusal, `temporarily_unavailable` at a token endpoint, which says no more.
    pub async fn a_slow_store_holds_the_pool_and_never_the_workers<F, Fut>(
        pool: &Blocking,
        slow: Duration,
        shed: &str,
        ask: F,
    ) where
        F: Fn() -> Fut,
        Fut: Future<Output = Answered> + Send + 'static,
    {
        let bound = pool.capacity();
        let held: Vec<_> = (0..bound)
            .map(|_| {
                let asked = ask();
                tokio::spawn(async move {
                    let started = Instant::now();
                    (asked.await, started.elapsed())
                })
            })
            .collect();
        // The requests reach their store call, then the workers are free: a task of the runtime
        // runs at once. Asked first, so a request that called its store on a worker is seen as
        // the workers it holds, whatever else it does.
        // Waited and timed by the wall clock, never the runtime's timer: a timer is driven by a
        // worker, so with every worker held it would fire only once one is let go, too late to
        // see it. The test's body runs on its own thread, which is no worker, so it may block.
        std::thread::sleep(slow / 4);
        let asked = Instant::now();
        let free = tokio::spawn(async { 1 }).await.expect("the task");
        let took = asked.elapsed();
        assert!(
            free == 1 && took < slow / 4,
            "a worker runs a task while the store is slow, at once: it took {took:?}"
        );
        let deadline = Instant::now() + slow / 4;
        while pool.in_flight() < bound && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            pool.in_flight(),
            bound,
            "the requests behind the slow store hold the pool's {bound} slots"
        );

        // One more is shed at once.
        let started = Instant::now();
        let (status, body) = ask().await;
        let said = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(status, 503, "the request past the bound is shed: {said}");
        assert!(said.contains(shed), "the pool's refusal: {said}");
        assert!(
            started.elapsed() < slow / 2,
            "the shed is answered at once, never queued: {:?}",
            started.elapsed()
        );

        for request in held {
            let ((status, body), took) = request.await.expect("the request's task");
            let said = String::from_utf8_lossy(&body);
            assert!(
                status < 500,
                "a request within the bound is served, never shed: {status} {said}"
            );
            assert!(
                took >= slow,
                "it waited on the slow store: {took:?}, {status} {said}"
            );
        }
        assert_eq!(pool.in_flight(), 0, "every slot is given back");
    }
}

/// Why a piece of blocking work produced no answer.
#[derive(Debug)]
pub enum Refused {
    /// The bound was reached. The plane is busy, not broken.
    AtCapacity(AtCapacity),
    /// The work never finished: the runtime is going down, or it unwound.
    ///
    /// Kept distinct from [`Refused::AtCapacity`] because the two mean opposite things to whoever
    /// is looking — one is load, the other is a fault — and answering both the same way would hide
    /// the second inside the first.
    Failed(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AtCapacity(held) => write!(out, "{held}"),
            Self::Failed(why) => write!(out, "a blocking operation did not finish: {why}"),
        }
    }
}

impl std::error::Error for Refused {}

impl Refused {
    /// What a surface answers when its store pool did not run the work: `overloaded`, `503`, as
    /// its own budget answers a request past it (TS-4), the pool's own words internal; a pool
    /// that failed is `internal`. The shed is logged as the surface logs its own.
    pub fn refusal(self, component: &'static str) -> ApiError {
        match self {
            Self::AtCapacity(held) => {
                shed(component, held.pool.unwrap_or(held.work));
                ApiError::new(
                    ErrorClass::Unavailable,
                    codes::common::UNAVAILABLE,
                    permguard_core::limits::OVERLOADED,
                )
                .with_internal(held.to_string())
            }
            Self::Failed(why) => ApiError::new(
                ErrorClass::Internal,
                codes::common::INTERNAL,
                "the call did not finish",
            )
            .with_internal(why),
        }
    }
}

/// Says a request a pool refused as the surface says its own (req5 P9): once when the pool starts
/// refusing, `surface.shed`, and once when it stops, `surface.shed_ended` with how many it refused;
/// each refusal is counted in the pool's `refused` metric.
fn shed(component: &'static str, pool: &'static str) {
    use std::collections::HashMap;
    use std::sync::{Mutex, PoisonError};

    use permguard_core::shedding::{Ended, Episode};

    // One episode a pool, a pool being one a surface and process.
    static EPISODES: OnceLock<Mutex<HashMap<&'static str, Arc<Episode>>>> = OnceLock::new();
    let episode = Arc::clone(
        EPISODES
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(pool)
            .or_default(),
    );
    // The end is said on a thread of its own: to the subscriber the start was said to.
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    episode.shed(
        || {
            tracing::warn!(
                event.name = "surface.shed",
                component = component,
                pool = pool,
                "refusing requests: the surface's store pool is running as many calls as it is \
                 allowed to; said again once it stops refusing"
            );
        },
        move |ended: Ended| {
            tracing::dispatcher::with_default(&dispatch, || {
                tracing::info!(
                    event.name = "surface.shed_ended",
                    component = component,
                    pool = pool,
                    shed = ended.shed,
                    lasted_ms = u64::try_from(ended.lasted.as_millis()).unwrap_or(u64::MAX),
                    "the surface's store pool stopped refusing requests"
                );
            });
        },
    );
}

/// The plane is doing as much blocking work as it is allowed to.
///
/// Carried rather than logged where it happens: the caller knows which surface it is answering and
/// what that surface's refusal looks like, and this type is only the fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtCapacity {
    /// The bound that was reached, for the message the caller builds.
    pub capacity: usize,
    /// How many may wait beyond it; zero for a pool that refuses at the bound.
    pub queue: usize,
    /// What the pool runs, as its message names it.
    work: &'static str,
    /// The surface's name, for a store pool.
    pool: Option<&'static str>,
    /// Whether the refusal came from a deadline passing in the queue rather than a full queue.
    timed_out: bool,
}

impl std::fmt::Display for AtCapacity {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(pool) = self.pool {
            return write!(
                out,
                "the `{pool}` store pool is already running {} calls, which is its configured \
                 bound (`max_blocking`)",
                self.capacity
            );
        }
        match (self.queue, self.timed_out) {
            (0, _) => write!(
                out,
                "this plane is already running {} {} operations, which is its configured bound",
                self.capacity, self.work
            ),
            (queue, false) => write!(
                out,
                "this plane is already running {} {} operations with {queue} more waiting, which \
                 is its configured bound",
                self.capacity, self.work
            ),
            (_, true) => write!(
                out,
                "this plane's {} {} slots stayed busy until the request's deadline",
                self.capacity, self.work
            ),
        }
    }
}

impl std::error::Error for AtCapacity {}

/// A bounded place to run blocking work.
#[derive(Debug, Clone)]
pub struct Blocking {
    /// The slots work runs in.
    permits: Arc<Semaphore>,
    /// Slots and queue together, for a pool with a queue: what admission takes first.
    admitted: Option<Arc<Semaphore>>,
    running: Arc<AtomicUsize>,
    waiting: Arc<AtomicUsize>,
    capacity: usize,
    queue: usize,
    metrics: Metrics,
    instruments: &'static Instruments,
    /// The labels every series of the pool carries: its name, for a store pool.
    tagged: &'static [Label<'static>],
    /// The bound of the statements its work makes, for a pool that runs a request's store calls.
    statements: Option<Duration>,
}

/// A permit whose metrics follow the work rather than the awaiting request.
///
/// `spawn_blocking` work continues when its future is dropped. Keeping the
/// decrement here makes the gauge recover on the blocking thread even when an
/// HTTP timeout or disconnected client no longer reaches the code after
/// `.await`.
struct Permit {
    permit: Option<OwnedSemaphorePermit>,
    /// The admission a queued pool took first; released with the slot.
    admission: Option<OwnedSemaphorePermit>,
    running: Arc<AtomicUsize>,
    metrics: Metrics,
    instruments: &'static Instruments,
    tagged: &'static [Label<'static>],
}

impl Drop for Permit {
    fn drop(&mut self) {
        let left = self.running.fetch_sub(1, Ordering::AcqRel) - 1;
        self.metrics
            .set(&self.instruments.in_flight, self.tagged, left as f64);
        // Release only after publishing the decrement. A new admission then
        // observes the lower count and publishes its own increment.
        drop(self.permit.take());
        drop(self.admission.take());
    }
}

/// A waiter in the queue, counted for as long as it waits — a caller that gives up while waiting
/// drops it, and the count follows.
struct Waiting {
    waiting: Arc<AtomicUsize>,
    metrics: Metrics,
    instruments: &'static Instruments,
}

impl Waiting {
    fn new(pool: &Blocking) -> Self {
        let now = pool.waiting.fetch_add(1, Ordering::AcqRel) + 1;
        if let Some(queued) = &pool.instruments.queued {
            pool.metrics.set(queued, &[], now as f64);
        }
        Self {
            waiting: Arc::clone(&pool.waiting),
            metrics: pool.metrics.clone(),
            instruments: pool.instruments,
        }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let left = self.waiting.fetch_sub(1, Ordering::AcqRel) - 1;
        if let Some(queued) = &self.instruments.queued {
            self.metrics.set(queued, &[], left as f64);
        }
    }
}

impl Blocking {
    /// A storage pool of `capacity` concurrent operations, refusing at the bound.
    ///
    /// A capacity of zero would refuse everything, which is never what a configuration means, so it
    /// is read as one: a plane that can do one thing at a time is slow, and a plane that can do
    /// nothing is broken.
    pub fn new(capacity: usize, metrics: Metrics) -> Self {
        Self::built(capacity, 0, metrics, &STORAGE, &[])
    }

    /// An evidence pool of `capacity` decision records at once, refusing at the bound.
    pub fn evidence(capacity: usize, metrics: Metrics) -> Self {
        Self::built(capacity, 0, metrics, &EVIDENCE, &[])
    }

    /// An evaluation pool: `capacity` evaluations at once, `queue` more waiting for a slot.
    pub fn evaluation(capacity: usize, queue: usize, metrics: Metrics) -> Self {
        Self::built(capacity, queue, metrics, &EVALUATION, &[])
    }

    /// The store pool of the surface `store`: `capacity` store calls at once, refusing at the
    /// bound. [`store`] is the process's; a pool of its own is for a test.
    pub fn store(store: Store, capacity: usize, metrics: Metrics) -> Self {
        Self::built(capacity, 0, metrics, &STORE, store.labels())
    }

    /// This pool, its work's statements bounded by `bound`: a request's timeout.
    #[must_use]
    pub fn bounding_statements(mut self, bound: Duration) -> Self {
        self.statements = Some(bound);
        self
    }

    fn built(
        capacity: usize,
        queue: usize,
        metrics: Metrics,
        instruments: &'static Instruments,
        tagged: &'static [Label<'static>],
    ) -> Self {
        let capacity = capacity.max(1);
        metrics.set(&instruments.capacity, tagged, capacity as f64);

        Self {
            permits: Arc::new(Semaphore::new(capacity)),
            admitted: (queue > 0).then(|| Arc::new(Semaphore::new(capacity + queue))),
            running: Arc::new(AtomicUsize::new(0)),
            waiting: Arc::new(AtomicUsize::new(0)),
            capacity,
            queue,
            metrics,
            instruments,
            tagged,
            statements: None,
        }
    }

    /// The bound this was built with.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// How many may wait beyond the bound.
    pub fn queue(&self) -> usize {
        self.queue
    }

    /// How many operations are running right now.
    pub fn in_flight(&self) -> usize {
        self.running.load(Ordering::Acquire)
    }

    /// How many operations are waiting for a slot right now.
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }

    /// Runs `work` off the runtime's workers, or refuses because the bound is reached.
    ///
    /// The permit is taken *before* the work is handed over and held until it finishes, so the
    /// gauge is the truth rather than an estimate, and the refusal happens here rather than in a
    /// queue nobody can see.
    pub async fn run<T, F>(&self, labels: &[Label<'_>], work: F) -> Result<T, Refused>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.run_until(labels, None, work).await
    }

    /// Runs `call` over `state` in this pool, a surface's store call off the async workers. A pool
    /// that did not run it answers in the surface's own refusal, as [`Refused::refusal`] makes it
    /// for `component`: `overloaded` (503) at the bound, logged as the surface's shed.
    pub async fn call<S, T, E>(
        &self,
        component: &'static str,
        state: &Arc<S>,
        call: impl FnOnce(&S) -> Result<T, E> + Send + 'static,
    ) -> Result<T, E>
    where
        S: ?Sized + Send + Sync + 'static,
        T: Send + 'static,
        E: From<ApiError> + Send + 'static,
    {
        let state = Arc::clone(state);
        self.run(&[], move || call(&state))
            .await
            .unwrap_or_else(|refused| Err(E::from(refused.refusal(component))))
    }

    /// [`Blocking::call`] for a call that awaits between its store calls: it runs to its end on a
    /// thread of this pool, as [`Blocking::run_to_end`] runs it, so none of its store calls runs on
    /// an async worker.
    pub async fn call_to_end<S, T, E, F, Fut>(
        &self,
        component: &'static str,
        state: &Arc<S>,
        call: F,
    ) -> Result<T, E>
    where
        S: ?Sized + Send + Sync + 'static,
        T: Send + 'static,
        E: From<ApiError> + Send + 'static,
        F: FnOnce(Arc<S>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T, E>>,
    {
        let state = Arc::clone(state);
        self.run_to_end(&[], move || call(state))
            .await
            .unwrap_or_else(|refused| Err(E::from(refused.refusal(component))))
    }

    /// Runs `work`, an operation whose steps block and await alike, to its end on a thread of the
    /// pool, or refuses because the bound is reached: a facade call whose store calls block between
    /// the audit records and the waits it awaits. The thread drives the future itself, so every
    /// store call it makes runs there, under the pool's statement bound, and none on a worker.
    pub async fn run_to_end<T, F, Fut>(&self, labels: &[Label<'_>], work: F) -> Result<T, Refused>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = T>,
        T: Send + 'static,
    {
        let runtime = tokio::runtime::Handle::current();
        self.run(labels, move || runtime.block_on(work())).await
    }

    /// [`Blocking::run`], waiting in the queue no later than `deadline` when the pool has one.
    pub async fn run_until<T, F>(
        &self,
        labels: &[Label<'_>],
        deadline: Option<std::time::Instant>,
        work: F,
    ) -> Result<T, Refused>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        // A pool with a name of its own counts what its caller does not label by it.
        let labels = if labels.is_empty() {
            self.tagged
        } else {
            labels
        };
        let permit = self
            .permit(labels, deadline)
            .await
            .map_err(Refused::AtCapacity)?;
        let started = std::time::Instant::now();
        // The decision path's scope does not cross onto a blocking thread by itself (TS-4).
        let carried = permguard_core::egress::carried();
        let statements = self.statements;
        let done = hand_over(move || {
            let _permit = permit;
            match statements {
                Some(bound) => permguard_core::statement_bound::within(bound, || carried.run(work)),
                None => carried.run(work),
            }
        })
        .await;

        match done {
            Ok(outcome) => {
                self.metrics.observe(
                    &self.instruments.seconds,
                    labels,
                    started.elapsed().as_secs_f64(),
                );

                Ok(outcome)
            }
            // The pool itself failed — the runtime is shutting down, or the work unwound. Both are
            // the caller's to report, and neither is "at capacity".
            Err(error) => Err(Refused::Failed(error.to_string())),
        }
    }

    fn at_capacity(&self, labels: &[Label<'_>], timed_out: bool) -> AtCapacity {
        self.metrics.count(&self.instruments.refused, labels);

        AtCapacity {
            capacity: self.capacity,
            queue: self.queue,
            work: self.instruments.work,
            pool: self.tagged.first().map(|(_, pool)| *pool),
            timed_out,
        }
    }

    /// Takes a slot — after a place in the queue, for a pool with one — or reports that there is
    /// none.
    async fn permit(
        &self,
        labels: &[Label<'_>],
        deadline: Option<std::time::Instant>,
    ) -> Result<Permit, AtCapacity> {
        let (permit, admission) = match &self.admitted {
            None => match Arc::clone(&self.permits).try_acquire_owned() {
                Ok(permit) => (permit, None),
                Err(_) => return Err(self.at_capacity(labels, false)),
            },
            Some(admitted) => {
                let Ok(admission) = Arc::clone(admitted).try_acquire_owned() else {
                    return Err(self.at_capacity(labels, false));
                };
                let permit = match Arc::clone(&self.permits).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        let _waiting = Waiting::new(self);
                        let slot = Arc::clone(&self.permits).acquire_owned();
                        let slot = match deadline {
                            Some(deadline) => {
                                tokio::time::timeout_at(deadline.into(), slot).await.ok()
                            }
                            None => Some(slot.await),
                        };
                        match slot {
                            // A slot that frees as the deadline passes is no use to the request:
                            // it would only run an evaluation that refuses every partition.
                            Some(Ok(_))
                                if deadline.is_some_and(|deadline| {
                                    std::time::Instant::now() >= deadline
                                }) =>
                            {
                                return Err(self.at_capacity(labels, true));
                            }
                            Some(Ok(permit)) => permit,
                            // The semaphore is never closed; a closed one is a pool going away,
                            // and refusing is the honest answer to that too.
                            Some(Err(_)) => return Err(self.at_capacity(labels, false)),
                            None => return Err(self.at_capacity(labels, true)),
                        }
                    }
                };
                (permit, Some(admission))
            }
        };
        let running = self.running.fetch_add(1, Ordering::AcqRel) + 1;
        self.metrics
            .set(&self.instruments.in_flight, self.tagged, running as f64);

        Ok(Permit {
            permit: Some(permit),
            admission,
            running: Arc::clone(&self.running),
            metrics: self.metrics.clone(),
            instruments: self.instruments,
            tagged: self.tagged,
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn pool(capacity: usize) -> Blocking {
        Blocking::new(capacity, Metrics::none())
    }

    /// Work that fits under the bound all runs, and runs at once.
    ///
    /// The concurrency is the point rather than the completion: a pool that ran them one after
    /// another would also finish, and would also be wrong.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn work_within_the_bound_runs_together() {
        let pool = pool(4);
        let peak = Arc::new(AtomicUsize::new(0));
        let running = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..4 {
            let (pool, peak, running) = (pool.clone(), Arc::clone(&peak), Arc::clone(&running));
            handles.push(tokio::spawn(async move {
                pool.run(&[], move || {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    running.fetch_sub(1, Ordering::SeqCst);
                })
                .await
            }));
        }
        for handle in handles {
            handle.await.expect("the task joins").expect("it ran");
        }

        assert!(
            peak.load(Ordering::SeqCst) > 1,
            "the pool ran everything one at a time"
        );
    }

    /// At the bound, the next caller is refused rather than queued.
    ///
    /// This is the property the whole type exists for: `spawn_blocking` on its own would have
    /// accepted this work and held it in a queue nobody can see or measure, and the plane would
    /// have looked healthy while its latency grew without limit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn work_beyond_the_bound_is_refused_and_not_queued() {
        let pool = pool(1);
        let (release, held) = std::sync::mpsc::channel::<()>();
        let occupied = {
            let pool = pool.clone();
            tokio::spawn(async move { pool.run(&[], move || held.recv().ok()).await })
        };
        // Wait for the one permit to actually be taken.
        for _ in 0..200 {
            if pool.in_flight() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(pool.in_flight(), 1, "the first operation holds the permit");

        let refused = pool.run(&[], || ()).await;
        assert!(
            matches!(refused, Err(Refused::AtCapacity(held)) if held.capacity == 1),
            "a caller at the bound is refused immediately: {refused:?}"
        );

        drop(release);
        occupied.await.expect("the task joins").expect("it ran");
        // And the permit comes back, so the refusal was not permanent.
        assert!(pool.run(&[], || ()).await.is_ok());
        assert_eq!(pool.in_flight(), 0);
    }

    /// A permit is returned even when the work unwinds.
    ///
    /// Otherwise one panicking operation would shrink the pool for the life of the process, and a
    /// plane would degrade towards refusing everything for a reason nothing reports.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_permit_comes_back_when_the_work_unwinds() {
        let pool = pool(1);
        let failed = pool.run(&[], || panic!("the work unwinds")).await;
        assert!(
            matches!(failed, Err(Refused::Failed(_))),
            "an unwound operation is a fault, not capacity: {failed:?}"
        );
        assert_eq!(pool.in_flight(), 0, "the permit was returned");
        assert!(
            pool.run(&[], || 7).await.is_ok(),
            "and the pool still works"
        );
    }

    /// Cancelling the waiter does not leak either the permit or its gauge.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_waiters_release_capacity_when_their_work_finishes() {
        let pool = pool(1);
        let (release, held) = std::sync::mpsc::channel::<()>();
        let waiter = {
            let pool = pool.clone();
            tokio::spawn(async move { pool.run(&[], move || held.recv().ok()).await })
        };
        for _ in 0..200 {
            if pool.in_flight() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(pool.in_flight(), 1);

        waiter.abort();
        assert_eq!(
            pool.in_flight(),
            1,
            "dropping the future does not pretend its blocking work stopped"
        );
        drop(release);
        for _ in 0..200 {
            if pool.in_flight() == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(pool.in_flight(), 0, "the guard publishes completion itself");
    }

    /// TS-4: work a decision hands the pool runs inside the decision path's scope, so a network
    /// call it makes is refused like one made by the decision itself; work handed over outside a
    /// decision is not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn work_a_decision_hands_the_pool_stays_on_the_decision_path() {
        use permguard_core::egress::{Target, check, decision};
        let pool = pool(2);
        let inside = decision(async { pool.run(&[], || check(Target::Kms)).await })
            .await
            .expect("it ran");
        assert!(
            inside.is_err(),
            "the blocking half of a decision is the decision path"
        );
        let outside = pool.run(&[], || check(Target::Kms)).await.expect("it ran");
        assert!(outside.is_ok(), "the pool's threads keep no mark");
    }

    /// Zero is read as one: a configuration never means "refuse everything".
    #[test]
    fn a_bound_of_zero_is_read_as_one() {
        assert_eq!(pool(0).capacity(), 1);
    }

    /// Takes the pool's only slot with work that runs until `release` drops, and waits until it
    /// is taken.
    async fn occupy(
        pool: &Blocking,
    ) -> (
        std::sync::mpsc::Sender<()>,
        tokio::task::JoinHandle<Result<Option<()>, Refused>>,
    ) {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let occupied = {
            let pool = pool.clone();
            tokio::spawn(async move { pool.run(&[], move || held.recv().ok()).await })
        };
        for _ in 0..200 {
            if pool.in_flight() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(pool.in_flight(), 1, "the first operation holds the slot");
        (release, occupied)
    }

    /// TS-3: a burst wider than the evaluation slots waits in the queue and runs when a slot
    /// frees; past the queue the next caller is refused at once, and told how much was waiting.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_evaluation_burst_waits_in_its_queue_and_is_refused_past_it() {
        let pool = Blocking::evaluation(1, 1, Metrics::none());
        let (release, occupied) = occupy(&pool).await;

        let queued = {
            let pool = pool.clone();
            tokio::spawn(async move { pool.run(&[], || 7).await })
        };
        for _ in 0..200 {
            if pool.waiting() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            pool.waiting(),
            1,
            "the second caller waits instead of being refused"
        );

        let refused = pool.run(&[], || ()).await;
        match refused {
            Err(Refused::AtCapacity(held)) => {
                assert_eq!((held.capacity, held.queue), (1, 1));
                assert!(held.to_string().contains("1 more waiting"), "{held}");
            }
            other => panic!("a caller past the queue is refused at once: {other:?}"),
        }

        drop(release);
        occupied.await.expect("joins").expect("it ran");
        assert_eq!(queued.await.expect("joins").expect("the queued one ran"), 7);
        assert_eq!((pool.in_flight(), pool.waiting()), (0, 0));
    }

    /// A waiter whose deadline passes before a slot frees is refused, and gives its place back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_waiter_whose_deadline_passes_is_refused_and_leaves_the_queue() {
        let pool = Blocking::evaluation(1, 1, Metrics::none());
        let (release, occupied) = occupy(&pool).await;

        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(50);
        let started = std::time::Instant::now();
        let refused = pool.run_until(&[], Some(deadline), || ()).await;
        match refused {
            Err(Refused::AtCapacity(held)) => {
                assert!(held.to_string().contains("deadline"), "{held}");
            }
            other => panic!("a waiter past its deadline is refused: {other:?}"),
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(pool.waiting(), 0, "the waiter left the queue");

        // Its place in the queue came back: the next caller waits rather than being refused.
        let queued = {
            let pool = pool.clone();
            tokio::spawn(async move { pool.run(&[], || 1).await })
        };
        for _ in 0..200 {
            if pool.waiting() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(pool.waiting(), 1);
        drop(release);
        occupied.await.expect("joins").expect("it ran");
        assert_eq!(queued.await.expect("joins").expect("ran"), 1);
    }

    /// A full store pool refuses the next call at once, and the surface answers it as its own
    /// budget answers a request past it: `unavailable`, the generic code, `overloaded`'s words,
    /// the pool named only in the internal detail.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_store_pool_is_answered_as_the_surface_sheds() {
        let pool = Blocking::store(Store::ControlPlane, 1, Metrics::none());
        let (release, occupied) = occupy(&pool).await;

        let refused = pool.run(&[], || ()).await.expect_err("the pool is full");
        let error = refused.refusal("control-plane");
        assert_eq!(error.class(), ErrorClass::Unavailable);
        assert_eq!(error.code(), codes::common::UNAVAILABLE);
        assert_eq!(error.message(), permguard_core::limits::OVERLOADED);
        assert_eq!(error.http_status(), 503);
        assert!(
            error
                .internal_detail()
                .is_some_and(|detail| detail.contains("`control-plane` store pool")),
            "{:?}",
            error.internal_detail()
        );

        drop(release);
        occupied.await.expect("joins").expect("it ran");
        assert!(pool.run(&[], || ()).await.is_ok(), "the slot came back");
    }

    /// req5 P9: a pool that refuses a flood says so once when it starts refusing and once when it
    /// stops, with how many it refused, never once a request.
    #[test]
    fn a_pool_s_flood_is_said_at_its_start_and_at_its_end_with_its_count() {
        #[derive(Clone, Default)]
        struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Captured {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .expect("not poisoned")
                    .extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logs = Captured::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        // A second dispatcher, alive while this one is. With one alone, tracing caches whether an
        // event is wanted by the default of the thread that reaches it first: the shedding thread
        // of another test of this process, which has no subscriber, would leave the end unsaid.
        let _beside = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let text = || String::from_utf8_lossy(&logs.0.lock().expect("not poisoned")).into_owned();

        let full = AtCapacity {
            capacity: 1,
            queue: 0,
            work: "blocking",
            pool: Some("flooded-pool"),
            timed_out: false,
        };
        for _ in 0..500 {
            let error = Refused::AtCapacity(full).refusal("test");
            assert_eq!(error.http_status(), 503, "each request is still refused");
        }
        let deadline = std::time::Instant::now() + permguard_core::shedding::QUIET * 10;
        while !text().contains("surface.shed_ended") && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let text = text();
        let lines = |name: &str| {
            text.lines()
                .filter(|line| line.contains(&format!("event.name=\"{name}\"")))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let (started, ended) = (lines("surface.shed"), lines("surface.shed_ended"));
        assert_eq!(started.len(), 1, "said once at its start: {text}");
        assert!(
            started[0].contains("pool=\"flooded-pool\""),
            "{}",
            started[0]
        );
        assert_eq!(ended.len(), 1, "said once at its end: {text}");
        assert!(
            ended[0].contains("shed=500"),
            "with its count: {}",
            ended[0]
        );
    }

    /// req5 P8: a surface's store call behind a slow store holds a thread of the surface's pool,
    /// never the runtime's one worker, which keeps answering; the pool's bound holds, the call past
    /// it answered at once in the surface's own refusal, `overloaded` (503).
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_surface_call_behind_a_slow_store_holds_the_pool_and_never_the_worker() {
        let pool = Blocking::store(Store::AuthorityPlane, 1, Metrics::none());
        let state = Arc::new(AtomicUsize::new(0));
        let (release, held) = std::sync::mpsc::channel::<()>();
        let slow = {
            let (pool, state) = (pool.clone(), Arc::clone(&state));
            tokio::spawn(async move {
                pool.call("authority-plane", &state, move |calls: &AtomicUsize| {
                    // The store answers when the test says so, as one past its bound does.
                    held.recv().ok();
                    Ok::<_, ApiError>(calls.fetch_add(1, Ordering::AcqRel) + 1)
                })
                .await
            })
        };
        for _ in 0..200 {
            if pool.in_flight() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(pool.in_flight(), 1, "the slow call holds the pool's slot");

        let answered =
            tokio::time::timeout(std::time::Duration::from_secs(5), tokio::spawn(async { 1 }))
                .await;
        assert!(
            matches!(answered, Ok(Ok(1))),
            "the worker answers: {answered:?}"
        );

        let started = std::time::Instant::now();
        let shed = pool
            .call("authority-plane", &state, |_: &AtomicUsize| {
                Ok::<_, ApiError>(0)
            })
            .await
            .expect_err("the pool is full");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "never queued"
        );
        assert_eq!(shed.http_status(), 503);
        assert_eq!(shed.code(), codes::common::UNAVAILABLE);
        assert_eq!(shed.message(), permguard_core::limits::OVERLOADED);
        assert_eq!(state.load(Ordering::Acquire), 0, "the shed call never ran");

        drop(release);
        assert_eq!(slow.await.expect("joins").expect("it ran"), 1);
        assert_eq!(pool.in_flight(), 0);
    }

    /// A request's store pool runs its work under the request's statement bound, and a thread of
    /// the pool keeps none once the work is done: the next work, a request's or not, starts
    /// unbounded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_pool_bounds_its_work_statements_and_nothing_after() {
        let bound = std::time::Duration::from_millis(1500);
        let bounded =
            Blocking::store(Store::OperationsApi, 1, Metrics::none()).bounding_statements(bound);
        let seen = bounded
            .run(&[], permguard_core::statement_bound::current)
            .await
            .expect("it ran");
        assert_eq!(seen, Some(bound));
        let after = bounded
            .run_to_end(&[], || async { permguard_core::statement_bound::current() })
            .await
            .expect("it ran");
        assert_eq!(
            after,
            Some(bound),
            "a future the pool drives runs under it too"
        );

        let unbounded = Blocking::store(Store::OperationsApi, 1, Metrics::none());
        for _ in 0..8 {
            assert_eq!(
                unbounded
                    .run(&[], permguard_core::statement_bound::current)
                    .await
                    .expect("it ran"),
                None,
                "no thread of the runtime keeps a bound once its work is done"
            );
        }
    }

    /// An operation that awaits between its blocking steps runs to its end on the pool's thread,
    /// awaiting there: a worker of the runtime stays free to answer while it blocks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn an_operation_run_to_its_end_holds_no_worker_while_it_blocks() {
        let pool = Blocking::store(Store::ControlPlane, 2, Metrics::none());
        let (release, held) = std::sync::mpsc::channel::<()>();
        let operation = {
            let pool = pool.clone();
            tokio::spawn(async move {
                pool.run_to_end(&[], move || async move {
                    tokio::task::yield_now().await;
                    held.recv().ok();
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    7
                })
                .await
            })
        };
        for _ in 0..200 {
            if pool.in_flight() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(pool.in_flight(), 1, "the operation holds its slot");
        // The runtime's one worker still answers while the operation blocks.
        let answered =
            tokio::time::timeout(std::time::Duration::from_secs(5), tokio::spawn(async { 1 }))
                .await;
        assert!(matches!(answered, Ok(Ok(1))), "{answered:?}");
        drop(release);
        assert_eq!(operation.await.expect("joins").expect("it ran"), 7);
    }

    /// The storage pool keeps refusing at its bound — a disk that is not keeping up does not get
    /// faster by being queued for — and holding all of it leaves the evaluation pool untouched.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_storage_pool_neither_queues_nor_takes_the_evaluation_pool() {
        let storage = pool(1);
        let evaluation = Blocking::evaluation(1, 4, Metrics::none());
        let (release, occupied) = occupy(&storage).await;

        assert!(matches!(
            storage.run(&[], || ()).await,
            Err(Refused::AtCapacity(held)) if held.queue == 0
        ));
        assert_eq!(storage.waiting(), 0);
        assert_eq!(
            evaluation
                .run(&[], || 3)
                .await
                .expect("evaluation still runs"),
            3
        );

        drop(release);
        occupied.await.expect("joins").expect("it ran");
    }

    /// A configuration of `max_blocking` and evaluation slots, every other value its default.
    fn sized(max_blocking: usize, evaluation: usize) -> permguard_core::Config {
        use permguard_core::config::{
            BuildSettings, Layers, SETTING_EVALUATION_CONCURRENCY, SETTING_MAX_BLOCKING,
        };
        permguard_core::Config::from_layers(
            BuildSettings::new("0.0.0-test", "2022", "Nitro Agility S.r.l."),
            Vec::<String>::new(),
            Layers::new().with_environment([
                (SETTING_MAX_BLOCKING.to_owned(), max_blocking.to_string()),
                (
                    SETTING_EVALUATION_CONCURRENCY.to_owned(),
                    evaluation.to_string(),
                ),
            ]),
        )
        .expect("a configuration")
    }

    /// Every pool a server can hold, sized as `config` asks: the Data Plane's three and each
    /// surface's store pool.
    fn every_pool(config: &permguard_core::Config) -> Vec<Blocking> {
        let mut pools = vec![
            Blocking::new(config.max_blocking(), Metrics::none()),
            Blocking::evidence(config.max_blocking(), Metrics::none()),
            Blocking::evaluation(config.evaluation_concurrency(), 0, Metrics::none()),
        ];
        pools.extend(
            Store::ALL
                .into_iter()
                .map(|store| Blocking::store(store, config.max_blocking(), Metrics::none())),
        );
        pools
    }

    /// D-004: a server with the default configuration, every Plane and both APIs of an all-in-one
    /// served, gets a runtime that lends every one of its pools a thread at once and keeps its
    /// reserve beside them; so does one whose `max_blocking` alone is past the old fixed 512.
    #[test]
    fn a_servers_runtime_lends_every_pool_it_can_hold_a_thread_at_once() {
        for config in [
            permguard_core::Config::default(),
            sized(64, 8),
            sized(128, 8),
        ] {
            let pools: usize = every_pool(&config).iter().map(Blocking::capacity).sum();
            assert_eq!(pools, config.pool_threads(), "every pool is counted");
            assert!(
                config.runtime_blocking_threads()
                    >= pools + permguard_core::config::RUNTIME_BLOCKING_RESERVE,
                "{} threads for {pools} slots",
                config.runtime_blocking_threads()
            );
            assert!(
                config.runtime_blocking_threads()
                    >= permguard_core::config::RUNTIME_BLOCKING_THREADS
            );
        }
        assert!(
            sized(128, 8).runtime_blocking_threads() > 512,
            "past the old fixed ceiling"
        );
    }

    /// How many slots of every pool `config` sizes start their work at once on a runtime of
    /// `threads` blocking threads, each slot held until all that can have started.
    fn started_at_once(config: &permguard_core::Config, threads: usize) -> (usize, usize) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(threads)
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let pools = every_pool(config);
            let slots: usize = pools.iter().map(Blocking::capacity).sum();
            let started = Arc::new(AtomicUsize::new(0));
            let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
            let mut held = Vec::new();
            for pool in &pools {
                for _ in 0..pool.capacity() {
                    let (pool, started, gate) =
                        (pool.clone(), Arc::clone(&started), Arc::clone(&gate));
                    held.push(tokio::spawn(async move {
                        pool.run(&[], move || {
                            started.fetch_add(1, Ordering::AcqRel);
                            let (open, opened) = &*gate;
                            let mut open = open.lock().expect("the gate");
                            while !*open {
                                open = opened.wait(open).expect("the gate");
                            }
                        })
                        .await
                    }));
                }
            }
            // Every slot is taken at once: each pool counts its work in flight, started or not.
            for _ in 0..400 {
                if pools.iter().all(|pool| pool.in_flight() == pool.capacity())
                    && started.load(Ordering::Acquire) >= slots.min(threads)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            // A slot whose work did not start by now waits on the runtime, unseen by its pool.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let seen = started.load(Ordering::Acquire);
            let (open, opened) = &*gate;
            *open.lock().expect("the gate") = true;
            opened.notify_all();
            for work in held {
                work.await.expect("joins").expect("it ran");
            }
            (seen, slots)
        })
    }

    /// D-004: on a runtime of [`permguard_core::Config::pool_threads`] blocking threads, every slot
    /// of every pool runs at once; one thread fewer, and a slot its pool counts as running waits
    /// on the runtime instead, invisibly: the ceiling is exactly what the pools ask.
    #[test]
    fn every_pool_runs_at_once_on_the_threads_its_configuration_asks_for() {
        let config = sized(2, 1);
        let threads = config.pool_threads();
        let (started, slots) = started_at_once(&config, threads);
        assert_eq!(slots, threads);
        assert_eq!(started, slots, "every slot of every pool ran at once");

        let (started, slots) = started_at_once(&config, threads - 1);
        assert_eq!(
            started,
            slots - 1,
            "one thread short, one slot waits on the runtime"
        );
    }
}
