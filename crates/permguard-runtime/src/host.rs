// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The server host Permguard starts when a binary does not supply one of its own.
//!
//! The host says what it is doing through the log, not through the command's output stream: a server
//! that printed its lifecycle to stdout would be unreadable to the thing collecting it. Every record
//! carries the `component` it belongs to, so one server and five services stay tellable apart.
//!
//! The lifecycle is split across two levels on purpose. `started` and `stopped` are what happened and
//! are recorded at `info`; `starting` and `stopping` are the transitions between them and are
//! recorded at `debug`. A default deployment therefore reports that the server came up and went down,
//! and asking for `debug` is what shows it going through the motions.
//!
//! # Shutting down
//!
//! The order matters more than it looks:
//!
//! 1. readiness goes false **first**, before anything is closed, so a load balancer stops routing
//!    while the process is still able to finish what it already has; the listeners and the Planes
//!    keep serving for `shutdown.deregister_delay`, the time an orchestrator takes to remove the
//!    endpoint, and the Planes enter Draining only after it;
//! 2. what the stop says to other processes, such as ending this boot's sessions at a shared Plane,
//!    is said next, while the Planes still serve, within the time the drain does not use
//!    (`shutdown.timeout` less `shutdown.drain_timeout`); past it the stop goes on and logs
//!    `server.closing_cut` (req5 P2);
//! 3. every service stops its intake, in reverse order and without waiting, so no listener still
//!    accepts while another drains (WP-2.7);
//! 4. every service drains what it has in flight, in reverse order, within `shutdown.drain_timeout`
//!    and never past one second, `MIN_SHUTDOWN_RELEASE`, before the end of `shutdown.timeout`:
//!    after a close that used its whole time, the drain gives up to that second for the release;
//!    what is cut at that deadline makes the drain incomplete;
//! 5. services stop in the reverse of the order they started, each recorded beside the steps that
//!    follow and off the thread that stops the process, so a sink that hangs keeps no service
//!    running and never holds the stop past its budget;
//! 6. storage is released — it may have buffered writes or a pool to drain;
//! 7. the records are waited for, in the order of the steps, and one that could not be written makes
//!    the drain incomplete; the audit sink is released **last**, after the final one, because a sink
//!    flushed before the last write is a trail with a hole in it;
//! 8. all of it shares one budget, `shutdown.timeout`, its clock started when the stop is asked, and
//!    when anything did not finish the host returns an `IncompleteDrain` naming it, which the
//!    process exits with status `75`: never clean.
//!
//! # A start that fails
//!
//! What it had started is released as a stop releases it, steps 5 to 7: the services in reverse,
//! the storage, the audit sink. The budget is `shutdown.timeout` again, counted from the failure,
//! its last `MIN_SHUTDOWN_RELEASE` kept for the storage and the sink. The run answers the failure
//! of the start; what did not finish is logged beside it.

use std::future::Future;

use anyhow::{Context, Result};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::time::{Instant, timeout_at};
use tracing::{debug, info, warn};

use permguard_core::{
    AuditError, AuditRecorder, BoxFuture, ServerContext, ServerHost, Service, Subject,
};

/// The storage key under which a run records the host that produced it.
pub const LAST_START_KEY: &str = "server/last-start";

/// How long past the drain deadline the host waits for a hook that is cutting its own work, so
/// the hook's reason is the one reported; always inside the total budget.
const HOOK_CUT_MARGIN: std::time::Duration = std::time::Duration::from_millis(500);

/// The `component` every record of the host itself carries.
const COMPONENT: &str = "server";

/// The audit action of a service that stopped.
const SERVICE_STOP: &str = "service.stop";

/// Records a state something reached, at `info`.
///
/// Every record carries the same keys, because those are what a monitoring tool builds on:
/// `event.name` is the stable machine name an alert fires on, `message` is the human wording that may
/// change without breaking that alert, `component` says which part of the process spoke, and
/// `service.name`/`service.version` say which build it was.
fn state(context: &ServerContext<'_>, event_name: &str, component: &str, message: &str) {
    info!(
        event.name = event_name,
        component = component,
        service.name = context.identity().binary_name(),
        service.version = context.config().version(),
        "{message}"
    );
}

/// Records a transition between two states, at `debug`.
///
/// Same keys as [`state`]: a deployment that turns `debug` on gets more records, not differently
/// shaped ones.
fn transition(context: &ServerContext<'_>, event_name: &str, component: &str, message: &str) {
    debug!(
        event.name = event_name,
        component = component,
        service.name = context.identity().binary_name(),
        service.version = context.config().version(),
        "{message}"
    );
}

/// Awaits `work` until `deadline`, returning nothing when the budget ran out first.
async fn within<T>(deadline: Instant, work: impl Future<Output = T>) -> Option<T> {
    timeout_at(deadline, work).await.ok()
}

/// One step of a stop, taken and to be recorded.
struct Step {
    action: &'static str,
    name: &'static str,
}

/// Hands one step to [`write_records`], which takes them until the last one of the stop.
fn record(records: &UnboundedSender<Step>, action: &'static str, name: &'static str) {
    // The receiver is held by the stop itself, beside its steps: it is there while they run.
    let _ = records.send(Step { action, name });
}

/// Writes the records of `steps`, one after another in the order they were taken, until the last
/// sender is gone: beside the steps, so none of them waits for the sink. All share `deadline`;
/// answers which are not known to be written, and why.
async fn write_records(
    context: &ServerContext<'_>,
    mut steps: UnboundedReceiver<Step>,
    deadline: Instant,
) -> Vec<String> {
    let mut unwritten = Vec::new();
    while let Some(Step { action, name }) = steps.recv().await {
        let written = match context.recorder() {
            Some(recorder) => within(deadline, record_apart(recorder.clone(), action, name)).await,
            // A Host run over a sink it only borrows: bounded wherever that sink waits.
            None => {
                let record = context.record_audit(action, Subject::System(name));
                within(deadline, record).await
            }
        };
        let error = match written {
            Some(Ok(())) => continue,
            Some(Err(error)) => format!("{error:#}"),
            None => "the shutdown budget ran out before the sink answered".to_owned(),
        };
        if action == SERVICE_STOP {
            warn!(
                event.name = "service.stop.unrecorded",
                component = name,
                error = %error,
                "the service stopped but the record did not"
            );
            unwritten.push(format!("audit: {action} of {name} unrecorded: {error}"));
        } else {
            unwritten.push(format!("audit: {action} unrecorded: {error}"));
        }
    }
    unwritten
}

/// Writes one record on a thread of its own. A sink writes where it is polled, and one whose disk
/// or database hangs holds that thread: on the one that stops the process, no deadline would ever
/// be looked at again. A thread rather than the runtime's blocking pool, which the end of the
/// runtime waits for.
async fn record_apart(
    recorder: AuditRecorder,
    action: &'static str,
    name: &'static str,
) -> std::result::Result<(), AuditError> {
    let (written, answer) = tokio::sync::oneshot::channel();
    let runtime = tokio::runtime::Handle::current();
    std::thread::Builder::new()
        .name("audit-stop".to_owned())
        .spawn(move || {
            let _ = written.send(runtime.block_on(recorder.record(action, Subject::System(name))));
        })
        .map_err(|error| AuditError::unavailable(format!("no thread to write it on: {error}")))?;
    answer
        .await
        .unwrap_or_else(|_| Err(AuditError::backend("its thread ended before it answered")))
}

/// The host that starts every registered service, waits, and puts everything away again.
#[derive(Debug, Default)]
pub struct DefaultServerHost;

impl DefaultServerHost {
    /// Builds the default server host.
    pub fn new() -> Self {
        Self
    }

    /// Records the start and brings every service up, each kept in `started` from the moment it
    /// runs: what a failure has to release.
    async fn start<'a>(
        &self,
        context: &'a ServerContext<'a>,
        started: &mut Vec<&'a dyn Service>,
    ) -> Result<()> {
        context
            .record_audit("server.start", Subject::System(self.name()))
            .await
            .context("recording the server start event")?;

        context
            .storage()
            .put(LAST_START_KEY, self.name().as_bytes())
            .await
            .context("recording the host that started the server")?;

        self.start_services(context, started).await
    }

    /// Starts the Host's services, then the Planes': the Host reaches Ready before any Plane
    /// leaves Bootstrap (P2). Within each group, registration order.
    ///
    /// A Plane's service that fails fails its Plane. A required Plane failing fails the process; an
    /// optional one stays listed as `failed` and the rest starts.
    async fn start_services<'a>(
        &self,
        context: &'a ServerContext<'a>,
        started: &mut Vec<&'a dyn Service>,
    ) -> Result<()> {
        use permguard_core::lifecycle::{HOST, Phase, ServiceState};

        let lifecycle = context.health().lifecycle();
        lifecycle.advance(HOST, Phase::Initialize);
        for service in context
            .services()
            .iter()
            .filter(|service| service.plane().is_none())
        {
            self.start_one(context, service.as_ref(), started).await?;
        }
        lifecycle.advance(HOST, Phase::Ready);

        for service in context
            .services()
            .iter()
            .filter(|service| service.plane().is_some())
        {
            let Some(plane) = service.plane() else {
                continue;
            };
            // Each Plane of the kind, under its key: its id, or each space's beside others of its
            // kind (`req1-iam-community.md` Host, several Planes of one kind).
            let keys: Vec<&str> = match context.plane_instances(plane) {
                [] => vec![plane],
                instances => instances.iter().map(|instance| instance.key).collect(),
            };
            // A Plane the configuration does not select is not listed: its services are still
            // taken through their lifecycle, and each says it has nothing to do. A failed Plane's
            // remaining services are not started: what they would serve is gone.
            if plane_failed(context, plane) {
                continue;
            }
            for key in &keys {
                if lifecycle.phase(key) == Some(Phase::Bootstrap) {
                    lifecycle.advance(key, Phase::Load);
                }
            }
            if let Err(error) = self.start_one(context, service.as_ref(), started).await {
                for key in &keys {
                    lifecycle.fail(key, format!("{error:#}"));
                }
                let required = keys.iter().any(|key| {
                    lifecycle
                        .component(key)
                        .is_some_and(|component| component.required)
                });
                // A Plane that fails takes its running duties down with it: a `failed` Plane never
                // keeps mirroring or shipping (BUG-0063, DEC-0009).
                if required {
                    // The process fails with it: the Host says so before it exits non-zero, and
                    // the release of this start stops the duties with everything else.
                    lifecycle.fail(HOST, format!("the required {plane} plane failed to start"));
                    return Err(error);
                }
                let duties: Vec<_> = started
                    .extract_if(.., |done| done.plane() == Some(plane))
                    .collect();
                for duty in duties.into_iter().rev() {
                    self.stop_duty(context, duty, plane).await;
                    duty_failed(context, duty, plane);
                }
                warn!(
                    event.name = "plane.failed",
                    component = service.name(),
                    plane,
                    error = %format!("{error:#}"),
                    "an optional plane failed to start; it stays listed as failed and does not \
                     gate readiness"
                );
                lifecycle.service(
                    service.name(),
                    ServiceState::Failed,
                    None,
                    None,
                    Some(format!("{error:#}")),
                );
            }
        }

        Ok(())
    }

    /// Stops `duty`, a service of the optional `plane` that failed, within ten seconds: the rest
    /// of the start goes on whatever it answers.
    async fn stop_duty(&self, context: &ServerContext<'_>, duty: &dyn Service, plane: &str) {
        let stopped = within(
            Instant::now() + std::time::Duration::from_secs(10),
            duty.stop(context),
        )
        .await;
        let failure = match stopped {
            Some(Ok(())) => return,
            Some(Err(error)) => format!("{error:#}"),
            None => "its stop did not finish within 10s".to_owned(),
        };
        warn!(
            event.name = "plane.service_stop_failed",
            component = duty.name(),
            plane,
            error = %failure,
            "a service of a failed plane did not stop cleanly"
        );
    }

    /// Starts `service`, kept in `started` once it runs, whether or not its start is recorded.
    async fn start_one<'a>(
        &self,
        context: &'a ServerContext<'a>,
        service: &'a dyn Service,
        started: &mut Vec<&'a dyn Service>,
    ) -> Result<()> {
        transition(context, "service.starting", service.name(), "starting");

        service
            .start(context)
            .await
            .with_context(|| format!("starting the {} service", service.name()))?;
        started.push(service);

        context
            .record_audit("service.start", Subject::System(service.name()))
            .await
            .with_context(|| format!("recording the start of the {} service", service.name()))?;

        // A Host service that reports its own state keeps it; the rest are running once started.
        // A Plane's services are listed by the Plane's wrapper, which knows whether they ran.
        if service.plane().is_none()
            && context
                .health()
                .lifecycle()
                .component(service.name())
                .is_none()
        {
            context.health().lifecycle().service(
                service.name(),
                permguard_core::lifecycle::ServiceState::Running,
                None,
                None,
                None,
            );
        }
        state(context, "service.started", service.name(), "started");

        Ok(())
    }

    /// Moves every Plane to `phase`; a failed Plane stays failed.
    fn planes_enter(&self, context: &ServerContext<'_>, phase: permguard_core::lifecycle::Phase) {
        let lifecycle = context.health().lifecycle();
        for component in lifecycle.components() {
            if component.kind == permguard_core::lifecycle::Kind::Plane {
                lifecycle.advance(&component.name, phase);
            }
        }
    }

    /// The drain (WP-2.7): every service stops its intake first, in reverse order and without
    /// waiting, so no listener still accepts while another drains; then each finishes what it has
    /// in flight, in reverse order, against the one `deadline`. Returns what did not finish.
    async fn drain_services(
        &self,
        context: &ServerContext<'_>,
        deadline: Instant,
        budget: Instant,
    ) -> Vec<String> {
        for service in context.services().iter().rev() {
            service.stop_intake(context);
        }
        transition(
            context,
            "server.intake_stopped",
            COMPONENT,
            "intake stopped",
        );

        let mut unfinished = Vec::new();
        for service in context.services().iter().rev() {
            let hook_deadline =
                std::time::Instant::now() + deadline.saturating_duration_since(Instant::now());
            // The hook cuts what is still open at `deadline` itself and says so; the host's own
            // cut comes a little later, inside the budget, for a hook that does not.
            let cut = (deadline + HOOK_CUT_MARGIN).min(budget);
            match within(cut, service.drain(context, hook_deadline)).await {
                Some(Ok(permguard_core::Drained::Complete)) => {}
                Some(Ok(permguard_core::Drained::Incomplete(reason))) => {
                    warn!(
                        event.name = "service.drain_incomplete",
                        component = service.name(),
                        reason = %reason,
                        "the service did not finish draining"
                    );
                    unfinished.push(format!("{}: {reason}", service.name()));
                }
                Some(Err(error)) => {
                    warn!(
                        event.name = "service.drain_failed",
                        component = service.name(),
                        error = %error,
                        "the service's drain failed"
                    );
                    unfinished.push(format!("{}: {error:#}", service.name()));
                }
                None => unfinished.push(format!(
                    "{}: the drain deadline passed before it finished",
                    service.name()
                )),
            }
        }

        unfinished
    }

    /// Releases what a start brought up, within `deadline`: `services` in the reverse of their
    /// order, none past `stopped_by`, then the storage, then their records, waited for, and the
    /// audit sink. Returns what did not finish.
    async fn release(
        &self,
        context: &ServerContext<'_>,
        services: &[&dyn Service],
        stopped_by: Instant,
        deadline: Instant,
    ) -> Vec<String> {
        let (records, steps) = tokio::sync::mpsc::unbounded_channel();
        let release = async move {
            let mut unfinished = self
                .stop_services(context, services, stopped_by, &records)
                .await;

            match within(deadline, context.storage().shutdown()).await {
                Some(Ok(())) => {}
                Some(Err(error)) => {
                    warn!(
                        event.name = "storage.shutdown.failed",
                        component = context.storage().name(),
                        error = %error,
                        "the store did not release cleanly"
                    );
                    unfinished.push(context.storage().name().to_owned());
                }
                None => unfinished.push(context.storage().name().to_owned()),
            }
            record(&records, "server.stop", self.name());
            unfinished
        };
        // An unrecorded stop is something that did not finish, not a different failure: the
        // run still ends as an incomplete drain, so the exit status says so.
        let (mut unfinished, unwritten) =
            tokio::join!(release, write_records(context, steps, deadline));
        unfinished.extend(unwritten);

        // Stopped: the services are down and the store released, whatever did not finish in
        // the budget is named by the caller. The Host goes last, after its Planes.
        self.planes_enter(context, permguard_core::lifecycle::Phase::Stopped);
        context.health().lifecycle().advance(
            permguard_core::lifecycle::HOST,
            permguard_core::lifecycle::Phase::Stopped,
        );
        state(context, "server.stopped", COMPONENT, "stopped");

        // Last, and after the final record: a sink flushed before the last write loses it.
        match within(deadline, context.audit().shutdown()).await {
            Some(Ok(())) => {}
            Some(Err(error)) => {
                warn!(
                    event.name = "audit.shutdown.failed",
                    component = context.audit().name(),
                    error = %error,
                    "the audit sink did not release cleanly"
                );
                unfinished.push(context.audit().name().to_owned());
            }
            None => unfinished.push(context.audit().name().to_owned()),
        }

        unfinished
    }

    /// Releases what a start that failed had `started`, within `shutdown.timeout` of the failure.
    /// What did not finish is logged: the run answers why it did not start.
    async fn release_failed_start(&self, context: &ServerContext<'_>, started: &[&dyn Service]) {
        let deadline = Instant::now() + context.config().shutdown_timeout();
        for service in started.iter().rev() {
            service.stop_intake(context);
        }
        // Nobody waited for what a start that failed was serving: a service that holds on to it
        // never takes the time the storage and the sink are released in.
        let stopped_by = deadline
            .checked_sub(permguard_core::config::MIN_SHUTDOWN_RELEASE)
            .unwrap_or(deadline);
        let unfinished = self.release(context, started, stopped_by, deadline).await;
        // The duties of the Plane that failed are listed as failed with it once they are stopped.
        for duty in started {
            if let Some(plane) = duty.plane().filter(|plane| plane_failed(context, plane)) {
                duty_failed(context, *duty, plane);
            }
        }
        if !unfinished.is_empty() {
            warn!(
                event.name = "server.start_release_incomplete",
                component = COMPONENT,
                unfinished = %unfinished.join("; "),
                "the start failed, and what it had started was not all released within the \
                 shutdown budget"
            );
        }
    }

    /// Stops `services`, in the order they started, in the reverse of it, and hands each stop to
    /// `records`.
    ///
    /// Returns the names of whatever did not finish: a service that failed, and every service the
    /// budget never reached. A failure does not stop the ones before it from being stopped — the
    /// point of a shutdown is to release as much as it can, not to give up at the first problem.
    async fn stop_services(
        &self,
        context: &ServerContext<'_>,
        services: &[&dyn Service],
        deadline: Instant,
        records: &UnboundedSender<Step>,
    ) -> Vec<String> {
        let mut unfinished = Vec::new();

        for service in services.iter().rev() {
            transition(context, "service.stopping", service.name(), "stopping");

            match within(deadline, service.stop(context)).await {
                Some(Ok(())) => {
                    record(records, SERVICE_STOP, service.name());
                    state(context, "service.stopped", service.name(), "stopped");
                }
                Some(Err(error)) => {
                    warn!(
                        event.name = "service.stop.failed",
                        component = service.name(),
                        error = %error,
                        "the service did not stop cleanly"
                    );
                    unfinished.push(service.name().to_owned());
                }
                None => unfinished.push(format!(
                    "{}: the shutdown budget ran out before it stopped",
                    service.name()
                )),
            }
        }

        unfinished
    }
}

/// Whether the Plane `plane` failed to start: any one of it, when the Host runs several.
fn plane_failed(context: &ServerContext<'_>, plane: &str) -> bool {
    use permguard_core::lifecycle::Phase;

    let failed = |key: &str| context.health().lifecycle().phase(key) == Some(Phase::Failed);
    match context.plane_instances(plane) {
        [] => failed(plane),
        instances => instances.iter().any(|instance| failed(instance.key)),
    }
}

/// Lists `duty`, a service of the `plane` that failed, as failed with it. A duty of a failed Plane
/// is never `running`; a Plane's own listener is not a service and is not listed here.
fn duty_failed(context: &ServerContext<'_>, duty: &dyn Service, plane: &str) {
    use permguard_core::lifecycle::{Kind, ServiceState};

    let lifecycle = context.health().lifecycle();
    if lifecycle
        .component(duty.name())
        .is_some_and(|component| component.kind == Kind::Service)
    {
        lifecycle.service(
            duty.name(),
            ServiceState::Failed,
            None,
            None,
            Some(format!("stopped: the {plane} plane failed to start")),
        );
    }
}

impl ServerHost for DefaultServerHost {
    fn name(&self) -> &'static str {
        "default"
    }

    fn run<'a>(
        &'a self,
        context: &'a ServerContext<'a>,
        shutdown: BoxFuture<'a, ()>,
    ) -> BoxFuture<'a, Result<()>> {
        self.run_closing(context, shutdown, Box::pin(std::future::ready(())))
    }

    fn run_closing<'a>(
        &'a self,
        context: &'a ServerContext<'a>,
        shutdown: BoxFuture<'a, ()>,
        closing: BoxFuture<'a, ()>,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            transition(context, "server.starting", COMPONENT, "starting");

            let mut started = Vec::new();
            if let Err(error) = self.start(context, &mut started).await {
                self.release_failed_start(context, &started).await;
                return Err(error);
            }

            // The Host serves; each Plane reaches Ready on its own, and readiness waits for the
            // required ones.
            context.health().set_ready(true);
            state(context, "server.started", COMPONENT, "started");

            shutdown.await;

            // Readiness goes first and on its own, as soon as the stop is asked and before anything
            // waits on another process: from here the process still finishes what it has, but
            // nothing new should be routed to it (req5 P2).
            context.health().set_ready(false);
            transition(context, "server.stopping", COMPONENT, "stopping");

            // Every Plane drains with the Host; a failed one stays failed, which is terminal.
            // One total budget, aligned with the orchestrator's grace, its clock started with the
            // stop; the drain gets `drain_timeout` of it, the release the rest (WP-2.7).
            let started = Instant::now();
            let deadline = started + context.config().shutdown_timeout();
            // Three parts share the budget and never exceed it (req5 P2): what the stop says to
            // other processes first, while the Planes still serve; the drain; and the release,
            // which seals the trail and frees the store and always keeps the least the
            // configuration guarantees it, `MIN_SHUTDOWN_RELEASE`. The close gets the time the
            // drain does not use, at least that second; past it the stop goes on and says so.
            let release = permguard_core::config::MIN_SHUTDOWN_RELEASE;
            let closing_bound = context
                .config()
                .shutdown_timeout()
                .saturating_sub(context.config().shutdown_drain_timeout());
            if within(started + closing_bound, closing).await.is_none() {
                warn!(
                    event.name = "server.closing_cut",
                    component = COMPONENT,
                    bound_ms = u64::try_from(closing_bound.as_millis()).unwrap_or(u64::MAX),
                    "what the stop says to other processes did not finish within the time the \
                     drain and the release do not use: the stop goes on without it"
                );
            }
            // The drain gets its whole `drain_timeout` from here, less what a close that used
            // its whole time leaves the release short of its reserve: at most that second.
            let drain_deadline = (Instant::now() + context.config().shutdown_drain_timeout())
                .min(deadline.checked_sub(release).unwrap_or(started));
            // The listeners keep serving while an orchestrator removes the endpoint: readiness
            // false is what it reads, and intake closed before it has would refuse what it still
            // routes. So the Planes keep accepting work through the delay and enter Draining
            // only after it, when intake stops (BUG-0280). Inside the drain's budget; a recovery
            // drain has no endpoint to wait out.
            let deregister = context.config().shutdown_deregister_delay();
            if !deregister.is_zero() && !context.config().shutdown_recover_drain() {
                debug!(
                    event.name = "server.deregistering",
                    component = COMPONENT,
                    delay_ms = u64::try_from(deregister.as_millis()).unwrap_or(u64::MAX),
                    "serving while the endpoint is removed"
                );
                tokio::time::sleep_until((started + deregister).min(drain_deadline)).await;
            }
            self.planes_enter(context, permguard_core::lifecycle::Phase::Draining);
            let mut unfinished = self.drain_services(context, drain_deadline, deadline).await;
            let services: Vec<&dyn Service> =
                context.services().iter().map(AsRef::as_ref).collect();
            unfinished.extend(self.release(context, &services, deadline, deadline).await);

            if unfinished.is_empty() {
                state(context, "server.drained", COMPONENT, "drained");
                return Ok(());
            }

            // Never reported clean: the process exits with the incomplete-drain status, and what
            // did not finish is named (WP-2.7).
            warn!(
                event.name = "server.drain_incomplete",
                component = COMPONENT,
                unfinished = %unfinished.join("; "),
                "the drain did not complete within the shutdown budget"
            );
            Err(anyhow::Error::new(permguard_core::IncompleteDrain {
                unfinished,
            }))
        })
    }
}
