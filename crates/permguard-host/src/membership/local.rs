// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The local `policy.mirror` task (WP-7.7): how a Host that runs both Planes mirrors its own
//! Control Plane once configured URLs are gone.
//!
//! ```text
//! mirror_tasks ─▶ the membership tasks, and one local task
//!                   coordinator and authority: this Host; resource: `plane/control`, read whole
//! open_mirror(local) ─▶ a session that calls the Control Plane's `policy.mirror` handler
//!                       in-process: no network, no URL, no TLS
//! ring() ─▶ this Host's own `control.attest` statement and its identity-signed binding
//! ```
//!
//! Everything after the session is the membership task's path: the same pull, the head statements
//! verified under the coordinator's set and naming their authority, the same journal and readiness. The
//! local task has no watch: the round polls it. A membership task is passed through untouched.
//!
//! The local `decisions.ship` and `events.ship` tasks are the same idea for the evidence: the Data
//! Plane's streams shipped to the Control Plane's consumers of the same process, so the Control
//! Plane's public decision and event reads answer what this Host decided.
//!
//! ```text
//! LocalShipping::ship_due ─▶ a subscription per ship task; membership: the nil UUID, task `local`
//!                            selector: `plane/data` and below
//! each batch due ─▶ the Control Plane's ingest handler in-process, under the task's context
//! LocalKeys(data.attest) ─▶ the keys the ingest verifies the batch under: this Host's own set
//! ```
//!
//! The local task reads every run of a stream it covers, whatever fences it (DEC-0034 option A):
//! one opened before the first local pass, which carries no fence, and one a membership's
//! `decisions.ship` or `events.ship` task fences. A membership's task takes the stream's runs from
//! the local task, so a Host that runs both Planes and is a member ships to its coordinator and
//! to its own Control Plane alike (BUG-0229). Nothing here is reachable by a peer: the nil UUID is
//! never minted, so no membership's registration answers for it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::BoxFuture;
use permguard_core::authz::{Resource, Selector};
use permguard_core::identifier::HostId;

use crate::composition::{
    MemberKeys, MirrorRefusal, MirrorSession, MirrorTask, MirrorTasks, MirrorWatch, StreamShipping,
    Subscribed, VerifiedRing,
};
use crate::keys::ring::Ring;
use crate::membership::record::ProgressResource;
use crate::membership::task::{TaskContext, TaskHandler};
use permguard_host_core::manifest::{Limits, TaskType};

/// The membership id the local task carries: the nil UUID, which no membership is ever minted
/// with.
pub const LOCAL_MEMBERSHIP: [u8; 16] = [0; 16];
/// The local task's id.
pub const LOCAL_TASK: &str = "local";
/// The largest message a local session carries: the bound a membership's `policy.mirror` task
/// is usually signed with.
pub const LOCAL_MAX_BODY_BYTES: u64 = 1024 * 1024;
/// The largest batch a local ship pass offers: what a task message's body takes, which the ingest
/// reads a shipment within, local or not. A batch is sealed to this budget and never again, so a
/// larger one would be answered unverifiable at every pass and the stream would stop behind it
/// (BUG-0258).
pub const LOCAL_SHIP_BYTES: u64 = super::record::MAX_BODY_BYTES as u64;

/// The most records a batch of a local task carries: its limits' `max_batch_records`.
pub const LOCAL_BATCH_RECORDS: u64 = 1000;

/// Whether `task` is the local task.
pub fn is_local(task: &MirrorTask) -> bool {
    task.membership_id == LOCAL_MEMBERSHIP && task.task_id == LOCAL_TASK
}

/// The membership tasks, when this Host holds any, and the local task of its own Control Plane.
pub struct LocalMirrors {
    members: Option<Arc<dyn MirrorTasks>>,
    host_id: HostId,
    handler: Arc<dyn TaskHandler>,
    control_attest: Arc<Ring>,
}

impl LocalMirrors {
    /// The local task of the Host `host_id`, served by `handler` (the Control Plane's
    /// `policy.mirror` handler, or the slot it fills) and verified under `control_attest`, beside
    /// `members`' tasks.
    pub fn new(
        members: Option<Arc<dyn MirrorTasks>>,
        host_id: HostId,
        handler: Arc<dyn TaskHandler>,
        control_attest: Arc<Ring>,
    ) -> Self {
        Self {
            members,
            host_id,
            handler,
            control_attest,
        }
    }

    fn task(&self) -> MirrorTask {
        MirrorTask {
            membership_id: LOCAL_MEMBERSHIP,
            task_id: LOCAL_TASK.to_owned(),
            coordinator: self.host_id,
            revision: 0,
            resource: Resource::plane("control").to_string(),
            required: true,
            max_body_bytes: LOCAL_MAX_BODY_BYTES,
            max_concurrency: 1,
            max_rate_per_minute: u64::MAX,
        }
    }

    /// This Host's own `control.attest` set: its epoch, the digest of its keys, its binding and
    /// its keys. `None` while the ring holds no key or no binding of its epoch.
    fn own_ring(&self) -> Option<VerifiedRing> {
        let statement = super::statement_of(&self.control_attest).ok()?;
        Some(VerifiedRing {
            epoch: statement.epoch,
            key_set_digest: permguard_host_core::statement::keys_digest(&statement).ok()?,
            binding: statement.binding.clone(),
            keys: statement.keys,
        })
    }
}

impl MirrorTasks for LocalMirrors {
    fn ended_memberships(&self) -> Vec<String> {
        self.members
            .as_ref()
            .map(|members| members.ended_memberships())
            .unwrap_or_default()
    }

    fn ignored_memberships(&self) -> Vec<String> {
        self.members
            .as_ref()
            .map(|members| members.ignored_memberships())
            .unwrap_or_default()
    }

    fn mirror_tasks(&self) -> Vec<MirrorTask> {
        // A membership task carrying the local task's identity is dropped, whatever the membership
        // side handed over: only this Host's own task is ever routed in-process.
        let mut tasks: Vec<MirrorTask> = self
            .members
            .as_ref()
            .map(|members| members.mirror_tasks())
            .unwrap_or_default()
            .into_iter()
            .filter(|task| task.membership_id != LOCAL_MEMBERSHIP)
            .collect();
        tasks.push(self.task());
        tasks
    }

    fn open_mirror<'a>(
        &'a self,
        task: &'a MirrorTask,
    ) -> BoxFuture<'a, Result<Box<dyn MirrorSession>, MirrorRefusal>> {
        if is_local(task) {
            let session: Box<dyn MirrorSession> = Box::new(LocalSession {
                host_id: self.host_id,
                handler: Arc::clone(&self.handler),
                ring: self.own_ring(),
                calls: 0,
            });
            return Box::pin(async move { Ok(session) });
        }
        match &self.members {
            Some(members) => members.open_mirror(task),
            None => Box::pin(async move { Err(no_membership(task)) }),
        }
    }

    fn watch_mirror<'a>(
        &'a self,
        task: &'a MirrorTask,
        positions: Vec<(String, u64)>,
    ) -> BoxFuture<'a, Result<Box<dyn MirrorWatch>, MirrorRefusal>> {
        if is_local(task) {
            return Box::pin(async move {
                Err(MirrorRefusal {
                    code: permguard_core::codes::host::NOT_SERVED_YET.to_owned(),
                    reason: "the local task has no watch: its round polls".to_owned(),
                })
            });
        }
        match &self.members {
            Some(members) => members.watch_mirror(task, positions),
            None => Box::pin(async move { Err(no_membership(task)) }),
        }
    }
}

fn no_membership(task: &MirrorTask) -> MirrorRefusal {
    MirrorRefusal {
        code: permguard_core::codes::host::MEMBERSHIP_UNKNOWN.to_owned(),
        reason: format!(
            "this Host holds no membership for the task `{}`",
            task.task_id
        ),
    }
}

/// A session of the local task: each message handed to the Control Plane's handler in-process,
/// under the task's context.
struct LocalSession {
    host_id: HostId,
    handler: Arc<dyn TaskHandler>,
    ring: Option<VerifiedRing>,
    calls: u64,
}

impl MirrorSession for LocalSession {
    fn call(&mut self, body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, MirrorRefusal>> {
        self.calls += 1;
        let context = TaskContext {
            membership_id: LOCAL_MEMBERSHIP,
            task_id: LOCAL_TASK.to_owned(),
            task_type: TaskType::POLICY_MIRROR,
            version: 1,
            epoch: 0,
            resource: Resource::plane("control").to_string(),
            selector: Selector::under(Resource::plane("control")),
            member: self.host_id,
            member_plane_id: *permguard_host_core::ids::PlaneId::HOST.as_bytes(),
            request_id: format!("local-{}", self.calls),
            limits: Limits {
                max_body_bytes: LOCAL_MAX_BODY_BYTES,
                max_concurrency: 1,
                max_rate_per_minute: u64::MAX,
                max_batch_records: LOCAL_BATCH_RECORDS,
                retention_seconds: 0,
            },
            channel_binding: [0; 32],
        };
        // The handler reads the catalog where it is called: a ledger's reads from the round's
        // blocking pool (`TaskRemote`), the listing on the round's task — one bounded read, at
        // most `MAX_LISTED_LEDGERS` entries, as a membership's listing is.
        let answer = self
            .handler
            .handle(&context, &body)
            .map_err(|refusal| MirrorRefusal {
                code: refusal.code.to_owned(),
                reason: refusal.reason,
            });
        Box::pin(async move { answer })
    }

    fn ring(&self) -> Option<VerifiedRing> {
        self.ring.clone()
    }

    /// The local task's progress is this Host's own: nobody to report it to.
    fn report(
        &mut self,
        _resources: Vec<ProgressResource>,
    ) -> BoxFuture<'_, Result<(), MirrorRefusal>> {
        Box::pin(async { Ok(()) })
    }
}

/// The keys of the local ship tasks: this Host's own `ring` set as it stands, for its own Data
/// Plane's space alone: composed only for the local ingest, so it never verifies a peer's batch.
pub struct LocalKeys {
    pub ring: Arc<Ring>,
}

impl MemberKeys for LocalKeys {
    fn check(&self, plane_id: &[u8; 16], _purpose: &str, public: &[u8]) -> Result<(), String> {
        if permguard_host_core::rings::space_of(self.ring.id()).map(|space| *space.as_bytes())
            != Some(*plane_id)
        {
            return Err("a local task verifies only this Host's own Data Plane".to_owned());
        }
        let statement = super::statement_of(&self.ring).map_err(|error| error.to_string())?;
        if statement
            .keys
            .iter()
            .filter_map(|text| super::public_of(text))
            .any(|(_, _, key)| key == public)
        {
            Ok(())
        } else {
            Err("the key is not one this Host's own set publishes".to_owned())
        }
    }

    fn identity(
        &self,
        _host_id: &HostId,
    ) -> Result<permguard_host_core::published::Verified, String> {
        Err("a local task has no member Host to verify".to_owned())
    }

    fn keys(&self, plane_id: &[u8; 16], purpose: &str) -> Result<Vec<Vec<u8>>, String> {
        let statement = super::statement_of(&self.ring).map_err(|error| error.to_string())?;
        Ok(statement
            .keys
            .iter()
            .filter_map(|text| super::public_of(text))
            .map(|(_, _, public)| public)
            .filter(|public| self.check(plane_id, purpose, public).is_ok())
            .collect())
    }
}

/// A task that ships a stream, with its version, and what answers its messages in this process.
pub type LocalTask = ((TaskType, u64), Arc<dyn TaskHandler>);

/// The local ship tasks of a Host that runs both Planes: its Data Plane's decisions and events
/// shipped to its own Control Plane's consumers, in-process.
pub struct LocalShipping {
    engine: Arc<dyn StreamShipping>,
    tasks: Vec<LocalTask>,
    host_id: HostId,
    data_attest: Arc<Ring>,
    calls: AtomicU64,
    /// Held by a pass: two never ship the same stream at once.
    passing: Mutex<()>,
}

impl LocalShipping {
    /// The engine its tasks ship from: the Host's, the member side's too.
    pub fn engine(&self) -> &Arc<dyn StreamShipping> {
        &self.engine
    }

    /// The local ship tasks of the Host `host_id`: `engine`'s streams, each shipped to what answers
    /// its task in `tasks` (the Control Plane's ingest handlers), the subscription's epoch
    /// `data_attest`'s.
    pub fn new(
        engine: Arc<dyn StreamShipping>,
        tasks: Vec<LocalTask>,
        host_id: HostId,
        data_attest: Arc<Ring>,
    ) -> Self {
        Self {
            engine,
            tasks,
            host_id,
            data_attest,
            calls: AtomicU64::new(0),
            passing: Mutex::new(()),
        }
    }

    /// The subscriptions' epoch: the `data.attest` set's, so a rotation resumes a paused one and
    /// rolls its runs over. `None` while the ring cannot state its set.
    fn epoch(&self) -> Option<u64> {
        super::statement_of(&self.data_attest)
            .ok()
            .map(|statement| statement.epoch)
    }

    fn context(
        &self,
        (task_type, version): (TaskType, u64),
        epoch: u64,
        resource: &str,
    ) -> TaskContext {
        let calls = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
        TaskContext {
            membership_id: LOCAL_MEMBERSHIP,
            task_id: LOCAL_TASK.to_owned(),
            task_type,
            version,
            epoch,
            resource: resource.to_owned(),
            selector: local_selector(),
            member: self.host_id,
            member_plane_id: permguard_host_core::rings::space_of(self.data_attest.id())
                .map_or([0; 16], |space| *space.as_bytes()),
            request_id: format!("local-ship-{calls}"),
            limits: Limits {
                max_body_bytes: LOCAL_MAX_BODY_BYTES,
                max_concurrency: 1,
                max_rate_per_minute: u64::MAX,
                max_batch_records: LOCAL_BATCH_RECORDS,
                retention_seconds: 0,
            },
            channel_binding: [0; 32],
        }
    }

    /// Keeps the local subscriptions, shipping nothing: what a drain judges against.
    pub fn register(&self) -> Result<(), String> {
        let Some(epoch) = self.epoch() else {
            return Ok(());
        };
        let selector = local_selector();
        self.engine
            .retain(&LOCAL_MEMBERSHIP, &[LOCAL_TASK.to_owned()])?;
        for ((task_type, _), _) in &self.tasks {
            let subscription = subscribed(*task_type, epoch, &selector);
            self.engine.due(&subscription)?;
            // A stream not read is not one owed nothing.
            if let Some(unread) = self.engine.unread(&subscription).into_iter().next() {
                return Err(unread);
            }
        }
        Ok(())
    }

    /// Ships every batch the local subscriptions have due to the Control Plane's handlers.
    /// Answers how many batches were answered and the runs dropped on `ledger_not_held`, which
    /// the caller records; a failure is logged, and the next pass retries.
    pub fn ship_due(&self) -> LocalRound {
        let _passing = self.passing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut round = LocalRound::default();
        let Some(epoch) = self.epoch() else {
            return round;
        };
        let selector = local_selector();
        if let Err(error) = self
            .engine
            .retain(&LOCAL_MEMBERSHIP, &[LOCAL_TASK.to_owned()])
        {
            warn_failed(&error);
        }
        for (task, handler) in &self.tasks {
            let subscription = subscribed(task.0, epoch, &selector);
            let resources = match self.engine.due(&subscription) {
                Ok(resources) => resources,
                Err(error) => {
                    warn_failed(&error);
                    continue;
                }
            };
            for resource in resources {
                if let Err(error) = self.ship_stream(
                    &subscription,
                    *task,
                    handler.as_ref(),
                    &resource,
                    &mut round,
                ) {
                    warn_failed(&error);
                }
            }
        }
        round
    }

    /// Ships `resource`'s stream until the engine has nothing due or an answer stops it.
    fn ship_stream(
        &self,
        subscription: &Subscribed<'_>,
        task: (TaskType, u64),
        handler: &dyn TaskHandler,
        resource: &str,
        round: &mut LocalRound,
    ) -> Result<(), String> {
        while let Some(shipment) = self.engine.next(
            subscription,
            resource,
            LOCAL_SHIP_BYTES,
            LOCAL_BATCH_RECORDS,
        )? {
            let context = self.context(task, subscription.epoch, resource);
            let started = match &shipment.start {
                Some(start) => handler.start(&context, start),
                None => Ok(()),
            };
            match started.and_then(|()| handler.handle(&context, &shipment.body)) {
                Ok(answer) => {
                    round.shipped += 1;
                    if !self
                        .engine
                        .answered(subscription, resource, &shipment, &answer)?
                    {
                        break;
                    }
                }
                // A zone or a ledger the Control Plane does not hold, or a tenant it fences
                // `deleting`: the run is dropped, never sent again (Tenants on the volume).
                Err(refusal) if refusal.code == permguard_core::codes::stream::LEDGER_NOT_HELD => {
                    let through = self.engine.dropped(subscription, resource, &shipment)?;
                    round.dropped.push(Dropped {
                        task_id: subscription.task_id.to_owned(),
                        resource: resource.to_owned(),
                        run: permguard_core::encoding::hex(&shipment.run),
                        through,
                    });
                }
                Err(refusal)
                    if refusal.code == permguard_core::codes::stream::STORE_UNAVAILABLE
                        || refusal.code == permguard_core::codes::iam::TENANT_FENCED =>
                {
                    self.engine.deferred(subscription, resource)?;
                    break;
                }
                Err(refusal) => {
                    return Err(format!(
                        "the Control Plane refused a batch: {}: {}",
                        refusal.code, refusal.reason
                    ));
                }
            }
        }
        Ok(())
    }
}

/// What one pass of the local ship tasks did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalRound {
    /// The batches the Control Plane answered.
    pub shipped: usize,
    /// The runs it refused `ledger_not_held`, dropped: never sent again.
    pub dropped: Vec<Dropped>,
}

/// A run dropped on `ledger_not_held`, for the Host's trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    pub task_id: String,
    pub resource: String,
    pub run: String,
    /// The last sequence dropped.
    pub through: u64,
}

/// What the local ship tasks cover: every stream of the Data Plane.
fn local_selector() -> Selector {
    Selector::under(Resource::plane("data"))
}

fn subscribed(task_type: TaskType, epoch: u64, selector: &Selector) -> Subscribed<'_> {
    Subscribed {
        membership_id: LOCAL_MEMBERSHIP,
        task_type,
        task_id: LOCAL_TASK,
        required: true,
        epoch,
        selector,
        coordinator_boot_id: None,
    }
}

fn warn_failed(error: &str) {
    tracing::warn!(
        event.name = "host.local_ship_failed",
        component = "host",
        error = %error,
        "the local ship tasks could not ship now: the next pass tries again"
    );
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Mutex;
    use std::time::Duration;

    use permguard_core::assurance::AssuranceProfile;

    use super::*;
    use crate::identity::{self, Identity, Suite};
    use crate::keys::ring::Policy;
    use crate::keys::ring::testing::CONTROL_ATTEST;
    use crate::refusal::Refusal;
    use crate::time::TimeGuard;
    use permguard_host_core::storage::volume::Volume;

    /// A handler that records the context of every call and answers with the body it got.
    #[derive(Default)]
    struct Echo {
        seen: Mutex<Vec<TaskContext>>,
    }

    impl TaskHandler for Echo {
        fn handle(&self, context: &TaskContext, body: &[u8]) -> Result<Vec<u8>, Refusal> {
            self.seen.lock().expect("the log").push(context.clone());
            if body == b"refuse" {
                return Err(Refusal {
                    code: permguard_core::codes::common::NOT_FOUND,
                    reason: "asked to".to_owned(),
                });
            }
            Ok(body.to_vec())
        }
    }

    /// A membership side holding one task, whose sessions this suite never opens.
    struct Members(MirrorTask);

    impl MirrorTasks for Members {
        fn mirror_tasks(&self) -> Vec<MirrorTask> {
            vec![self.0.clone()]
        }

        fn open_mirror<'a>(
            &'a self,
            _task: &'a MirrorTask,
        ) -> BoxFuture<'a, Result<Box<dyn MirrorSession>, MirrorRefusal>> {
            Box::pin(async {
                Err(MirrorRefusal {
                    code: "membership".to_owned(),
                    reason: "the membership's own session".to_owned(),
                })
            })
        }

        fn watch_mirror<'a>(
            &'a self,
            _task: &'a MirrorTask,
            _positions: Vec<(String, u64)>,
        ) -> BoxFuture<'a, Result<Box<dyn MirrorWatch>, MirrorRefusal>> {
            Box::pin(async {
                Err(MirrorRefusal {
                    code: "membership".to_owned(),
                    reason: "the membership's own watch".to_owned(),
                })
            })
        }
    }

    /// A Host's identity and its `control.attest` ring, bound and holding its first key.
    fn host(tag: &str) -> (Volume, Arc<Identity>, Arc<Ring>) {
        let root = std::env::temp_dir().join(format!(
            "permguard-host-local-mirror-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let time = Arc::new(TimeGuard::system(Duration::from_secs(30)));
        let identity = Arc::new(
            Identity::provision(
                &volume,
                Arc::new(crate::keys::FileKeyProvider::new(
                    identity::directories(&volume).expect("the identity").1,
                )),
                Suite::Ed25519Sha256V1,
                permguard_core::time::unix_now(),
                permguard_core::time::unix_now() * 1000,
            )
            .expect("provisioned"),
        );
        let ring = Arc::new(
            Ring::open(
                &volume,
                CONTROL_ATTEST,
                Suite::Ed25519Sha256V1,
                Policy {
                    publish_ahead: Duration::from_secs(600),
                    rotate_every: Duration::from_secs(3600),
                    retain: Duration::from_secs(7200),
                },
                time,
            )
            .expect("the ring opens")
            .with_binder(identity.clone()),
        );
        ring.maintain_now().expect("the first key");
        (volume, identity, ring)
    }

    fn local_of(tasks: &[MirrorTask]) -> MirrorTask {
        tasks
            .iter()
            .find(|task| is_local(task))
            .expect("the local task")
            .clone()
    }

    /// WP-7.7: the local task stands beside the membership tasks, coordinated and authorized by
    /// this Host, reading its whole Control Plane; a membership task is passed through untouched.
    #[tokio::test]
    async fn the_local_task_stands_beside_the_membership_tasks() {
        let (_volume, identity, ring) = host("tasks");
        let membership = MirrorTask {
            membership_id: [7; 16],
            task_id: "policy-mirror".to_owned(),
            coordinator: HostId::from_bytes([9; 16]),
            revision: 3,
            resource: "plane/control/tenant/platform/profile/native/zone/acme/*".to_owned(),
            required: false,
            max_body_bytes: 1024,
            max_concurrency: 4,
            max_rate_per_minute: 600,
        };
        let mirrors = LocalMirrors::new(
            Some(Arc::new(Members(membership.clone()))),
            identity.host_id(),
            Arc::new(Echo::default()),
            ring,
        );
        let tasks = mirrors.mirror_tasks();
        assert_eq!(tasks.len(), 2);
        assert!(tasks.contains(&membership));
        let local = local_of(&tasks);
        assert_eq!(local.coordinator, identity.host_id());
        assert_eq!(local.resource, "plane/control");
        assert!(local.required, "a Host waits for its own Control Plane");
        assert!(!is_local(&membership));

        // The membership's task opens and watches on the membership side.
        let refused = mirrors
            .open_mirror(&membership)
            .await
            .err()
            .expect("the membership side answers");
        assert_eq!(refused.code, "membership");
        let refused = mirrors
            .watch_mirror(&membership, Vec::new())
            .await
            .err()
            .expect("the membership side answers");
        assert_eq!(refused.code, "membership");

        // A membership task carrying the local task's identity is never passed off as local.
        let forged = MirrorTask {
            membership_id: LOCAL_MEMBERSHIP,
            task_id: LOCAL_TASK.to_owned(),
            coordinator: HostId::from_bytes([9; 16]),
            revision: 1,
            resource: "plane/control".to_owned(),
            required: true,
            max_body_bytes: 1024,
            max_concurrency: 4,
            max_rate_per_minute: 600,
        };
        let guarded = LocalMirrors::new(
            Some(Arc::new(Members(forged))),
            identity.host_id(),
            Arc::new(Echo::default()),
            {
                let (_, _, ring) = host("tasks-forged");
                ring
            },
        );
        let tasks = guarded.mirror_tasks();
        assert_eq!(tasks.len(), 1, "only this Host's own local task");
        assert_eq!(tasks[0].coordinator, identity.host_id());

        // Without memberships the local task is the only one, and no other opens.
        let alone = LocalMirrors::new(None, identity.host_id(), Arc::new(Echo::default()), {
            let (_, _, ring) = host("tasks-alone");
            ring
        });
        assert_eq!(alone.mirror_tasks().len(), 1);
        let refused = alone
            .open_mirror(&membership)
            .await
            .err()
            .expect("no membership answers it");
        assert_eq!(
            refused.code,
            permguard_core::codes::host::MEMBERSHIP_UNKNOWN
        );
    }

    /// WP-7.7: a local session hands each message to the Control Plane's handler in-process, under
    /// the local task's context reading the whole Control Plane, and passes its refusal back; it
    /// pins this Host's own `control.attest` set, binding included; it reports to nobody and has
    /// no watch.
    #[tokio::test]
    async fn a_local_session_calls_the_handler_in_process_under_the_hosts_own_ring() {
        let (_volume, identity, ring) = host("session");
        let echo = Arc::new(Echo::default());
        let mirrors = LocalMirrors::new(
            None,
            identity.host_id(),
            Arc::clone(&echo) as Arc<dyn TaskHandler>,
            Arc::clone(&ring),
        );
        let task = local_of(&mirrors.mirror_tasks());
        let mut session = mirrors.open_mirror(&task).await.expect("opens");

        assert_eq!(
            session.call(b"hello".to_vec()).await.expect("answered"),
            b"hello"
        );
        let refused = session.call(b"refuse".to_vec()).await.expect_err("refused");
        assert_eq!(refused.code, permguard_core::codes::common::NOT_FOUND);
        let seen = echo.seen.lock().expect("the log").clone();
        assert_eq!(seen.len(), 2);
        let context = &seen[0];
        assert_eq!(context.membership_id, LOCAL_MEMBERSHIP);
        assert_eq!(context.task_id, LOCAL_TASK);
        assert_eq!(context.task_type, TaskType::POLICY_MIRROR);
        assert_eq!(context.member, identity.host_id());
        assert_eq!(context.resource, "plane/control");
        assert!(
            context.selector.covers_descendants(),
            "the whole Control Plane"
        );
        assert_ne!(seen[0].request_id, seen[1].request_id);

        let statement = crate::membership::statement_of(&ring).expect("the statement");
        let pinned = session.ring().expect("the Host's own set");
        assert_eq!(pinned.epoch, statement.epoch);
        assert_eq!(pinned.binding, statement.binding);
        assert_eq!(pinned.keys, statement.keys);
        assert_eq!(
            pinned.key_set_digest,
            permguard_host_core::statement::keys_digest(&statement).expect("digested")
        );

        session
            .report(Vec::new())
            .await
            .expect("nobody to report to");
        let refused = mirrors
            .watch_mirror(&task, Vec::new())
            .await
            .err()
            .expect("no watch");
        assert_eq!(refused.code, permguard_core::codes::host::NOT_SERVED_YET);
    }

    /// An engine holding one stream of two batches, recording what the pass does with them.
    #[derive(Default)]
    struct Batches {
        unread: Vec<String>,
        sent: Mutex<u64>,
        log: Mutex<Vec<String>>,
    }

    impl StreamShipping for Batches {
        fn due(&self, subscription: &Subscribed<'_>) -> Result<Vec<String>, String> {
            self.log.lock().expect("the log").push(format!(
                "due {} {} {}",
                subscription.task_type.as_str(),
                subscription.task_id,
                subscription.required
            ));
            Ok(match subscription.task_type {
                TaskType::DECISIONS_SHIP => {
                    vec!["plane/data/tenant/platform/profile/native/zone/z/ledger/l".to_owned()]
                }
                _ => Vec::new(),
            })
        }

        fn unread(&self, _subscription: &Subscribed<'_>) -> Vec<String> {
            self.unread.clone()
        }

        fn next(
            &self,
            _subscription: &Subscribed<'_>,
            _resource: &str,
            max_bytes: u64,
            max_records: u64,
        ) -> Result<Option<crate::composition::Shipment>, String> {
            assert_eq!(max_bytes, LOCAL_SHIP_BYTES);
            assert_eq!(max_records, LOCAL_BATCH_RECORDS);
            let mut sent = self.sent.lock().expect("the count");
            if *sent == 2 {
                return Ok(None);
            }
            *sent += 1;
            Ok(Some(crate::composition::Shipment {
                request_id: format!("r{sent}"),
                body: format!("batch-{sent}").into_bytes(),
                run: [1; 16],
                first_seq: *sent,
                last_seq: *sent,
                start: None,
            }))
        }

        fn answered(
            &self,
            _subscription: &Subscribed<'_>,
            _resource: &str,
            shipment: &crate::composition::Shipment,
            answer: &[u8],
        ) -> Result<bool, String> {
            assert_eq!(answer, shipment.body.as_slice(), "the handler's own answer");
            self.log
                .lock()
                .expect("the log")
                .push(format!("answered {}", shipment.last_seq));
            Ok(true)
        }

        fn deferred(&self, _subscription: &Subscribed<'_>, resource: &str) -> Result<(), String> {
            self.log
                .lock()
                .expect("the log")
                .push(format!("deferred {resource}"));
            Ok(())
        }

        fn retain(&self, membership_id: &[u8; 16], task_ids: &[String]) -> Result<(), String> {
            assert_eq!(*membership_id, LOCAL_MEMBERSHIP);
            assert_eq!(task_ids, [LOCAL_TASK.to_owned()]);
            Ok(())
        }

        fn refused(&self) -> Result<Vec<crate::composition::RefusedShipping>, String> {
            Ok(Vec::new())
        }
    }

    /// A handler that cannot keep a batch now.
    struct Unavailable;

    impl TaskHandler for Unavailable {
        fn handle(&self, _context: &TaskContext, _body: &[u8]) -> Result<Vec<u8>, Refusal> {
            Err(Refusal {
                code: permguard_core::codes::stream::STORE_UNAVAILABLE,
                reason: "not now".to_owned(),
            })
        }
    }

    /// The local ship tasks hand each due batch to the Control Plane's handler in-process, under
    /// the local membership, a required subscription of `plane/data` at the `data.attest` epoch;
    /// a store that cannot keep a batch now backs the subscription off.
    #[test]
    fn the_local_ship_tasks_hand_every_batch_to_the_handler_in_process() {
        let (_volume, identity, ring) = host("ship");
        let epoch = super::super::statement_of(&ring)
            .expect("a statement")
            .epoch;
        let engine = Arc::new(Batches::default());
        let decisions = Arc::new(Echo::default());
        let events = Arc::new(Echo::default());
        let local = LocalShipping::new(
            Arc::clone(&engine) as Arc<dyn StreamShipping>,
            vec![
                ((TaskType::DECISIONS_SHIP, 1), Arc::clone(&decisions) as _),
                ((TaskType::EVENTS_SHIP, 1), Arc::clone(&events) as _),
            ],
            identity.host_id(),
            Arc::clone(&ring),
        );
        assert_eq!(local.ship_due().shipped, 2);
        assert_eq!(
            *engine.log.lock().expect("the log"),
            [
                "due decisions.ship local true",
                "answered 1",
                "answered 2",
                "due events.ship local true",
            ]
        );
        let seen = decisions.seen.lock().expect("the log").clone();
        assert_eq!(seen.len(), 2);
        for context in &seen {
            assert_eq!(context.membership_id, LOCAL_MEMBERSHIP);
            assert_eq!(context.task_id, LOCAL_TASK);
            assert_eq!(context.task_type, TaskType::DECISIONS_SHIP);
            assert_eq!(context.epoch, epoch);
            assert_eq!(context.member, identity.host_id());
            assert_eq!(
                context.resource,
                "plane/data/tenant/platform/profile/native/zone/z/ledger/l"
            );
            assert_eq!(context.selector, Selector::under(Resource::plane("data")));
        }
        assert_ne!(seen[0].request_id, seen[1].request_id);
        assert!(events.seen.lock().expect("the log").is_empty());

        // What a drain judges against: a stream not read is not one owed nothing.
        assert_eq!(local.register(), Ok(()));
        let damaged = LocalShipping::new(
            Arc::new(Batches {
                unread: vec!["damaged".to_owned()],
                ..Batches::default()
            }),
            vec![((TaskType::DECISIONS_SHIP, 1), Arc::new(Unavailable))],
            identity.host_id(),
            Arc::clone(&ring),
        );
        assert_eq!(damaged.register(), Err("damaged".to_owned()));

        let engine = Arc::new(Batches::default());
        let deferring = LocalShipping::new(
            Arc::clone(&engine) as Arc<dyn StreamShipping>,
            vec![
                ((TaskType::DECISIONS_SHIP, 1), Arc::new(Unavailable)),
                ((TaskType::EVENTS_SHIP, 1), Arc::new(Unavailable)),
            ],
            identity.host_id(),
            ring,
        );
        assert_eq!(deferring.ship_due().shipped, 0);
        assert_eq!(
            *engine.log.lock().expect("the log"),
            [
                "due decisions.ship local true",
                "deferred plane/data/tenant/platform/profile/native/zone/z/ledger/l",
                "due events.ship local true",
            ]
        );
    }

    /// The local keys are the ring's own set, for its own space alone: every key it publishes
    /// verifies, another key or another space's batch does not.
    #[test]
    fn the_local_keys_are_the_rings_own_set_for_its_own_space() {
        let (_volume, _identity, ring) = host("keys");
        let statement = super::super::statement_of(&ring).expect("a statement");
        let space = *permguard_host_core::rings::space_of(ring.id())
            .expect("a space's ring")
            .as_bytes();
        let keys = LocalKeys {
            ring: Arc::clone(&ring),
        };
        let published: Vec<Vec<u8>> = statement
            .keys
            .iter()
            .filter_map(|text| super::super::public_of(text))
            .map(|(_, _, public)| public)
            .collect();
        assert!(!published.is_empty());
        for public in &published {
            keys.check(&space, CONTROL_ATTEST, public)
                .expect("a key the ring publishes");
        }
        assert!(keys.check(&space, CONTROL_ATTEST, &[7; 32]).is_err());
        assert!(keys.check(&[9; 16], CONTROL_ATTEST, &published[0]).is_err());
        assert!(
            keys.identity(&HostId::from_bytes([1; 16])).is_err(),
            "no member Host"
        );
    }
}
