// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The NOTP domain: the git-like store behind every ledger, served by the
//! same layering the catalog set — a facade both transports call, with the
//! engine, auditing, quotas and the error taxonomy below them.
//!
//! One store instance per ledger, shared for the process's lifetime: the
//! ref compare-and-swap serialises on the store's own lock, so two pushes
//! against one ledger contend exactly there and nowhere else. Pulls never
//! wait.

pub mod mirror;

use permguard_core::keys::PublicSet as _;
use std::sync::Arc;

use permguard_core::catalog::{Catalog, Selector};
use permguard_core::fence::FencedCall;
use permguard_core::identifier::Tenant;
use permguard_core::metrics::labels;
use permguard_core::metrics::{Metric, Metrics, SECONDS};
use permguard_core::{ApiError, Disclosure, ErrorClass, Subject};

use crate::engine::{Engine, EngineError, EngineLimits, LedgerIdentity};
use crate::store::{LedgerStore, Ledgers};
use permguard_notp::*;
use permguard_objects::statement::HeadStatement;
use permguard_objects::{compress, limits};

/// NOTP operations answered — `op` is one of the six verbs, `outcome` is the
/// error class that ended it (`ok` when none did). Both label sets are small
/// and fixed: nothing here comes from a client.
const OPERATIONS: Metric = Metric::counter(
    "permguard_notp_operations_total",
    "NOTP operations answered, by operation and outcome.",
);

/// How long each verb took, end to end at the facade.
const OPERATION_SECONDS: Metric = Metric::histogram(
    "permguard_notp_operation_seconds",
    "How long NOTP operations took, by operation.",
    SECONDS,
);

/// Bucket boundaries for things counted per batch, up to the batch ceiling.
const COUNTS: &[f64] = &[1.0, 2.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0];

/// Objects carried by one transfer batch.
const BATCH_OBJECTS: Metric = Metric::histogram(
    "permguard_notp_batch_objects",
    "Objects carried by one upload or fetch batch, by operation.",
    COUNTS,
);

/// Bytes carried on the wire by transfer batches — what capacity planning
/// reads, and what shows whether compression is earning its keep.
const WIRE_BYTES: Metric = Metric::counter(
    "permguard_notp_wire_bytes_total",
    "Bytes carried by NOTP batches on the wire, by operation and encoding.",
);

/// What every NOTP operation runs with.
#[derive(Clone)]
pub struct NotpFacade {
    pub catalog: Arc<dyn Catalog>,
    /// The tenants' fences, read at every call about a tenant (`req1-iam-community.md`, Tenants),
    /// and carried to the Data Planes with `policy.mirror`.
    pub fences: Arc<crate::fences::Fences>,
    /// What hands out the store of each ledger: one a ledger, shared with everything else that
    /// reads and writes it, so that they meet in its holds.
    pub ledgers: Arc<dyn Ledgers>,
    /// The ring that signs head statements — the git-like ring, never the
    /// one sealing the audit trail.
    pub keys: permguard_host::composition::Signer<permguard_host::composition::HeadStatementV1>,
    pub limits: EngineLimits,
    /// How long a transfer session stays open, and how long a closed one is kept (WP-7.12).
    pub transfer: crate::engine::TransferPolicy,
    /// The Host's mutation transaction, for the ref updates (WP-3.6).
    pub mutations: permguard_host::composition::MutationHandle,
    /// Where a commit's `WatchRefs` hint goes, when the Host keeps watches.
    pub hints: Option<permguard_host::composition::Hints>,
    /// The `host_id` of this Control Plane Host, the authority every head statement names (WP-7.1).
    pub authority: [u8; 16],
    /// What this deployment has opted into among the provisional contracts, for the ingest gate.
    pub enabled: permguard_languages::registry::Enabled,
    /// Whether batches ride deflate-compressed — advertised at negotiation,
    /// echoed per batch; the engine below only ever sees canonical bytes.
    pub compression: bool,
    pub recorder: Option<crate::handles::Audit>,
    pub disclosure: Disclosure,
    pub audit_refusals: bool,
    /// Where the numbers go; a handle that may hold nothing, costing a branch.
    pub metrics: Metrics,
    /// The Host's authorization, before anything is resolved (WP-2.4): `policy.push` on the exact
    /// ledger for a push, `catalog.read` on it for a ref read, a pull or a fetch until the Host
    /// task transport of WP-4.x carries pulls for `policy.mirror` members; the key ring stays open,
    /// being the public keys.
    pub authorization: Arc<permguard_host::composition::Authorization>,
    /// The Host's presentation and the statement of the ring head statements verify under, which
    /// `GetRingStatement` answers open, as the key ring (iteration 06, D9): `None` when the Host
    /// composes no identity to present them under.
    pub presentation: Option<permguard_host::composition::RingPresentation>,
    /// The Control Plane's credential, which proves its identifier at a workspace's first
    /// contact (`req1-iam-community.md` Workspace remotes): `None` when it has none, and then it
    /// proves nothing.
    pub credential: Option<permguard_host::first_contact::SigningCredential>,
    /// The Control Plane's store pool, every operation a transport asks runs in
    /// ([`NotpFacade::pooled`]).
    pub pool: permguard_host::blocking::Blocking,
}

/// A head statement's `signed_at` is the signing ring's time: the Host's time guard for the ring
/// the Host hands out (WP-2.12).
impl permguard_core::time::Clock for NotpFacade {
    fn now(&self) -> i64 {
        self.keys.signing_time()
    }
}

impl NotpFacade {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        catalog: Arc<dyn Catalog>,
        fences: Arc<crate::fences::Fences>,
        ledgers: Arc<dyn Ledgers>,
        keys: permguard_host::composition::Signer<permguard_host::composition::HeadStatementV1>,
        authority: [u8; 16],
        limits: EngineLimits,
        transfer: crate::engine::TransferPolicy,
        mutations: permguard_host::composition::MutationHandle,
        hints: Option<permguard_host::composition::Hints>,
        enabled: permguard_languages::registry::Enabled,
        compression: bool,
        recorder: Option<crate::handles::Audit>,
        disclosure: Disclosure,
        audit_refusals: bool,
        metrics: Metrics,
        authorization: Arc<permguard_host::composition::Authorization>,
        pool: permguard_host::blocking::Blocking,
    ) -> Self {
        Self {
            catalog,
            fences,
            ledgers,
            keys,
            authority,
            limits,
            transfer,
            mutations,
            hints,
            enabled,
            compression,
            recorder,
            disclosure,
            audit_refusals,
            metrics,
            authorization,
            presentation: None,
            credential: None,
            pool,
        }
    }

    /// Runs `operation` over this facade to its end on a thread of the Control Plane's store
    /// pool (`req5-startup-and-lab-robustness.md`, P1): each object a ledger's store reads, from a
    /// disk, PostgreSQL or S3, blocks that thread and never an async worker, and its statements end
    /// with the request. A full pool refuses it at once, `overloaded` (503), as the surface's own
    /// budget does, rather than queue it behind work it cannot bound.
    pub async fn pooled<T, F, Fut>(&self, operation: F) -> Result<T, crate::refusal::Refusal>
    where
        F: FnOnce(NotpFacade) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T, crate::refusal::Refusal>>,
        T: Send + 'static,
    {
        let facade = self.clone();
        self.pool
            .run_to_end(&[], move || operation(facade))
            .await
            .unwrap_or_else(|refused| Err(refused.refusal(crate::COMPONENT).into()))
    }

    /// Whether `actor` may read the ledger `zone`/`ledger` names: `catalog.read` on the exact
    /// ledger, the interim operation for a pull until `policy.mirror` members arrive over the Host
    /// task transport (WP-4.x; owner decision, 2026-10-06). Two stages, as for a push.
    fn authorize_read(
        &self,
        actor: &permguard_core::authz::Actor,
        zone: &str,
        ledger: &str,
    ) -> Result<Tenant, crate::refusal::Refusal> {
        self.authorize_as(
            actor,
            permguard_core::authz::operations::CATALOG_READ,
            zone,
            ledger,
        )
    }

    /// Whether `actor` may push to the ledger `zone`/`ledger` names, by id or by name: a caller
    /// with nothing for `policy.push` under this plane is refused before any lookup, the exact
    /// ledger is authorized once resolved, and a name that resolves to nothing is out of scope
    /// unless the caller's grants cover the whole plane or zone (owner decision, 2026-10-06).
    fn authorize_push(
        &self,
        actor: &permguard_core::authz::Actor,
        zone: &str,
        ledger: &str,
    ) -> Result<Tenant, crate::refusal::Refusal> {
        self.authorize_as(
            actor,
            permguard_core::authz::operations::POLICY_PUSH,
            zone,
            ledger,
        )
    }

    /// The two stages under `operation`, through the catalog's gate: the call's ledger resource
    /// checked before the zone is read ([`crate::catalog::gate`]). Answers the zone's tenant, the
    /// one the rest of the call reads in.
    fn authorize_as(
        &self,
        actor: &permguard_core::authz::Actor,
        operation: &str,
        zone: &str,
        ledger: &str,
    ) -> Result<Tenant, crate::refusal::Refusal> {
        crate::catalog::gate::Gate {
            authorization: &self.authorization,
            catalog: self.catalog.as_ref(),
            fences: &self.fences,
            step: crate::catalog::gate::Step::Ordinary,
        }
        .ledger_in_its_tenant(actor, operation, zone, ledger)
        .map(|(zone, _)| zone.tenant)
    }

    /// Counts one finished operation and observes how long it took. The
    /// outcome label is the error class, which is small and fixed by the
    /// taxonomy — never a message, never anything a client wrote.
    fn observed<T>(
        &self,
        op: &'static str,
        started: std::time::Instant,
        result: Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let outcome = match &result {
            Ok(_) => "ok",
            Err(error) => error.class().as_str(),
        };
        self.metrics
            .count(&OPERATIONS, &[(labels::OP, op), (labels::OUTCOME, outcome)]);
        self.metrics.observe(
            &OPERATION_SECONDS,
            &[(labels::OP, op)],
            started.elapsed().as_secs_f64(),
        );
        result
    }

    /// Observes one transfer batch: how many objects, and how many bytes as
    /// they actually rode the wire.
    fn observed_batch(&self, op: &'static str, objects: usize, wire_bytes: u64, encoding: &str) {
        self.metrics
            .observe(&BATCH_OBJECTS, &[(labels::OP, op)], objects as f64);
        self.metrics.add(
            &WIRE_BYTES,
            &[(labels::OP, op), (labels::ENCODING, encoding)],
            wire_bytes as f64,
        );
    }

    /// The ids of the zone and ledger a request names, by name or id, in `tenant`, the zone's.
    pub fn ledger_ids(
        &self,
        tenant: Tenant,
        zone: &str,
        ledger: &str,
    ) -> Result<(String, String), ApiError> {
        let zone = self
            .catalog
            .get_zone(tenant, &Selector::parse(zone))
            .map_err(crate::catalog::api_error)?;
        let ledger = self
            .catalog
            .get_ledger(
                tenant,
                &Selector::Id(zone.id.clone()),
                &Selector::parse(ledger),
            )
            .map_err(crate::catalog::api_error)?;
        Ok((zone.id, ledger.id))
    }

    /// Resolves the ledger a request names — name or id, like every surface —
    /// and answers its identity plus its process-shared store. A push to an archived ledger is
    /// refused `ledger_archived` (WP-7.3b); a pull or a fetch keeps reading it. Every access to a
    /// re-homed ledger its re-home has not filled is refused `import_incomplete` (BUG-0390).
    fn resolve(
        &self,
        tenant: Tenant,
        zone: &str,
        ledger: &str,
        access: Access,
    ) -> Result<(LedgerIdentity, Arc<dyn LedgerStore>), ApiError> {
        // NOTP's routes name no tenant: the zone's own, which the call's gate found in the
        // tenants its caller reaches, or the one its task session names; only that one is read.
        let zone = self
            .catalog
            .get_zone(tenant, &Selector::parse(zone))
            .map_err(crate::catalog::api_error)?;
        let ledger = self
            .catalog
            .get_ledger(
                zone.tenant,
                &Selector::Id(zone.id.clone()),
                &Selector::parse(ledger),
            )
            .map_err(crate::catalog::api_error)?;
        if access == Access::Push && ledger.state == permguard_core::LedgerState::Archived {
            return Err(ApiError::new(
                ErrorClass::Conflict,
                permguard_core::codes::catalog::LEDGER_ARCHIVED,
                "the ledger is archived: it is read, and takes no push until it is restored",
            ));
        }

        let store = self.ledgers.ledger(zone.tenant, &zone.id, &ledger.id);
        // A re-homed ledger its re-home has not filled serves nothing and takes nothing: no part
        // of the imported history is answered as if it were whole, and no push starts a history
        // that leaves it behind (BUG-0390).
        if crate::catalog::imports::incomplete(store.as_ref(), &ledger)
            .map_err(|error| api_error(error.into()))?
        {
            return Err(ApiError::new(
                ErrorClass::Conflict,
                permguard_core::codes::catalog::IMPORT_INCOMPLETE,
                format!(
                    "the re-home that created the ledger `{}` has not filled it: it serves no \
                     pull and takes no push until it is; if that import stopped, run it again, \
                     the same archive as the same ledger, and it fills this one",
                    ledger.name
                ),
            ));
        }

        Ok((
            LedgerIdentity {
                tenant: zone.tenant,
                zone_id: zone.id,
                ledger_id: ledger.id,
            },
            store,
        ))
    }

    /// The principal `actor`'s transfer sessions are bound to. Authorization refused an actor no
    /// rule maps before any engine is built.
    fn caller_of(actor: &permguard_core::authz::Actor) -> String {
        actor
            .principal()
            .map_or_else(|_| String::new(), |principal| principal.to_string())
    }

    /// The engine over one ledger, for `caller`: the principal its transfer sessions bind.
    fn engine<'a>(
        &'a self,
        caller: &str,
        identity: LedgerIdentity,
        store: &'a dyn LedgerStore,
    ) -> Engine<'a> {
        Engine {
            store,
            identity,
            authority: self.authority,
            // The ring in force, for the statement cache; a ring that names none matches no
            // cached statement, and its signature is refused in the signer.
            ring: self.keys.key_set().map_or_else(
                |_| (0, permguard_objects::Digest::from_raw([0; 32])),
                |set| (set.epoch, permguard_objects::Digest::from_raw(set.digest)),
            ),
            limits: self.limits,
            enabled: self.enabled.clone(),
            clock: self,
            caller: caller.to_owned(),
            transfer: self.transfer,
            mutations: &self.mutations,
        }
    }

    /// Signs a head statement with the git-like ring: the active key names
    /// the `kid`, and the manager produces the raw Ed25519 signature over
    /// the COSE structure this closure never sees.
    fn signer(&self) -> impl Fn(&HeadStatement) -> Result<Vec<u8>, EngineError> + '_ {
        move |statement| {
            // The typed signer of the Host (WP-3.2): the statement, never bytes of this plane's.
            // A refusal that passes on its own — the Host's clock in anomaly (WP-2.12), a ring
            // not ready yet — is answered `unavailable`, never as a store failure.
            self.keys.sign(statement).map_err(|error| {
                if error.is_retryable() {
                    EngineError::SigningUnavailable {
                        message: error.to_string(),
                    }
                } else {
                    EngineError::Internal {
                        detail: format!("signing the head statement: {error}"),
                    }
                }
            })
        }
    }

    // ---- the six operations, each: resolve, run, audit, map ----

    #[tracing::instrument(name = "notp.ref", skip_all, fields(zone = %zone, ledger = %ledger))]
    pub async fn get_ref(
        &self,
        actor: &permguard_core::authz::Actor,
        zone: &str,
        ledger: &str,
        name: &str,
    ) -> Result<GetRefResponse, crate::refusal::Refusal> {
        let tenant = self.authorize_read(actor, zone, ledger)?;
        self.get_ref_as(&Self::caller_of(actor), tenant, zone, ledger, name)
            .map_err(Into::into)
    }

    /// The advertised ref, for a caller the surface already authorized.
    pub(crate) fn get_ref_as(
        &self,
        caller: &str,
        tenant: Tenant,
        zone: &str,
        ledger: &str,
        name: &str,
    ) -> Result<GetRefResponse, ApiError> {
        let started = std::time::Instant::now();
        let result = (|| {
            let (identity, store) = self.resolve(tenant, zone, ledger, Access::Read)?;
            let signer = self.signer();
            let engine = self.engine(caller, identity, store.as_ref());
            let (state, statement) = engine.get_ref(name, &signer).map_err(api_error)?;
            Ok(GetRefResponse {
                ref_digest: crate::store::ref_digest(&state).map_err(|e| api_error(e.into()))?,
                head: state.head,
                counter: state.counter,
                statement,
            })
        })();
        self.observed("ref", started, result)
    }

    #[tracing::instrument(name = "notp.push_negotiate", skip_all, fields(zone = %zone, ledger = %ledger))]
    pub async fn negotiate_push(
        &self,
        actor: &permguard_core::authz::Actor,
        zone: &str,
        ledger: &str,
        request: &NegotiatePushRequest,
    ) -> Result<NegotiatePushResponse, crate::refusal::Refusal> {
        let tenant = self.authorize_push(actor, zone, ledger)?;
        let started = std::time::Instant::now();
        let result = match self.resolve(tenant, zone, ledger, Access::Push) {
            Ok((identity, store)) => {
                match self
                    .engine(&Self::caller_of(actor), identity, store.as_ref())
                    .negotiate_push(request)
                {
                    Ok(mut response) => {
                        response.compression = self.advertised();
                        Ok(response)
                    }
                    Err(error) => Err(self.refused("notp.push.negotiate.refused", error).await),
                }
            }
            Err(error) => Err(error),
        };
        self.observed("push_negotiate", started, result)
            .map_err(Into::into)
    }

    #[tracing::instrument(name = "notp.upload", skip_all, fields(zone = %zone, ledger = %ledger))]
    pub async fn upload(
        &self,
        actor: &permguard_core::authz::Actor,
        zone: &str,
        ledger: &str,
        request: &UploadObjectsRequest,
    ) -> Result<UploadObjectsResponse, crate::refusal::Refusal> {
        let tenant = self.authorize_push(actor, zone, ledger)?;
        let started = std::time::Instant::now();
        let result = match self.resolve(tenant, zone, ledger, Access::Push) {
            Ok((identity, store)) => match self.decode_batch(request) {
                Ok(raw) => match self
                    .engine(&Self::caller_of(actor), identity, store.as_ref())
                    .upload(&raw)
                {
                    Ok(response) => {
                        let wire: u64 = request.objects.iter().map(|o| o.len() as u64).sum();
                        self.observed_batch(
                            "upload",
                            request.objects.len(),
                            wire,
                            request.compression.as_deref().unwrap_or("raw"),
                        );
                        Ok(response)
                    }
                    Err(error) => Err(self.refused("notp.upload.refused", error).await),
                },
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        };
        self.observed("upload", started, result).map_err(Into::into)
    }

    #[tracing::instrument(name = "notp.push_commit", skip_all, fields(zone = %zone, ledger = %ledger))]
    pub async fn commit_push(
        &self,
        actor: &permguard_core::authz::Actor,
        zone: &str,
        ledger: &str,
        request: &CommitPushRequest,
    ) -> Result<CommitPushResponse, crate::refusal::Refusal> {
        let tenant = self.authorize_push(actor, zone, ledger)?;
        let started = std::time::Instant::now();
        let result = match self.resolve(tenant, zone, ledger, Access::Push) {
            Ok((identity, store)) => {
                // The ref update is recorded by the mutation transaction it runs in (WP-3.6).
                let signer = self.signer();
                let (tenant, zone_id, ledger_id) = (
                    identity.tenant,
                    identity.zone_id.clone(),
                    identity.ledger_id.clone(),
                );
                // The tenant's fence, held from its read to the ref update's commit: no change of
                // it commits in between (Tenants). On `postgresql-s3` the ref update reads it in
                // its own transaction.
                let pushed = {
                    let _fence = self
                        .fences
                        .hold(
                            tenant,
                            FencedCall::of(
                                permguard_core::authz::operations::POLICY_PUSH,
                                actor.tenant_type(),
                                actor.object_kind(),
                            ),
                        )
                        .map_err(crate::catalog::catalog_refusal)?;
                    self.engine(&Self::caller_of(actor), identity, store.as_ref())
                        .commit_push(request, &signer)
                };
                match pushed {
                    Ok(response) => {
                        self.hint(tenant, &zone_id, &ledger_id, &request.r#ref, &response);
                        Ok(response)
                    }
                    // The fence read where the ref update commits no longer serves the push.
                    Err(EngineError::Fenced(fenced)) => return Err(fenced.refusal().into()),
                    Err(error) => Err(self.refused("notp.push.commit.refused", error).await),
                }
            }
            Err(error) => Err(error),
        };
        self.observed("push_commit", started, result)
            .map_err(Into::into)
    }

    #[tracing::instrument(name = "notp.pull_negotiate", skip_all, fields(zone = %zone, ledger = %ledger))]
    pub async fn negotiate_pull(
        &self,
        actor: &permguard_core::authz::Actor,
        zone: &str,
        ledger: &str,
        request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse, crate::refusal::Refusal> {
        let tenant = self.authorize_read(actor, zone, ledger)?;
        self.negotiate_pull_as(&Self::caller_of(actor), tenant, zone, ledger, request)
            .map_err(Into::into)
    }

    /// A pull negotiation, for a caller the surface already authorized.
    pub(crate) fn negotiate_pull_as(
        &self,
        caller: &str,
        tenant: Tenant,
        zone: &str,
        ledger: &str,
        request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse, ApiError> {
        let started = std::time::Instant::now();
        let result = (|| {
            let (identity, store) = self.resolve(tenant, zone, ledger, Access::Read)?;
            let signer = self.signer();
            let engine = self.engine(caller, identity, store.as_ref());
            let mut response = engine.negotiate_pull(request, &signer).map_err(api_error)?;
            response.compression = self.advertised();
            Ok(response)
        })();
        self.observed("pull_negotiate", started, result)
    }

    #[tracing::instrument(name = "notp.fetch", skip_all, fields(zone = %zone, ledger = %ledger))]
    pub async fn fetch(
        &self,
        actor: &permguard_core::authz::Actor,
        zone: &str,
        ledger: &str,
        request: &FetchObjectsRequest,
    ) -> Result<FetchObjectsResponse, crate::refusal::Refusal> {
        let tenant = self.authorize_read(actor, zone, ledger)?;
        self.fetch_as(&Self::caller_of(actor), tenant, zone, ledger, request, None)
            .map_err(Into::into)
    }

    /// A fetch, for a caller the surface already authorized; its objects within `max_bytes` when
    /// the surface carries no more (BUG-0443).
    pub(crate) fn fetch_as(
        &self,
        caller: &str,
        tenant: Tenant,
        zone: &str,
        ledger: &str,
        request: &FetchObjectsRequest,
        max_bytes: Option<usize>,
    ) -> Result<FetchObjectsResponse, ApiError> {
        let started = std::time::Instant::now();
        let result = (|| {
            let (identity, store) = self.resolve(tenant, zone, ledger, Access::Read)?;
            let engine = self.engine(caller, identity, store.as_ref());
            let mut response = engine.fetch_within(request, max_bytes).map_err(api_error)?;
            if self.compression && request.accept_compression.as_deref() == Some(compress::DEFLATE)
            {
                response.objects = response
                    .objects
                    .iter()
                    .map(|bytes| compress::deflate(bytes))
                    .collect();
                response.compression = Some(compress::DEFLATE.to_owned());
            }
            let wire: u64 = response.objects.iter().map(|o| o.len() as u64).sum();
            self.observed_batch(
                "fetch",
                response.objects.len(),
                wire,
                response.compression.as_deref().unwrap_or("raw"),
            );
            Ok(response)
        })();
        self.observed("fetch", started, result)
    }

    /// Tells the watches of the ledger that a ref moved (`WatchRefs`, WP-7.12): coalesced by the
    /// Host per ref, the newest counter winning. A hint grants nothing: the member pulls.
    fn hint(
        &self,
        tenant: permguard_core::identifier::Tenant,
        zone_id: &str,
        ledger_id: &str,
        name: &str,
        committed: &CommitPushResponse,
    ) {
        if let Some(hints) = &self.hints {
            hints.publish(
                permguard_host::membership::record::TaskType::PolicyMirror,
                &permguard_core::authz::Resource::ledger(crate::PLANE, tenant, zone_id, ledger_id),
                &permguard_host::membership::record::WatchHint {
                    key: format!("{zone_id}/{ledger_id}/{name}"),
                    head: committed.head.to_string(),
                    counter: committed.counter,
                },
            );
        }
    }

    /// The algorithm negotiate responses advertise, when one is on.
    fn advertised(&self) -> Option<String> {
        self.compression.then(|| compress::DEFLATE.to_owned())
    }

    /// An upload batch, decoded to the canonical bytes the engine ingests.
    /// Any batch may arrive raw; a compressed one must name the one
    /// algorithm this version speaks — named, checked, never guessed.
    ///
    /// The batch ceilings are enforced **while** inflating, not after: a
    /// small wire body must not be able to balloon past what the engine
    /// would have accepted — decompression amplifies bytes, never limits.
    fn decode_batch(
        &self,
        request: &UploadObjectsRequest,
    ) -> Result<UploadObjectsRequest, ApiError> {
        let rejected = |message: String| {
            ApiError::new(
                ErrorClass::Validation,
                permguard_core::codes::stream::BATCH_REJECTED,
                message,
            )
        };
        match request.compression.as_deref() {
            None => Ok(request.clone()),
            Some(compress::DEFLATE) => {
                if request.objects.len() as u64 > self.limits.max_batch_objects {
                    return Err(rejected(
                        "more objects than the advertised batch limit".to_owned(),
                    ));
                }
                let mut inflated_total = 0u64;
                let mut objects = Vec::with_capacity(request.objects.len());
                for bytes in &request.objects {
                    // The ceiling holds while inflating: an object stops at the smaller of the
                    // object bound and what the batch has left, one byte past it refused below.
                    let left = self
                        .limits
                        .max_batch_bytes
                        .saturating_sub(inflated_total)
                        .saturating_add(1);
                    let ceiling = usize::try_from(left)
                        .unwrap_or(usize::MAX)
                        .min(limits::MAX_OBJECT_BYTES);
                    let raw = compress::inflate(bytes, ceiling).map_err(|error| match error {
                        compress::CompressError::TooLarge { .. }
                            if ceiling < limits::MAX_OBJECT_BYTES =>
                        {
                            rejected(
                                "the batch inflates past the advertised batch limit".to_owned(),
                            )
                        }
                        error => rejected(format!("a batch object does not decompress: {error}")),
                    })?;
                    inflated_total += raw.len() as u64;
                    if inflated_total > self.limits.max_batch_bytes {
                        return Err(rejected(
                            "the batch inflates past the advertised batch limit".to_owned(),
                        ));
                    }
                    objects.push(raw);
                }
                Ok(UploadObjectsRequest {
                    objects,
                    compression: None,
                    transfer_id: request.transfer_id,
                })
            }
            Some(other) => Err(rejected(format!(
                "`{other}` is not a negotiated compression"
            ))),
        }
    }

    /// The facade presenting the Host and its ring through `presentation` (iteration 06, D9).
    pub fn with_presentation(
        mut self,
        presentation: Option<permguard_host::composition::RingPresentation>,
    ) -> Self {
        self.presentation = presentation;
        self
    }

    /// The Host's presentation and the statement of its `control.attest` ring, the same bytes on
    /// both surfaces (iteration 06, D9): what a caller that pins the Host identity verifies the
    /// key ring with before it trusts a head statement.
    pub fn ring_statement(&self) -> Result<permguard_host::composition::Presented, ApiError> {
        let unavailable = |detail: String| {
            ApiError::new(
                permguard_core::ErrorClass::Unavailable,
                permguard_core::codes::host::IDENTITY_UNAVAILABLE,
                detail,
            )
        };
        self.presentation
            .as_ref()
            .ok_or_else(|| unavailable("no Host identity presents this plane's ring".to_owned()))?
            .present()
            .map_err(|error| unavailable(format!("the ring statement: {error}")))
    }

    /// The facade proving its identifier with `credential` at first contact.
    pub fn with_credential(
        mut self,
        credential: Option<permguard_host::first_contact::SigningCredential>,
    ) -> Self {
        self.credential = credential;
        self
    }

    /// What a workspace's first contact is answered (`req1-iam-community.md` Workspace remotes):
    /// the Host's presentation and ring statement, as [`Self::ring_statement`] gives them, and the
    /// proof binding them to this Control Plane's identifier for the caller's `challenge`, signed
    /// by its credential's key. A malformed challenge is the caller's; a Control Plane without a
    /// credential proves nothing and says so.
    pub fn first_contact(
        &self,
        challenge: &str,
    ) -> Result<(permguard_host::composition::Presented, String), ApiError> {
        permguard_host::first_contact::check_challenge(challenge).map_err(|detail| {
            ApiError::new(
                permguard_core::ErrorClass::Validation,
                permguard_core::codes::common::INVALID_ARGUMENT,
                detail,
            )
        })?;
        let presented = self.ring_statement()?;
        let unavailable = |detail: String| {
            ApiError::new(
                permguard_core::ErrorClass::Unavailable,
                permguard_core::codes::host::IDENTITY_UNAVAILABLE,
                detail,
            )
        };
        let credential = self.credential.as_ref().ok_or_else(|| {
            unavailable(
                "this Control Plane has no credential: it proves no identifier at first contact"
                    .to_owned(),
            )
        })?;
        let proof = credential
            .prove(challenge, &presented.presentation, &presented.statement)
            .map_err(|error| unavailable(format!("the first-contact proof: {error}")))?;
        Ok((presented, proof))
    }

    /// The key ring, as the JWKS document both surfaces serve.
    pub fn keyring(&self) -> Result<Vec<u8>, ApiError> {
        let keys = self
            .keys
            .public_keys()
            .map_err(|e| internal(format!("reading the key ring: {e}")))?;
        let set = permguard_core::keys::JwkSet::new(keys);
        serde_json::to_vec(&set).map_err(|e| internal(format!("describing the key ring: {e}")))
    }

    // ---- auditing, the catalog's discipline verbatim ----

    /// A refusal's record, when the deployment keeps them: a ref update itself is recorded by
    /// the Host's security-mutation transaction it runs in (WP-3.6).
    async fn record(&self, action: &'static str, target: &str) -> Result<(), ApiError> {
        let Some(recorder) = &self.recorder else {
            return Ok(());
        };
        recorder
            .record_on(action, Subject::System("control-plane"), target)
            .await
            .map_err(|error| {
                tracing::error!(
                    event.name = "notp.audit_failed",
                    component = "control-plane",
                    action = action,
                    error = %error,
                    "the ledger change was made and its audit record was not"
                );
                crate::unrecorded(error)
            })
    }

    async fn refused(&self, operation: &'static str, error: EngineError) -> ApiError {
        let error = api_error(error);
        if self.audit_refusals
            && matches!(
                error.class(),
                ErrorClass::Validation | ErrorClass::Conflict | ErrorClass::NotFound
            )
        {
            // A refusal changed nothing: its record failing is said in the log, not answered.
            let _ = self.record(operation, error.code()).await;
        }
        error
    }
}

/// The advertised ref, shaped for both surfaces.
fn internal(detail: impl std::fmt::Display) -> ApiError {
    ApiError::new(
        ErrorClass::Internal,
        permguard_core::codes::notp::NOTP_FAILED,
        "the ledger store failed",
    )
    .with_internal(detail.to_string())
}

/// What a resolution is for: a push is refused on an archived ledger, a read is not (WP-7.3b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Push,
}

/// Translates the engine's vocabulary into the API's — the one place they meet.
pub(crate) fn api_error(error: EngineError) -> ApiError {
    match error {
        EngineError::Validation { code, message } => {
            ApiError::new(ErrorClass::Validation, leak_code(code), message)
        }
        EngineError::Conflict { current } => {
            let mut api = ApiError::new(
                ErrorClass::Conflict,
                permguard_core::codes::notp::REF_CONFLICT,
                "the ref moved: negotiate again from the current head",
            );
            if let Some(state) = current {
                api = api.with_internal(format!(
                    "current head {} counter {}",
                    state.head, state.counter
                ));
            }
            api
        }
        EngineError::Transfer { code, message } => ApiError::new(
            if code == permguard_core::codes::notp::TRANSFER_UNKNOWN {
                ErrorClass::NotFound
            } else {
                ErrorClass::Conflict
            },
            leak_code(code),
            message,
        ),
        EngineError::Unrecorded { detail } => {
            tracing::error!(
                event.name = "notp.mutation_unrecorded",
                component = "control-plane",
                error = %detail,
                "a ref update may have landed and its record could not be written"
            );
            crate::unrecorded(detail)
        }
        EngineError::AuditUnavailable { detail } => ApiError::new(
            ErrorClass::Unavailable,
            permguard_core::codes::host::AUDIT_UNAVAILABLE,
            "the audit trail cannot record a ref update: nothing was applied",
        )
        .with_internal(detail),
        EngineError::MutationsUnavailable { detail } => ApiError::new(
            ErrorClass::Unavailable,
            permguard_core::codes::common::UNAVAILABLE,
            "the mutation journal is unavailable: nothing was applied",
        )
        .with_internal(detail),
        // A backup barrier (WP-7.8): the push succeeds once the backup ends.
        EngineError::Quiesced { detail } => ApiError::new(
            ErrorClass::Unavailable,
            permguard_core::codes::common::UNAVAILABLE,
            format!("{detail}; nothing was applied"),
        ),
        // The same push in flight (BUG-0169): retried once the first has answered.
        EngineError::InFlight { detail } => ApiError::new(
            ErrorClass::Unavailable,
            permguard_core::codes::host::REQUEST_IN_FLIGHT,
            detail,
        ),
        EngineError::NotFound { what } => ApiError::new(
            ErrorClass::NotFound,
            permguard_core::codes::common::NOT_FOUND,
            format!("nothing answers to {what}"),
        ),
        EngineError::Unavailable { message } => ApiError::new(
            ErrorClass::Unavailable,
            permguard_core::codes::stream::QUOTA_EXHAUSTED,
            message,
        ),
        EngineError::SigningUnavailable { message } => ApiError::new(
            ErrorClass::Unavailable,
            permguard_core::codes::common::UNAVAILABLE,
            format!("the head statement cannot be signed now: {message}"),
        ),
        // The database or the bucket did not answer (BUG-0452): a retry later is served.
        EngineError::StoreUnavailable { detail } => ApiError::new(
            ErrorClass::Unavailable,
            permguard_core::codes::common::UNAVAILABLE,
            "the ledger store does not answer: retrying later is reasonable",
        )
        .with_internal(detail),
        EngineError::Internal { detail } => ApiError::new(
            ErrorClass::Internal,
            permguard_core::codes::notp::NOTP_FAILED,
            "the ledger store failed",
        )
        .with_internal(detail),
        // A fence's refusal is a denial, which `commit_push`, the one verb whose ref update reads
        // the fence, answers as `tenant_fenced`; anywhere else it is a failure of the store, as
        // the catalog's `api_error` says of one (Tenants).
        fenced @ EngineError::Fenced(_) => ApiError::new(
            ErrorClass::Internal,
            permguard_core::codes::notp::NOTP_FAILED,
            "the ledger store failed",
        )
        .with_internal(fenced.to_string()),
    }
}

/// The engine's codes are compile-time literals already shaped for the wire.
fn leak_code(code: &'static str) -> &'static str {
    code
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;
    use std::time::Duration;

    use permguard_core::catalog::CatalogError;
    use permguard_core::keys::{Jwk, KeyId, KeyManager, Maintenance, PublicSet, Sign, Signature};
    use permguard_core::time::Clock as _;
    use permguard_host::composition::{CONTROL_ATTEST, Declaration, HeadStatementV1, Host};
    use permguard_host::time::{ManualClock, ManualMonotonic, TimeGuard};
    use permguard_objects::digest::Digest;
    use permguard_std::catalog::FileCatalog;

    use super::*;

    struct Ring;

    impl Sign for Ring {
        fn active_key_id(&self) -> permguard_core::keys::Result<KeyId> {
            Ok(KeyId::new("control"))
        }
        fn sign(&self, payload: &[u8]) -> permguard_core::keys::Result<Signature> {
            Ok(Signature::new(
                KeyId::new("control"),
                "EdDSA",
                payload.to_vec(),
            ))
        }
    }

    impl PublicSet for Ring {
        fn public_keys(&self) -> permguard_core::keys::Result<Vec<Jwk>> {
            Ok(vec![Jwk::okp("control", "Ed25519", "EdDSA", "x")])
        }
        fn key_set(&self) -> permguard_core::keys::Result<permguard_core::keys::KeySetView> {
            Ok(permguard_core::keys::KeySetView {
                epoch: 1,
                digest: [0x5a; 32],
                algorithm: "EdDSA",
            })
        }
    }

    impl KeyManager for Ring {
        fn name(&self) -> &'static str {
            "ring"
        }
        fn maintain(&self) -> permguard_core::keys::Result<Maintenance> {
            Ok(Maintenance::default())
        }
    }

    /// WP-2.12: a head statement is stamped with the Host's time and, with the Host's clock in
    /// anomaly, refused as `unavailable` — something a client retries — never as a store failure.
    #[test]
    fn a_clock_anomaly_refuses_a_head_statement_as_unavailable() {
        const START: i64 = 1_800_000_000;
        let wall = Arc::new(ManualClock::at(START));
        let time = Arc::new(TimeGuard::new(
            wall.clone(),
            Arc::new(ManualMonotonic::default()),
            Duration::from_secs(30),
        ));
        let signer = Host::builder()
            .ring(CONTROL_ATTEST, Arc::new(Ring))
            .time(time)
            .build()
            .register(Declaration::new("control").signs::<HeadStatementV1>())
            .expect("registers")
            .signer::<HeadStatementV1>()
            .expect("declared")
            .expect("composed");
        let root = std::env::temp_dir().join(format!(
            "permguard-notp-clock-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let facade = NotpFacade::new(
            Arc::new(FileCatalog::new(root.join("zones"))),
            crate::fences::Fences::open_for_tests(),
            Arc::new(crate::store::FileLedgers::new(root.join("zones"))),
            signer,
            [0x11; 16],
            EngineLimits {
                max_batch_bytes: 1024,
                max_batch_objects: 10,
                max_push_objects: 10,
                max_push_bytes: 1024,
                ledger_quota_bytes: 1024,
            },
            crate::engine::TransferPolicy {
                ttl: Duration::from_secs(900),
                grace: Duration::from_secs(3600),
            },
            crate::handles::ref_mutations_for_tests(&root.join("volume")),
            None,
            permguard_languages::registry::Enabled::everything(),
            false,
            None,
            Disclosure::Minimal,
            false,
            permguard_core::metrics::Metrics::none(),
            Arc::new(permguard_host::composition::Authorization::permissive()),
            permguard_host::blocking::for_tests(permguard_host::blocking::Store::ControlPlane),
        );
        wall.jump(7);
        assert_eq!(facade.now(), START + 7, "signed_at is the Host's time");
        let statement = HeadStatement {
            zone: "0198f2aa-0000-7000-8000-000000000001".into(),
            ledger: "0198f3bb-0000-7000-8000-000000000002".into(),
            r#ref: "main".into(),
            digest: Digest::compute(b"commit"),
            counter: 1,
            signed_at: facade.now(),
            authority_host_id: [0x11; 16],
            ref_digest: Digest::compute(b"ref state"),
            ring_epoch: 0,
            key_set_digest: Digest::compute(b"key set"),
        };
        facade.signer()(&statement).expect("a sound clock signs");

        wall.jump(-3_600);
        let refused = facade.signer()(&statement).expect_err("in anomaly");
        assert!(
            matches!(refused, EngineError::SigningUnavailable { .. }),
            "{refused}"
        );
        let answer = api_error(refused);
        assert_eq!(answer.class(), ErrorClass::Unavailable);
        assert_eq!(answer.code(), permguard_core::codes::common::UNAVAILABLE);
        let _ = std::fs::remove_dir_all(root);
    }

    /// BUG-0452: a database or a bucket that does not answer is answered `unavailable`, which a
    /// retry later serves, by the ledger store and by the catalog alike; a store that failed is
    /// still `internal`.
    #[test]
    fn a_store_that_does_not_answer_is_unavailable_and_one_that_failed_internal() {
        let unanswered = api_error(EngineError::from(crate::store::StoreError::Unavailable {
            detail: "the object store: connection refused".to_owned(),
        }));
        assert_eq!(unanswered.class(), ErrorClass::Unavailable);
        assert_eq!(
            unanswered.code(),
            permguard_core::codes::common::UNAVAILABLE
        );
        let failed = api_error(EngineError::from(crate::store::StoreError::Backend {
            detail: "the object store: unreadable".to_owned(),
        }));
        assert_eq!(failed.class(), ErrorClass::Internal);
        assert_eq!(failed.code(), permguard_core::codes::notp::NOTP_FAILED);

        let unanswered = crate::catalog::api_error(CatalogError::Unavailable {
            detail: "PostgreSQL is not available: connection closed".to_owned(),
        });
        assert_eq!(unanswered.class(), ErrorClass::Unavailable);
        assert_eq!(
            unanswered.code(),
            permguard_core::codes::common::UNAVAILABLE
        );
        let failed = crate::catalog::api_error(CatalogError::backend("unreadable"));
        assert_eq!(failed.class(), ErrorClass::Internal);
        assert_eq!(
            failed.code(),
            permguard_core::codes::catalog::CATALOG_FAILED
        );
    }
}
