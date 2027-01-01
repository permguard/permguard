// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's composition core: one implementation of every generic capability, and the typed,
//! least-privilege handles a Plane receives for what it declared (P1).
//!
//! ```text
//! composition (permguard-server)
//!   ─▶ Host::builder()          the rings, the audit recorder, the zone keys: built once
//!   ─▶ host.register(declaration)   per Plane, before its state opens; collisions refused
//!   ─▶ Registration              the Plane's handles, limited to what it declared
//! ```
//!
//! | Handle             | What a Plane can do with it                     | What it cannot reach                     |
//! | ------------------ | ----------------------------------------------- | ---------------------------------------- |
//! | [`Signer<T>`]      | sign with the ring artifact `T` names           | the key manager, another ring, any key   |
//! | [`PublicKeys`]     | read a declared ring's public set               | signing                                  |
//! | [`AuditHandle<T>`] | record the actions schema `T` declares          | another action, the sink, the trail      |
//! | `ZoneHandle`       | a MAC under the zone key of a declared purpose  | any key's bytes, another purpose's keys  |
//! | [`StreamProducer`] | append to a declared stream through the Host's engine (WP-5.1) | another stream, the engine, its files |
//! | [`TaskClient`], [`Authorization`] | declared now; built by their packages | — |
//!
//! Least privilege is a property of the types: no handle has an accessor that returns the key
//! manager, a key's bytes or a Host-private path, so a Plane holding one cannot widen it. A
//! Plane is trusted code in this process, and the handles are not a sandbox; they keep a Plane from
//! signing, recording or reading what it did not declare by mistake — the confused-deputy risk the
//! security architecture names.
//!
//! `TaskClient` and `Authorization` are declared today, and their collisions are refused at
//! startup, but no Plane can build one yet: task routing (WP-4.x) and the authorization model
//! (WP-2.4) build them when they land. `StreamProducer` is built by the Host's stream engine
//! (WP-5.1), handed in by the server as a [`StreamEngine`].

mod opening;

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::Arc;

pub use opening::{Backend, Open, Opened, Opening, StreamOpening, spaceless_data};
use permguard_core::identifier::{HostId, Uuid, host_id};
#[cfg(test)]
use permguard_core::keys::Signature;
use permguard_core::keys::{Jwk, KeyId, KeyManager, SigningRing};
use permguard_core::server::AuditRecorder;
use permguard_core::{AuditError, AuditEvent, BoxFuture, Subject};

use crate::time::TimeGuard;
use permguard_core::authz::Resource;
use permguard_core::fence::{FenceState, FencedCall};

/// A key ring the Host holds, by its registered name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RingId(&'static str);

impl RingId {
    /// A ring of the kind `name`: the Host's own, or the set a Plane's space holds of it, named
    /// `<plane_id>.<name>` in that space ([`ring_name`]); what every key it holds and
    /// every record of it carries.
    ///
    /// A Plane's own ring is named under the Plane, `<plane>.<purpose>` (HX-3): [`Host::register`]
    /// refuses any other name a Plane declares, so no Plane claims a Host ring, a first-party
    /// Plane's ring or another Plane's.
    pub const fn new(name: &'static str) -> Self {
        Self(name)
    }

    /// The ring's registered name.
    pub fn as_str(&self) -> &'static str {
        self.0
    }

    /// Whether this ring is named under `plane`, `<plane>.<purpose>`: that Plane's own, which it
    /// alone keeps and signs under. The Host's `host.*` is no Plane's, whatever a Plane is called.
    pub fn is_under(self, plane: &str) -> bool {
        plane != "host"
            && self
                .0
                .strip_prefix(plane)
                .and_then(|rest| rest.strip_prefix('.'))
                .is_some_and(|purpose| !purpose.is_empty())
    }

    /// Whether this ring is the Host's own, kept in its own space whatever Plane signs under it.
    fn is_host(self) -> bool {
        self == HOST_OPERATIONS || self == HOST_IDENTITY
    }
}

/// The name of the ring of `ring` a Plane in `space` signs under: its space's set,
/// `<plane_id>.<kind>`, or the Host's own ring by its kind (`req1-iam-community.md` Host Space
/// Capabilities, Today and target: a signature names the space and the key set).
pub fn ring_name(space: Option<&crate::spaces::Space>, ring: RingId) -> &'static str {
    match space.filter(|_| !ring.is_host()) {
        Some(space) => permguard_host_core::rings::in_space(space.plane_id(), ring.as_str()),
        None => ring.as_str(),
    }
}

/// The ring the Control Plane signs what it serves with.
pub const CONTROL_ATTEST: RingId = RingId("control.attest");
/// The ring the Data Plane signs its evidence with.
pub const DATA_ATTEST: RingId = RingId("data.attest");
/// The Host's own operations ring: it seals the audit trail, and no Plane is handed it. A Plane
/// may sign under it only [`LedgerExportV1`], whose payload the Host writes (WP-7.10).
pub const HOST_OPERATIONS: RingId = RingId("host.operations");
/// The Authority Plane's ring: access tokens and status list tokens, which only the Authority
/// Plane signs; no other Plane declares a signer on it.
pub const AUTHORITY_TOKENS: RingId = RingId("authority.tokens");
/// The Authority Plane's `trust` ring: the Identity Sources it publishes, with their rules, which
/// only the Authority Plane signs, and never with `authority.tokens` (`req1-iam-community.md` Who
/// the server is).
pub const AUTHORITY_TRUST: RingId = RingId("authority.trust");

/// The Host identity's ring: it binds every other ring, and no Plane signs under it.
pub const HOST_IDENTITY: RingId = RingId("host.identity");

/// The rule a Plane's key set is opened under: which custody it takes, and which ones it refuses.
/// The Plane states it with the ring it keeps ([`Declaration::keeps_ring`]); the Host applies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingCustody {
    /// The Host's custody, whatever it is.
    Default,
    /// The Host's custody, which `regulated` requires to be a PKCS#11 token or a KMS: the set signs
    /// what others verify the Plane by.
    Credential,
    /// The custody stated for the access tokens (`operations.keys.rings."authority.tokens"`):
    /// never plaintext outside `development`, and a PKCS#11 token or a KMS under `regulated`. For
    /// the Plane that feeds the token trust alone ([`Declaration::feeds_token_trust`]).
    Tokens,
}

/// The Plane that issues the access tokens, and alone feeds the Host the token trust.
pub const AUTHORITY_PLANE: &str = "authority";

/// The Plane artifacts allowed on [`HOST_OPERATIONS`]: each a payload the Host writes.
const OPERATIONS_ARTIFACTS: &[&str] = &[permguard_core::domains::protected::LEDGER_EXPORT];

/// An artifact a Plane may sign: its protected type and the ring that signs it.
pub trait Artifact: 'static {
    /// The protected type, or content type, the artifact is signed as.
    const TYPE: &'static str;
    /// The ring that signs it.
    const RING: RingId;
    /// Whether the artifact carries a time a verifier relies on: such an artifact is not signed
    /// while the Host's clock is in anomaly (WP-2.12). Evidence ordered by sequence is not.
    const TIME_SENSITIVE: bool;
}

/// Today's signed NOTP head statement, signed by the Control Plane.
pub struct HeadStatementV1;

impl Artifact for HeadStatementV1 {
    const TYPE: &'static str = permguard_core::domains::protected::NOTP_HEAD;
    const RING: RingId = CONTROL_ATTEST;
    /// `signed_at` is what a verifier judges a head's freshness by.
    const TIME_SENSITIVE: bool = true;
}

/// The coordinator's observation checkpoint of an `events.import` resource, signed by the Control
/// Plane that provides the task (WP-6.2c1).
pub struct ImportCheckpointV1;

/// A ledger or zone export's manifest (WP-7.10): a COSE_Sign1 under `host.operations` whose
/// payload, [`crate::exports::Manifest`], is the Host's to encode, the one Plane artifact on that
/// ring.
pub struct LedgerExportV1;

impl Artifact for LedgerExportV1 {
    const TYPE: &'static str = permguard_core::domains::protected::LEDGER_EXPORT;
    const RING: RingId = HOST_OPERATIONS;
    /// `exported_at` is what an importer reads the archive's age by.
    const TIME_SENSITIVE: bool = true;
}

impl Artifact for ImportCheckpointV1 {
    const TYPE: &'static str = permguard_core::domains::protected::EVENT_IMPORT_CHECKPOINT;
    const RING: RingId = CONTROL_ATTEST;
    /// `issued_at` is what a member's freshness starts from.
    const TIME_SENSITIVE: bool = true;
}

/// A decision batch, signed by the Data Plane that decided.
pub struct DecisionBatchV1;

impl Artifact for DecisionBatchV1 {
    const TYPE: &'static str = permguard_core::domains::protected::DECISION_BATCH;
    const RING: RingId = DATA_ATTEST;
    /// Evidence: ordered by sequence, it keeps shipping through an anomaly.
    const TIME_SENSITIVE: bool = false;
}

/// An event batch, signed by the Data Plane that recorded the history.
pub struct EventBatchV1;

impl Artifact for EventBatchV1 {
    const TYPE: &'static str = permguard_core::domains::protected::EVENT_BATCH;
    const RING: RingId = DATA_ATTEST;
    /// Evidence: ordered by sequence, it keeps shipping through an anomaly.
    const TIME_SENSITIVE: bool = false;
}

/// A native decision response, signed by the Data Plane that decided, when the request asked
/// for it (WP-6.6b).
pub struct DecisionResponseV1;

impl Artifact for DecisionResponseV1 {
    const TYPE: &'static str = permguard_core::domains::protected::DECISION_RESPONSE;
    const RING: RingId = DATA_ATTEST;
    /// `issued_at` and `expires_at` are what a verifier judges it by.
    const TIME_SENSITIVE: bool = true;
}

/// The actions an audit schema lets its holder record.
pub trait AuditSchema: 'static {
    /// The schema's name, unique across Planes.
    const NAME: &'static str;
    /// Every action the holder may record.
    const ACTIONS: &'static [&'static str];
    /// How the Host records the actions this schema registers itself: none for a first-party
    /// Plane, whose actions are the Host's registry (`audit::REGISTRY`); for a Plane of another
    /// repository, each of its actions, named `<plane>.<verb>` and rooted at `plane/<plane>`
    /// (HX-5). The Host refuses a schema whose actions are registered by neither.
    const RECORDS: &'static [crate::audit::ActionSchema] = &[];
}

/// What a Plane declares before its state opens.
#[derive(Debug, Clone, Default)]
pub struct Declaration {
    plane: String,
    signers: Vec<(&'static str, RingId)>,
    /// Each key set of its own with its custody, `None` for one its configuration turns off.
    kept: Vec<(RingId, Option<RingCustody>)>,
    public_rings: Vec<RingId>,
    audit: Vec<(&'static str, &'static [&'static str])>,
    audit_records: Vec<crate::audit::ActionSchema>,
    operations: Vec<permguard_core::authz::operations::PlaneOperation>,
    zone_keys: Vec<crate::secrets::ZonePurpose>,
    /// The streams it writes or keeps, as it declared them.
    streams: Vec<crate::streams::StreamDescriptor>,
    read_streams: Vec<String>,
    /// The sides of a stream it keeps without writing or reading them.
    stream_sides: Vec<(String, crate::streams::Role)>,
    tasks: Vec<(
        &'static crate::membership::contracts::Contract,
        crate::membership::record::ContractRole,
    )>,
    scope_schemas: Vec<String>,
    mutations: Vec<&'static str>,
    reads_holds: bool,
    gc_jobs: Vec<&'static str>,
    receives_runs: bool,
    receives_imports: bool,
    fences_tenants: bool,
    learns_revoked_hosts: bool,
    coordinates_registrations: bool,
    feeds_trust: bool,
    presented: Vec<RingId>,
    layouts: Vec<(&'static str, u16)>,
    storage: Option<crate::spaces::rules::StorageRules>,
    tenants: Option<TenantsHeld>,
    spool: Option<Spool>,
    on_files_alone: bool,
}

/// Which tenants the Host reports for the space of a Plane that holds what is theirs. A Plane that
/// serves the whole partition holds none: it shows under its region, never under a tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantsHeld {
    /// Those it holds a zone of.
    WithZones,
    /// Every one it holds something of, and those the selectors of its memberships reach.
    All,
}

/// The local store of what a Plane records and other Planes acknowledge: what the Host judges the
/// objective `spool_headroom` and the declared outage by.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Spool {
    /// The gauge of the bytes it holds, one the Plane measures: aggregated, each stream under its
    /// [`Spool::stream`] when the Plane runs in a space, so the Host reads that space's alone.
    pub gauge: permguard_core::metrics::Metric,
    /// The most it may hold.
    pub bytes: u64,
    /// The oldest a record may grow in it.
    pub age: std::time::Duration,
}

impl Spool {
    /// What the gauge keeps the stream of `resource` under, in `space`.
    pub fn stream(space: permguard_host_core::ids::PlaneId, resource: &str) -> String {
        format!("{space}/{resource}")
    }

    /// The bytes the fullest stream of this spool holds, in `space` or, for a Plane that runs in
    /// none, in the process.
    pub fn held(
        &self,
        metrics: &permguard_core::Metrics,
        space: Option<permguard_host_core::ids::PlaneId>,
    ) -> Option<f64> {
        let of_space = space.map_or_else(String::new, |space| Self::stream(space, ""));
        metrics.aggregated_within(
            &self.gauge,
            permguard_core::metrics::Aggregate::Max,
            |stream| stream.starts_with(&of_space),
        )
    }
}

impl Declaration {
    /// A declaration for the Plane `plane`.
    pub fn new(plane: impl Into<String>) -> Self {
        Self {
            plane: plane.into(),
            ..Self::default()
        }
    }

    /// Declares that this Plane hands the Host the key set and status lists every token verifies
    /// under: the Authority Plane's, beside it in one process. Refused for any other Plane.
    pub fn feeds_token_trust(mut self) -> Self {
        self.feeds_trust = true;
        self
    }

    /// Declares that this Plane keeps the key set `ring`, named `<plane>.<purpose>`, opened under
    /// the rule `custody`: the Host opens it in the Plane's space, or among its own rings for a
    /// Plane that runs in no space, rotates it, journals it and publishes its public keys.
    pub fn keeps_ring(mut self, ring: RingId, custody: RingCustody) -> Self {
        self.kept.push((ring, Some(custody)));
        self
    }

    /// Declares that this Plane's configuration turns its key set `ring` off: the Host opens none,
    /// and the signer of each artifact on it is `None` ([`Registration::signer`]). A ring the
    /// Plane signs under is declared here or with [`Self::keeps_ring`], or the Plane is refused.
    pub fn turns_ring_off(mut self, ring: RingId) -> Self {
        self.kept.push((ring, None));
        self
    }

    /// Declares that this Plane signs artifact `T`, with the ring `T` names: one it keeps
    /// ([`Self::keeps_ring`]), or the Host's own for the artifact whose payload the Host writes.
    pub fn signs<T: Artifact>(mut self) -> Self {
        self.signers.push((T::TYPE, T::RING));
        self
    }

    /// Declares that this Plane reads the public set of `ring`, to publish it or verify with it.
    pub fn reads_public_keys(mut self, ring: RingId) -> Self {
        self.public_rings.push(ring);
        self
    }

    /// Declares that this Plane answers the Host's presentation and the statement of `ring`, a
    /// ring it signs under, to a caller that pins the Host identity (iteration 06, D9).
    pub fn presents_ring(mut self, ring: RingId) -> Self {
        self.presented.push(ring);
        self
    }

    /// Declares the audit schema `T`.
    pub fn audits<T: AuditSchema>(mut self) -> Self {
        self.audit.push((T::NAME, T::ACTIONS));
        self.audit_records.extend_from_slice(T::RECORDS);
        self
    }

    /// Declares the operations of its own this Plane's routes authorize (HX-6): each named
    /// `<plane>.<verb>`, applying under `plane/<plane>` alone. A token's scope may name them, and
    /// so may a public grant of the Host that runs the Plane, as their class allows.
    pub fn authorizes(
        mut self,
        operations: &[permguard_core::authz::operations::PlaneOperation],
    ) -> Self {
        self.operations.extend_from_slice(operations);
        self
    }

    /// Declares the zone keys of `purpose` this Plane MACs under (WP-3.3): a handle that never
    /// shows a key, and answers no MAC for a zone or scope this Host holds no key for.
    pub fn uses_zone_key(mut self, purpose: crate::secrets::ZonePurpose) -> Self {
        if !self.zone_keys.contains(&purpose) {
            self.zone_keys.push(purpose);
        }
        self
    }

    /// Declares a stream of this Plane, enabled or not: one it writes, or one it keeps of what
    /// other Hosts ship. A producer is the Plane's alone, and no other Plane may declare it; what a
    /// consumer keeps, the Plane reads (WP-6.1). A stream the Plane opens is declared here, or the
    /// start is refused.
    pub fn stream(mut self, stream: crate::streams::StreamDescriptor) -> Self {
        self.streams.push(stream);
        self
    }

    /// Declares that this Plane reads the consumer of `stream` it keeps itself, beside the streams
    /// it declares as consumed ([`Self::stream`]): the history a Plane brings of a stream it
    /// writes. It never reads what another Plane keeps.
    pub fn reads_stream(mut self, stream: impl Into<String>) -> Self {
        self.read_streams.push(stream.into());
        self
    }

    /// Declares that this Plane keeps the `role` side of `stream` without writing or reading it
    /// there: the Operations API lists a stream of a Host by its two sides. The Plane reaches it
    /// through no handle.
    pub fn keeps_stream_side(
        mut self,
        stream: impl Into<String>,
        role: crate::streams::Role,
    ) -> Self {
        self.stream_sides.push((stream.into(), role));
        self
    }

    /// The sides of `stream` this Plane declares it keeps.
    pub fn sides_of_stream(&self, stream: &str) -> impl Iterator<Item = crate::streams::Role> {
        let declared = self
            .streams
            .iter()
            .filter(move |held| held.stream == stream)
            .map(|held| held.role);
        let read = self
            .read_streams
            .iter()
            .filter(move |held| *held == stream)
            .map(|_| crate::streams::Role::Consumer);
        let kept = self
            .stream_sides
            .iter()
            .filter(move |(held, _)| held == stream)
            .map(|(_, role)| *role);
        declared.chain(read).chain(kept)
    }

    /// Whether this Plane declares it keeps the `role` side of `stream`.
    pub fn keeps_stream(&self, stream: &str, role: crate::streams::Role) -> bool {
        self.sides_of_stream(stream).any(|held| held == role)
    }

    /// The streams this Plane declares, enabled or not.
    pub fn streams(&self) -> &[crate::streams::StreamDescriptor] {
        &self.streams
    }

    /// The streams this Plane writes under its configuration, by the name its engine serves each
    /// under.
    fn produced_streams(&self) -> impl Iterator<Item = &String> {
        self.streams
            .iter()
            .filter(|stream| stream.role == crate::streams::Role::Producer && stream.enabled)
            .map(|stream| &stream.stream)
    }

    /// The streams this Plane reads from the Host's consumers: those it keeps, and those it only
    /// reads.
    fn consumed_streams(&self) -> impl Iterator<Item = &String> {
        self.streams
            .iter()
            .filter(|stream| stream.role == crate::streams::Role::Consumer)
            .map(|stream| &stream.stream)
            .chain(&self.read_streams)
    }

    /// Declares that this Plane takes `side` of `contract` (WP-4.4, ISO-007): the provider's
    /// handler or the consumer's client. A task of the Plane's own is named `<plane>.<verb>`.
    pub fn task(
        mut self,
        contract: &'static crate::membership::contracts::Contract,
        side: crate::membership::record::ContractRole,
    ) -> Self {
        self.tasks.push((contract, side));
        self
    }

    /// The task contracts this declaration brings, each with the side the Plane takes.
    pub fn tasks(
        &self,
    ) -> &[(
        &'static crate::membership::contracts::Contract,
        crate::membership::record::ContractRole,
    )] {
        &self.tasks
    }

    /// The tasks whose messages this Plane answers, each with its version: the coordinator's side
    /// of what it declared, since a member opens every session and its coordinator answers there.
    pub fn answered_tasks(&self) -> Vec<(permguard_host_core::manifest::TaskType, u64)> {
        self.tasks
            .iter()
            .filter(|(contract, side)| {
                contract.role_of(*side) == permguard_host_core::manifest::Role::Coordinator
            })
            .map(|(contract, _)| (contract.task_type, contract.version))
            .collect()
    }

    /// The membership kinds this Plane takes part in, by side, from the task contracts it
    /// registers (iteration 05, decision C9): what its discovery document says, never configured.
    pub fn memberships(&self) -> PlaneMemberships {
        use crate::membership::record::MembershipKind;
        use permguard_host_core::manifest::Role;
        let side = |role: Role| -> Vec<KindTakenPart> {
            MembershipKind::ALL
                .into_iter()
                .filter_map(|kind| {
                    let tasks: std::collections::BTreeSet<_> = self
                        .tasks
                        .iter()
                        .filter(|(contract, side)| {
                            contract.kind == Some(kind) && contract.role_of(*side) == role
                        })
                        .map(|(contract, _)| contract.task_type)
                        .collect();
                    (!tasks.is_empty()).then(|| KindTakenPart {
                        kind: kind.as_str(),
                        cardinality: (role == Role::Member).then(|| kind.cardinality()),
                        tasks: tasks.iter().map(|task| task.as_str().to_owned()).collect(),
                    })
                })
                .collect()
        };
        PlaneMemberships {
            member: side(Role::Member),
            coordinator: side(Role::Coordinator),
        }
    }

    /// Declares a domain of security mutations this Plane applies through the Host's mutation
    /// transaction (WP-3.6): its handle runs and recovers that domain's operations only.
    pub fn mutates(mut self, domain: &'static str) -> Self {
        self.mutations.push(domain);
        self
    }

    /// Declares that this Plane reads the Host's holds (WP-7.3c): what its garbage collection must
    /// not sweep.
    pub fn reads_holds(mut self) -> Self {
        self.reads_holds = true;
        self
    }

    /// Declares that this Plane decides which stream runs the Host keeps of what it receives
    /// (Tenants on the volume, Filed on receipt): the zones and ledgers it holds, and its fences.
    pub fn receives_runs(mut self) -> Self {
        self.receives_runs = true;
        self
    }

    /// Declares that this Plane decides which batches of the history its Host imports over
    /// `events.import` it keeps (Tenants on the volume, Filed on receipt): the zones and ledgers
    /// it mirrors, and the fences it holds.
    pub fn receives_imports(mut self) -> Self {
        self.receives_imports = true;
        self
    }

    /// Declares that this Plane keeps the tenant fences the Host's memberships are held to
    /// (Tenants): the work a membership does inside a tenant, and a new grant, request, approval
    /// or membership naming it, only while its fence serves them.
    pub fn fences_tenants(mut self) -> Self {
        self.fences_tenants = true;
        self
    }

    /// Declares that this Plane learns from the Authority Plane which Hosts it revoked, and hands
    /// them to the Host, which suspends their memberships and refuses their enrollments
    /// (Revocation, Host compromised).
    pub fn learns_revoked_hosts(mut self) -> Self {
        self.learns_revoked_hosts = true;
        self
    }

    /// Declares that this Plane's space coordinates Key registration on the Host's Peer API: the
    /// Hosts of the Data Planes that follow it enroll there, and those spaces register their keys
    /// there (Memberships, step 3; Key registration).
    pub fn coordinates_registrations(mut self) -> Self {
        self.coordinates_registrations = true;
        self
    }

    /// Declares that this Plane provides the garbage-collection `job` the Operations API plans and
    /// runs (WP-7.11b): one of [`crate::gc::JOBS`], provided by one Plane.
    pub fn provides_gc_job(mut self, job: &'static str) -> Self {
        if !self.gc_jobs.contains(&job) {
            self.gc_jobs.push(job);
        }
        self
    }

    /// Declares that this Plane lays its state out on a volume as `subsystem`, at `version`, under
    /// `host/layout/<subsystem>/MANIFEST`: the start serves a volume laying it out at that version
    /// alone (`req1-iam-community.md` Files on the volume).
    pub fn lays_out(mut self, subsystem: &'static str, version: u16) -> Self {
        if !self.layouts.iter().any(|(known, _)| *known == subsystem) {
            self.layouts.push((subsystem, version));
        }
        self
    }

    /// Declares this Plane's part in a backup and in a restore, in the space it runs in: what it
    /// writes there past the backup's barrier, and whether a restore for disaster recovery leaves
    /// it awaiting a reconcile. The CLI's offline commands read the same rules from the Plane's
    /// crate, so a Plane states them once, as a constant.
    pub fn storage(mut self, rules: crate::spaces::rules::StorageRules) -> Self {
        self.storage = Some(rules);
        self
    }

    /// Declares that this Plane holds what is of tenants, and which of them the Host reports for
    /// its space (Inventory Plane, Tenants).
    pub fn holds_tenants(mut self, tenants: TenantsHeld) -> Self {
        self.tenants = Some(tenants);
        self
    }

    /// The tenants the Host reports for this Plane's space, `None` for a Plane that holds none.
    pub fn tenants_held(&self) -> Option<TenantsHeld> {
        self.tenants
    }

    /// Declares that this Plane spools what it records until another Plane acknowledges it: the
    /// Host judges its objectives by it.
    pub fn spools(mut self, spool: Spool) -> Self {
        self.spool = Some(spool);
        self
    }

    /// The spool of this Plane, `None` for one that keeps none under its configuration.
    pub fn spool(&self) -> Option<Spool> {
        self.spool
    }

    /// Declares that this Plane keeps its state on files alone: a process that runs it is refused
    /// on a shared backend, before anything is opened.
    pub fn keeps_files_alone(mut self) -> Self {
        self.on_files_alone = true;
        self
    }

    /// Whether this Plane keeps its state on files alone.
    pub fn is_on_files_alone(&self) -> bool {
        self.on_files_alone
    }

    /// Whether this Plane takes part in the memberships as `role`, by the task contracts it brings.
    pub fn takes_part_as(&self, role: permguard_host_core::manifest::Role) -> bool {
        self.tasks
            .iter()
            .any(|(contract, side)| contract.role_of(*side) == role)
    }

    /// Whether this Plane decides which stream runs its Host keeps ([`Self::receives_runs`]).
    pub fn is_receiving_runs(&self) -> bool {
        self.receives_runs
    }

    /// Whether this Plane decides what its Host keeps of the history it imports
    /// ([`Self::receives_imports`]).
    pub fn is_receiving_imports(&self) -> bool {
        self.receives_imports
    }

    /// Whether this Plane keeps the fences of the tenants ([`Self::fences_tenants`]).
    pub fn is_fencing_tenants(&self) -> bool {
        self.fences_tenants
    }

    /// Whether this Plane learns which Hosts are revoked ([`Self::learns_revoked_hosts`]).
    pub fn is_learning_revoked_hosts(&self) -> bool {
        self.learns_revoked_hosts
    }

    /// Whether this Plane's space coordinates Key registration
    /// ([`Self::coordinates_registrations`]).
    pub fn is_coordinating_registrations(&self) -> bool {
        self.coordinates_registrations
    }

    /// Whether this Plane hands the Host the token trust ([`Self::feeds_token_trust`]).
    pub fn is_feeding_token_trust(&self) -> bool {
        self.feeds_trust
    }

    /// What this Plane declares of its space for a backup and a restore, `None` when nothing.
    pub fn storage_rules(&self) -> Option<crate::spaces::rules::StorageRules> {
        self.storage
    }

    /// Declares a resource scope schema this Plane owns.
    pub fn owns_scope_schema(mut self, schema: impl Into<String>) -> Self {
        self.scope_schemas.push(schema.into());
        self
    }

    /// The first declared task that is neither Permguard's, under the contract the Host states,
    /// nor the Plane's own by its name, or whose contracts disagree.
    fn foreign_task(&self) -> Option<permguard_host_core::manifest::TaskType> {
        use crate::membership::contracts::{Contracts, PERMGUARD};
        self.tasks
            .iter()
            .map(|(contract, _)| contract.task_type)
            .find(|task| {
                !PERMGUARD.iter().any(|own| own.task_type == *task)
                    && !task
                        .as_str()
                        .strip_prefix(self.plane.as_str())
                        .is_some_and(|verb| verb.starts_with('.'))
            })
            .or_else(|| {
                Contracts::default()
                    .with_declared(self)
                    .err()
                    .map(|conflict| conflict.task_type)
            })
    }

    /// The Plane this declaration is for.
    pub fn plane(&self) -> &str {
        &self.plane
    }

    /// The key sets this Plane keeps, each with the rule it is opened under. The runtime opens them
    /// before the Plane registers, so the rings of a declaration the Host would refuse are answered
    /// as that refusal, and none is opened.
    pub fn kept_rings(&self) -> Result<Vec<(RingId, RingCustody)>, CompositionError> {
        self.check_rings()?;
        let mut stated = self.kept.clone();
        stated.sort_by_key(|(ring, _)| *ring);
        if let Some(twice) = stated.windows(2).find(|pair| pair[0].0 == pair[1].0) {
            return Err(CompositionError::Collision {
                what: "key set",
                name: twice[0].0.as_str().to_owned(),
                first: self.plane.clone(),
                second: self.plane.clone(),
            });
        }
        Ok(stated
            .into_iter()
            .filter_map(|(ring, custody)| Some((ring, custody?)))
            .collect())
    }

    /// The key sets this Plane's configuration turns off, as it states them
    /// ([`Self::turns_ring_off`]).
    pub fn rings_turned_off(&self) -> impl Iterator<Item = RingId> {
        self.kept
            .iter()
            .filter(|(_, custody)| custody.is_none())
            .map(|(ring, _)| *ring)
    }

    /// Refuses a ring this Plane keeps or signs under that is not named under it, one it signs
    /// under and declares neither kept nor turned off, and one it presents and does not sign
    /// under. A Plane's ring is its own alone: whoever signs under `authority.tokens` decides on
    /// every Plane. `host.operations` is the Host's: a Plane signs under it only a payload the
    /// Host writes (WP-7.10).
    fn check_rings(&self) -> Result<(), CompositionError> {
        if let Some((artifact, _)) = self.signers.iter().find(|(artifact, ring)| {
            *ring == HOST_OPERATIONS && !OPERATIONS_ARTIFACTS.contains(artifact)
        }) {
            return Err(CompositionError::Reserved {
                plane: self.plane.clone(),
                artifact: (*artifact).to_owned(),
            });
        }
        // The custody of the access tokens is stated for the rings of the Plane that feeds the
        // token trust: another Plane's is opened under the Host's, so the rule would check one
        // custody and the ring take another.
        if let Some((ring, _)) = self
            .kept
            .iter()
            .find(|(_, custody)| *custody == Some(RingCustody::Tokens) && !self.feeds_trust)
        {
            return Err(CompositionError::ReservedCustody {
                plane: self.plane.clone(),
                ring: ring.as_str().to_owned(),
            });
        }
        let signed = |ring: RingId| self.signers.iter().any(|(_, signed)| *signed == ring);
        let foreign = self
            .kept
            .iter()
            .map(|(ring, _)| *ring)
            .chain(
                self.signers
                    .iter()
                    .map(|(_, ring)| *ring)
                    .filter(|ring| *ring != HOST_OPERATIONS),
            )
            .find(|ring| !ring.is_under(&self.plane))
            // A Plane presents only a ring it signs under: the statement it answers is of the keys
            // its own artifacts verify with, never another Plane's or the Host identity's
            // (iteration 06, D9).
            .or_else(|| self.presented.iter().copied().find(|ring| !signed(*ring)));
        if let Some(ring) = foreign {
            return Err(CompositionError::ForeignRing {
                plane: self.plane.clone(),
                ring: ring.as_str().to_owned(),
            });
        }
        // Without it the Plane would start with no signer, as one whose ring is turned off, and
        // nothing would say that its declaration forgot a line.
        let unstated = self.signers.iter().find(|(_, ring)| {
            *ring != HOST_OPERATIONS && self.kept.iter().all(|(held, _)| held != ring)
        });
        match unstated {
            Some((artifact, ring)) => Err(CompositionError::UnstatedRing {
                plane: self.plane.clone(),
                artifact: (*artifact).to_owned(),
                ring: ring.as_str().to_owned(),
            }),
            None => Ok(()),
        }
    }

    /// The audit actions this Plane registers itself, beside the Host's registry (HX-5). The
    /// runtime opens the audit trails with them before the Plane registers.
    pub fn own_actions(&self) -> &[crate::audit::ActionSchema] {
        &self.audit_records
    }

    /// The operations of its own this Plane's routes authorize (HX-6). The runtime checks the
    /// public grants against them, and hands them to the Authority Plane beside it.
    pub fn own_operations(&self) -> &[permguard_core::authz::operations::PlaneOperation] {
        &self.operations
    }

    /// The first thing declared here that holds in a space alone, which a Plane that runs in none
    /// has no place for.
    fn needs_a_space(&self) -> Option<&'static str> {
        [
            (self.storage.is_some(), "storage rules"),
            (self.tenants.is_some(), "the tenants it holds"),
            (self.receives_runs, "the receipt of stream runs"),
            (self.receives_imports, "the receipt of imported history"),
            (self.fences_tenants, "tenant fences"),
            (self.learns_revoked_hosts, "the revoked Hosts"),
            (self.coordinates_registrations, "Key registration"),
        ]
        .into_iter()
        .find_map(|(declared, what)| declared.then_some(what))
    }

    /// The layouts this Plane lays out on a volume, each with the one version it reads: what the
    /// start checks every manifest of the volume against, beside the Host's own.
    pub fn own_layouts(&self) -> &[(&'static str, u16)] {
        &self.layouts
    }
}

/// Why composition refused a declaration or a handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompositionError {
    /// Two declarations claim one thing: a ring's artifact type, an audit schema, a secret purpose,
    /// a stream descriptor, a task type or a scope schema.
    Collision {
        what: &'static str,
        name: String,
        first: String,
        second: String,
    },
    /// A Plane registered twice under one key, or a second Plane of a kind that runs in no space:
    /// several Planes of one kind are told apart by their plane id alone.
    AlreadyRegistered(String),
    /// A Plane registered in a space another Plane already runs in.
    SpaceTaken { plane: String, identifier: String },
    /// A handle asked for something its Plane did not declare.
    Undeclared { plane: String, what: String },
    /// A Plane declared, as its own artifact, a content type only the Host identity signs: the
    /// identity document, a succession, a session or its proof, a ring binding (WP-2.3).
    Reserved { plane: String, artifact: String },
    /// A Plane declared a garbage-collection job the Host does not serve (WP-7.11b).
    UnknownGcJob { plane: String, job: String },
    /// A Plane that runs in no space declared something the Host holds in a space alone.
    NeedsSpace { plane: String, what: &'static str },
    /// A Plane keeps or signs under a ring that is not named under it (HX-3), or presents one it does
    /// not sign under.
    ForeignRing { plane: String, ring: String },
    /// A Plane signs an artifact under a ring of its own that it declares neither kept nor turned
    /// off.
    UnstatedRing {
        plane: String,
        artifact: String,
        ring: String,
    },
    /// A Plane that feeds no token trust keeps a ring under the custody of the access tokens.
    ReservedCustody { plane: String, ring: String },
    /// A Plane registered an audit action outside its own domain or root, or declared one that
    /// neither it nor the Host registers (HX-5).
    ForeignAction { plane: String, action: String },
    /// A Plane declared an operation that is not named under it (HX-6).
    ForeignOperation { plane: String, operation: String },
    /// A Plane brought the contract of a task that is neither Permguard's, as the Host states it,
    /// nor named under the Plane (ISO-007).
    ForeignTask { plane: String, task: String },
}

/// The content types the Host identity signs and no Plane may declare as its artifact: a verifier
/// of an enrollment or a ring binding never meets one a Plane's ring signed (WP-2.3).
pub const HOST_RESERVED: &[&str] = &[
    permguard_core::domains::protected::HOST_IDENTITY,
    permguard_core::domains::protected::HOST_SESSION,
    permguard_core::domains::protected::HOST_SUCCESSION,
    permguard_core::domains::protected::HOST_RING_BINDING,
];

impl std::fmt::Display for CompositionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Collision {
                what,
                name,
                first,
                second,
            } => write!(
                f,
                "the {what} `{name}` is declared by both `{first}` and `{second}`; each is \
                 declared once"
            ),
            Self::AlreadyRegistered(plane) => write!(f, "the plane `{plane}` registered twice"),
            Self::SpaceTaken { plane, identifier } => write!(
                f,
                "the plane `{plane}` registered in the space of `{identifier}`, which another \
                 Plane runs in: one identifier is one space of a Host"
            ),
            Self::ForeignRing { plane, ring } => write!(
                f,
                "the plane `{plane}` declared the ring `{ring}`: a Plane's own ring is named \
                 `{plane}.<purpose>`, so it never names the Host's, a first-party Plane's or \
                 another Plane's"
            ),
            Self::UnstatedRing {
                plane,
                artifact,
                ring,
            } => write!(
                f,
                "the plane `{plane}` signs `{artifact}` under the ring `{ring}`, and declares \
                 neither that it keeps the ring nor that its configuration turns it off"
            ),
            Self::ReservedCustody { plane, ring } => write!(
                f,
                "the plane `{plane}` keeps the ring `{ring}` under the custody of the access \
                 tokens, which is for the Plane that issues them"
            ),
            Self::ForeignAction { plane, action } => write!(
                f,
                "the plane `{plane}` declared the audit action `{action}`: an action a Plane \
                 registers is named `{plane}.<verb>` and rooted at `plane/{plane}`, and every \
                 action a schema lists is registered by the Host or by the Plane"
            ),
            Self::ForeignOperation { plane, operation } => write!(
                f,
                "the plane `{plane}` declared the operation `{operation}`: an operation a Plane \
                 declares is named `{plane}.<verb>`, under a Plane that is not the Host's or a \
                 first-party one, and is never a registered operation"
            ),
            Self::ForeignTask { plane, task } => write!(
                f,
                "the plane `{plane}` declared a contract of the task `{task}`: a Plane's own task \
                 is named `{plane}.<verb>` and its contracts agree on who provides it, and a task \
                 of Permguard keeps the contract the Host states"
            ),
            Self::Undeclared { plane, what } => write!(
                f,
                "the plane `{plane}` asked for {what}, which it did not declare"
            ),
            Self::NeedsSpace { plane, what } => write!(
                f,
                "the plane `{plane}` declared {what}, which the Host holds in the space of a \
                 Plane, and it runs in none"
            ),
            Self::UnknownGcJob { plane, job } => write!(
                f,
                "the plane `{plane}` declared the gc job `{job}`, which the Host does not serve: \
                 the jobs are {}",
                crate::gc::JOBS.join(", ")
            ),
            Self::Reserved { plane, artifact } => write!(
                f,
                "the plane `{plane}` declared `{artifact}` as its artifact, which only the Host \
                 identity signs"
            ),
        }
    }
}

impl std::error::Error for CompositionError {}

/// The Host: every generic capability, implemented once.
pub struct Host {
    mutations: Option<Arc<dyn crate::operations::mutation::Engine>>,
    task_slots: BTreeMap<
        (permguard_host_core::manifest::TaskType, u64),
        Arc<crate::membership::task::Deferred>,
    >,
    hub: Option<Arc<crate::membership::watch::Hub>>,
    memberships: Option<Arc<dyn ServingMembers>>,
    mirror_tasks: Option<Arc<dyn MirrorTasks>>,
    presenter: Option<Arc<dyn Presenter>>,
    holds: Option<Arc<dyn crate::holds::HoldStore>>,
    gc_jobs: Option<Arc<crate::gc::Jobs>>,
    plane_streams: BTreeMap<String, Arc<dyn StreamEngine>>,
    space_streams: BTreeMap<permguard_host_core::ids::PlaneId, Arc<dyn StreamEngine>>,
    rings: BTreeMap<(Option<permguard_host_core::ids::PlaneId>, RingId), Arc<dyn KeyManager>>,
    recorder: Option<AuditRecorder>,
    authorization: Option<Arc<Authorization>>,
    time: Arc<TimeGuard>,
    zone_keys: Arc<crate::secrets::ZoneKeyring>,
    host_id: Option<HostId>,
    authority_trust: Option<Arc<crate::authz::AuthorityTrust>>,
    volume: Option<(
        std::path::PathBuf,
        permguard_host_core::storage::journal::Options,
    )>,
    spaces: BTreeMap<String, crate::spaces::Space>,
    space_members: BTreeMap<permguard_host_core::ids::PlaneId, SpaceMembers>,
    claimed: std::sync::Mutex<Claims>,
}

#[derive(Default)]
struct Claims {
    /// The keys the Planes registered under.
    planes: Vec<String>,
    /// Each kind registered, and whether its Planes run in spaces: a kind registered without one
    /// takes no second Plane, which nothing could tell from the first.
    kinds: BTreeMap<String, bool>,
    /// The identifiers of the spaces whose Plane registered: one identifier, one space.
    spaces: Vec<permguard_core::identifier::PermguardId>,
    /// What each kind claimed by name: the Planes of one kind share their schemas, rings and
    /// names, each in its own space, and no other kind claims them.
    by_kind: BTreeMap<(&'static str, String), String>,
}

/// The membership handles of one space (`req1-iam-community.md` Host Space Capabilities,
/// Membership sides): what its Plane is given of its own side, and of no other space's.
#[derive(Default, Clone)]
pub struct SpaceMembers {
    /// The slots of the handlers its Plane provides, which its side's task sessions route to.
    pub task_slots: BTreeMap<
        (permguard_host_core::manifest::TaskType, u64),
        Arc<crate::membership::task::Deferred>,
    >,
    /// Who serves a resource under the memberships the space coordinates.
    pub serving: Option<Arc<dyn ServingMembers>>,
    /// The `policy.mirror` tasks of the memberships the space follows its Control Plane with.
    pub mirror_tasks: Option<Arc<dyn MirrorTasks>>,
    /// The receipt check of the stream runs the space receives.
    pub run_receipts: Option<Arc<RunReceipts>>,
    /// The receipt check of the history the space imports.
    pub import_receipts: Option<Arc<RunReceipts>>,
    /// The zone keys of the space: those its side received from its Control Plane.
    pub zone_keys: Option<Arc<crate::secrets::ZoneKeyring>>,
    /// The tenant fences the memberships the space coordinates are held to: its Control Plane,
    /// which keeps them, fills the gate (Tenants).
    pub tenant_fences: Option<Arc<FenceGate>>,
    /// Where its Control Plane hands the Hosts the Authority Plane revoked: the coordinator of the
    /// memberships the space coordinates fills it (Revocation, Host compromised).
    pub revoked_hosts: Option<Arc<RevocationSlot>>,
    /// Where its Control Plane hands its registrations, which the Host's Peer API serves to the
    /// Hosts and spaces that register there (Key registration).
    pub registrations: Option<Arc<RegistrationSlot>>,
    /// The space's secrets by tenant on a backend that is not a volume, which deleting a tenant
    /// removes as a volume's `secrets/tenants/<tenant>/` goes (Tenants on the volume, steps 3 and
    /// 6): `None` on a volume, whose directory goes whole.
    pub secrets: Option<Arc<dyn crate::secrets::SpaceSecrets>>,
    /// The live task sessions of the memberships the space coordinates, by member space and boot:
    /// what its Control Plane's registrations tell a clone from a new boot by (SEC-007).
    pub sessions: Option<Arc<dyn crate::registration::registrar::Sessions>>,
}

/// Builds the [`Host`] from the collaborators composition resolved.
#[derive(Default)]
pub struct HostBuilder {
    mutations: Option<Arc<dyn crate::operations::mutation::Engine>>,
    task_slots: BTreeMap<
        (permguard_host_core::manifest::TaskType, u64),
        Arc<crate::membership::task::Deferred>,
    >,
    hub: Option<Arc<crate::membership::watch::Hub>>,
    memberships: Option<Arc<dyn ServingMembers>>,
    mirror_tasks: Option<Arc<dyn MirrorTasks>>,
    presenter: Option<Arc<dyn Presenter>>,
    holds: Option<Arc<dyn crate::holds::HoldStore>>,
    gc_jobs: Option<Arc<crate::gc::Jobs>>,
    plane_streams: BTreeMap<String, Arc<dyn StreamEngine>>,
    space_streams: BTreeMap<permguard_host_core::ids::PlaneId, Arc<dyn StreamEngine>>,
    rings: BTreeMap<(Option<permguard_host_core::ids::PlaneId>, RingId), Arc<dyn KeyManager>>,
    recorder: Option<AuditRecorder>,
    authorization: Option<Arc<Authorization>>,
    time: Option<Arc<TimeGuard>>,
    zone_keys: Arc<crate::secrets::ZoneKeyring>,
    host_id: Option<HostId>,
    authority_trust: Option<Arc<crate::authz::AuthorityTrust>>,
    volume: Option<(
        std::path::PathBuf,
        permguard_host_core::storage::journal::Options,
    )>,
    spaces: BTreeMap<String, crate::spaces::Space>,
    space_members: BTreeMap<permguard_host_core::ids::PlaneId, SpaceMembers>,
}

impl HostBuilder {
    /// The space the Plane registered under `plane` runs in, from the Host's registry
    /// (`req1-iam-community.md` Host): set by the Host, never by the Plane, so every handle the
    /// Plane is given acts in it. `plane` is the key the Plane registers under, its kind's Plane id
    /// or, beside others of its kind, one of the space's own ([`crate::spaces::qualified`]).
    pub fn space(mut self, plane: impl Into<String>, space: crate::spaces::Space) -> Self {
        self.spaces.insert(plane.into(), space);
        self
    }

    /// The volume this process claimed: each Plane keeps its own state in its space,
    /// `spaces/<plane_id>/data/`, its journals stamped with the claim, as the Host's are.
    pub fn volume(mut self, volume: &permguard_host_core::storage::volume::Volume) -> Self {
        self.volume = Some((
            volume.root().to_path_buf(),
            volume.journal_options(permguard_host_core::storage::journal::Options::default()),
        ));
        self
    }

    /// The Authority Plane's key set and lists the Host verifies tokens with: the Authority Plane
    /// in this process feeds it.
    pub fn authority_trust(mut self, trust: Arc<crate::authz::AuthorityTrust>) -> Self {
        self.authority_trust = Some(trust);
        self
    }

    /// The key manager behind `ring` for a Plane that runs in no space, or behind the Host's own
    /// ring, `host.operations`.
    pub fn ring(mut self, ring: RingId, keys: Arc<dyn KeyManager>) -> Self {
        self.rings.insert((None, ring), keys);
        self
    }

    /// The key manager behind the set `ring` of the space `plane_id` (`req1-iam-community.md`
    /// Keys): only the Plane that runs in that space signs under it, whatever Planes of its kind
    /// run beside it, so two Planes never share keys or signatures.
    pub fn space_ring(
        mut self,
        plane_id: permguard_host_core::ids::PlaneId,
        ring: RingId,
        keys: Arc<dyn KeyManager>,
    ) -> Self {
        self.rings.insert((Some(plane_id), ring), keys);
        self
    }

    /// The audit recorder every Plane's records go through.
    pub fn audit(mut self, recorder: AuditRecorder) -> Self {
        self.recorder = Some(recorder);
        self
    }

    /// The Host.
    /// The authorization every registered Plane decides with. A Host built without one hands
    /// out [`Authorization::closed`]: nothing is allowed, which is the fail-closed default.
    pub fn authorization(mut self, authorization: Arc<Authorization>) -> Self {
        self.authorization = Some(authorization);
        self
    }

    /// The time guard every signer of a time-sensitive artifact consults. A Host built without
    /// one guards with the operating system's clocks and the default bound, kept on no volume.
    pub fn time(mut self, time: Arc<TimeGuard>) -> Self {
        self.time = Some(time);
        self
    }

    /// The zone keys of one purpose this Host holds, as coordinator or as a member (WP-3.3).
    pub fn zone_key(self, handle: crate::secrets::ZoneHandle) -> Self {
        self.zone_keys.hold(handle);
        self
    }

    /// The keyring this Host's Planes read their zone keys from at each use, which its owner
    /// keeps current (iteration 05, decision C11): a handle given before with
    /// [`Self::zone_key`] is held in it.
    pub fn zone_keyring(mut self, keyring: Arc<crate::secrets::ZoneKeyring>) -> Self {
        keyring.hold_all(&self.zone_keys);
        self.zone_keys = keyring;
        self
    }

    /// This Host's `host_id`, the salt of every Host-local key a Plane derives from a root of
    /// its own (WP-3.3).
    pub fn host_id(mut self, host_id: HostId) -> Self {
        self.host_id = Some(host_id);
        self
    }

    /// The streams of the Plane `plane`, which runs in no space (WP-5.1): it reaches the producer
    /// and the consumer of each stream it declared through them, and no other Plane does.
    pub fn plane_streams(
        mut self,
        plane: impl Into<String>,
        streams: Arc<dyn StreamEngine>,
    ) -> Self {
        self.plane_streams.insert(plane.into(), streams);
        self
    }

    /// The streams of the space `plane_id` (Host Space Capabilities, Streams): only the Plane that
    /// runs in that space reaches them, whatever Planes of its kind run beside it.
    pub fn space_streams(
        mut self,
        plane_id: permguard_host_core::ids::PlaneId,
        streams: Arc<dyn StreamEngine>,
    ) -> Self {
        self.space_streams.insert(plane_id, streams);
        self
    }

    /// The Host's security mutation transaction (WP-3.6): a Plane that declared a mutation
    /// domain applies it through a handle over this engine.
    pub fn mutations(mut self, mutations: Arc<dyn crate::operations::mutation::Engine>) -> Self {
        self.mutations = Some(mutations);
        self
    }

    /// The slot of the handler a Plane provides for `task` at `version`, which the Host's task
    /// sessions already route to (WP-7.12).
    pub fn task_slot(
        mut self,
        task: permguard_host_core::manifest::TaskType,
        version: u64,
        slot: Arc<crate::membership::task::Deferred>,
    ) -> Self {
        self.task_slots.insert((task, version), slot);
        self
    }

    /// Where the Host's watches take their hints (WP-4.4): a Plane that provides a task
    /// publishes the hints of its resources there.
    pub fn watch_hub(mut self, hub: Arc<crate::membership::watch::Hub>) -> Self {
        self.hub = Some(hub);
        self
    }

    /// Who serves a resource under this Host's memberships (WP-4.4): handed to the Plane that
    /// provides `policy.mirror`.
    pub fn memberships(mut self, memberships: Arc<dyn ServingMembers>) -> Self {
        self.memberships = Some(memberships);
        self
    }

    /// The member side of `policy.mirror` (WP-7.2a): handed to the Plane that consumes it.
    pub fn mirror_tasks(mut self, tasks: Arc<dyn MirrorTasks>) -> Self {
        self.mirror_tasks = Some(tasks);
        self
    }

    /// What the Host presents of itself and of its rings (iteration 06, D9): handed to a Plane
    /// that declared a ring it presents.
    pub fn presenter(mut self, presenter: Arc<dyn Presenter>) -> Self {
        self.presenter = Some(presenter);
        self
    }

    /// The volume's holds (WP-7.3c): handed to a Plane that declared it reads them.
    pub fn holds(mut self, holds: Arc<dyn crate::holds::HoldStore>) -> Self {
        self.holds = Some(holds);
        self
    }

    /// The Operations API's garbage-collection jobs (WP-7.11b): a Plane that declared a job
    /// provides it there.
    pub fn gc_jobs(mut self, jobs: Arc<crate::gc::Jobs>) -> Self {
        self.gc_jobs = Some(jobs);
        self
    }

    /// The membership handles of the space `plane_id`: its Plane is given these, and none of the
    /// Host's, whatever Planes of its kind run beside it.
    pub fn space_members(
        mut self,
        plane_id: permguard_host_core::ids::PlaneId,
        members: SpaceMembers,
    ) -> Self {
        self.space_members.insert(plane_id, members);
        self
    }

    pub fn build(self) -> Host {
        Host {
            mutations: self.mutations,
            task_slots: self.task_slots,
            hub: self.hub,
            memberships: self.memberships,
            mirror_tasks: self.mirror_tasks,
            presenter: self.presenter,
            holds: self.holds,
            gc_jobs: self.gc_jobs,
            plane_streams: self.plane_streams,
            space_streams: self.space_streams,
            rings: self.rings,
            recorder: self.recorder,
            authorization: self.authorization,
            time: self.time.unwrap_or_else(|| {
                Arc::new(TimeGuard::system(
                    permguard_core::config::DEFAULT_TIME_MAX_CLOCK_SKEW,
                ))
            }),
            zone_keys: self.zone_keys,
            host_id: self.host_id,
            authority_trust: self.authority_trust,
            volume: self.volume,
            spaces: self.spaces,
            space_members: self.space_members,
            claimed: std::sync::Mutex::new(Claims::default()),
        }
    }
}

/// The membership kinds a Plane takes part in, by side (iteration 05, decision C9): a
/// description, public as the rest of discovery; a declaration is not a membership.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct PlaneMemberships {
    /// Each kind of which the Plane serves a member-side contract.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub member: Vec<KindTakenPart>,
    /// Each kind of which the Plane serves a coordinator-side contract.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub coordinator: Vec<KindTakenPart>,
}

impl PlaneMemberships {
    /// Whether the Plane takes part in no kind: its document then says nothing of them.
    pub fn is_empty(&self) -> bool {
        self.member.is_empty() && self.coordinator.is_empty()
    }
}

/// One kind a Plane takes part in on one side.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct KindTakenPart {
    pub kind: &'static str,
    /// How many coordinators of the kind a member holds, on the member side.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cardinality: Option<&'static str>,
    /// The task types of the kind whose side the Plane serves, in the order of a signed record.
    pub tasks: Vec<String>,
}

impl Host {
    /// A builder; only a composition root calls it.
    pub fn builder() -> HostBuilder {
        HostBuilder::default()
    }

    /// The keys behind `ring` for a Plane in `space`: its space's set, never another space's, or
    /// the Host's own ring; a Plane in no space signs under the ring composed for none.
    fn ring_in(
        &self,
        space: Option<&crate::spaces::Space>,
        ring: RingId,
    ) -> Option<&Arc<dyn KeyManager>> {
        let held_by = space
            .filter(|_| !ring.is_host())
            .map(crate::spaces::Space::plane_id);
        self.rings.get(&(held_by, ring))
    }

    /// Registers a Plane's declaration under its kind's Plane id and answers its handles: what a
    /// Host running one Plane of the kind does. See [`Host::register_in`].
    pub fn register(&self, declaration: Declaration) -> Result<Registration, CompositionError> {
        let key = declaration.plane.clone();
        self.register_in(&key, declaration)
    }

    /// Registers a Plane's declaration under `key`, the key the Host gave its space
    /// ([`HostBuilder::space`]), and answers its handles, each acting in that space. A Plane holds
    /// no secret: what it MACs under is a zone key handle the Host holds (WP-3.3).
    ///
    /// Several Planes of one kind register, each under its own key and in its own space, told
    /// apart by their plane id (`req1-iam-community.md` Host Space Capabilities, Today and
    /// target): they share what the kind claims by name, its artifact types, rings, schemas,
    /// streams, jobs and domains, each a copy in its space. Refuses a key registered before, a
    /// second Plane of a kind that runs in no space, a space whose identifier another space
    /// holds, and any declaration that collides with another kind's: an artifact type, a ring
    /// signed by two Planes, an audit schema, a stream descriptor, a task type or a scope schema.
    pub fn register_in(
        &self,
        key: &str,
        declaration: Declaration,
    ) -> Result<Registration, CompositionError> {
        let plane = declaration.plane.clone();
        if let Some((artifact, _)) = declaration
            .signers
            .iter()
            .find(|(artifact, _)| HOST_RESERVED.contains(artifact))
        {
            return Err(CompositionError::Reserved {
                plane,
                artifact: (*artifact).to_owned(),
            });
        }
        declaration.kept_rings()?;
        if let Some(what) = declaration
            .needs_a_space()
            .filter(|_| crate::credential::Space::of_plane(&plane).is_none())
        {
            return Err(CompositionError::NeedsSpace { plane, what });
        }
        // An action of its own is named and rooted under the Plane, never one the Host registers;
        // and an action nobody registers would be refused at its first record, so it is refused
        // here, where a human composing the build is watching.
        let own_root = format!("plane/{plane}");
        let own_action = |schema: &crate::audit::ActionSchema| {
            plane != "host"
                && schema.root == own_root
                && schema
                    .action
                    .strip_prefix(plane.as_str())
                    .is_some_and(|rest| rest.starts_with('.'))
                && crate::audit::REGISTRY
                    .iter()
                    .all(|held| held.action != schema.action)
        };
        let registered = |action: &str| {
            crate::audit::REGISTRY
                .iter()
                .chain(&declaration.audit_records)
                .any(|schema| schema.action == action)
        };
        if let Some(schema) = declaration
            .audit_records
            .iter()
            .find(|schema| !own_action(schema))
        {
            return Err(CompositionError::ForeignAction {
                plane,
                action: schema.action.to_owned(),
            });
        }
        if let Some(action) = declaration
            .audit
            .iter()
            .flat_map(|(_, actions)| actions.iter())
            .find(|action| !registered(action))
        {
            return Err(CompositionError::ForeignAction {
                plane,
                action: (*action).to_owned(),
            });
        }
        // An operation of its own is named under the Plane, so it applies under the Plane alone
        // and never decides on the Host's resources or another Plane's (HX-6).
        if let Some(operation) = declaration.operations.iter().find(|operation| {
            permguard_core::authz::operations::plane_of(operation.name) != Some(plane.as_str())
        }) {
            return Err(CompositionError::ForeignOperation {
                plane,
                operation: operation.name.to_owned(),
            });
        }
        if declaration.feeds_trust && plane != AUTHORITY_PLANE {
            return Err(CompositionError::Reserved {
                plane,
                artifact: "the token trust".to_owned(),
            });
        }
        if let Some(task) = declaration.foreign_task() {
            return Err(CompositionError::ForeignTask {
                plane,
                task: task.as_str().to_owned(),
            });
        }
        if let Some(job) = declaration
            .gc_jobs
            .iter()
            .find(|job| !crate::gc::JOBS.contains(job))
        {
            return Err(CompositionError::UnknownGcJob {
                plane,
                job: (*job).to_owned(),
            });
        }
        {
            let mut claims = self
                .claimed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if claims.planes.iter().any(|registered| registered == key) {
                return Err(CompositionError::AlreadyRegistered(key.to_owned()));
            }
            let space = self.spaces.get(key);
            // A second Plane of a kind is told from the first by its plane id: neither may run
            // without a space.
            if claims
                .kinds
                .get(&plane)
                .is_some_and(|spaced| !spaced || space.is_none())
            {
                return Err(CompositionError::AlreadyRegistered(plane));
            }
            // One space runs one Plane: two spaces of one Host never hold the same identifier.
            if let Some(space) = space
                && claims.spaces.contains(space.identifier())
            {
                return Err(CompositionError::SpaceTaken {
                    plane,
                    identifier: space.identifier().to_string(),
                });
            }
            // The Host takes sides of its own: no Plane claims one (WP-4.7, WP-6.2c1).
            if let Some((contract, side)) = declaration.tasks.iter().find(|(contract, side)| {
                crate::membership::contracts::of_the_host(contract.task_type, *side)
            }) {
                return Err(CompositionError::Collision {
                    what: "task contract",
                    name: format!("{} {}", contract.task_type.as_str(), side.as_str()),
                    first: "host".to_owned(),
                    second: plane,
                });
            }
            let mut claimed: Vec<(&'static str, String)> = Vec::new();
            for (artifact, ring) in &declaration.signers {
                claimed.push(("artifact type", (*artifact).to_owned()));
                claimed.push(("signing ring", ring.as_str().to_owned()));
            }
            claimed.extend(
                declaration
                    .audit
                    .iter()
                    .map(|(name, _)| ("audit schema", (*name).to_owned())),
            );
            claimed.extend(
                declaration
                    .produced_streams()
                    .map(|name| ("stream descriptor", name.clone())),
            );
            // One Plane provides a task type, and one consumes it, whatever the versions.
            let mut sides: Vec<(&'static str, String)> = declaration
                .tasks
                .iter()
                .map(|(contract, side)| {
                    (
                        "task contract",
                        format!("{} {}", contract.task_type.as_str(), side.as_str()),
                    )
                })
                .collect();
            sides.sort();
            sides.dedup();
            claimed.extend(sides);
            claimed.extend(
                declaration
                    .scope_schemas
                    .iter()
                    .map(|name| ("scope schema", name.clone())),
            );
            claimed.extend(
                declaration
                    .gc_jobs
                    .iter()
                    // Each kind of Plane provides a job for its own Plane's scopes, a Control
                    // Plane's `tenant` and the Authority Plane's, the call's scope choosing.
                    .map(|job| ("gc job", format!("{plane}/{job}"))),
            );
            claimed.extend(
                declaration
                    .mutations
                    .iter()
                    .map(|domain| ("mutation domain", (*domain).to_owned())),
            );
            claimed.sort();
            // A Plane signing two artifacts with one ring claims the ring once; anything else it
            // names twice is a collision with itself.
            claimed.dedup_by(|left, right| left.0 == "signing ring" && left == right);
            for (at, (what, name)) in claimed.iter().enumerate() {
                let first = match claims.by_kind.get(&(*what, name.clone())) {
                    // Another Plane of this kind claimed it: the same name, a copy in each space.
                    Some(first) if *first == plane => None,
                    Some(first) => Some(first.clone()),
                    None => claimed[..at]
                        .contains(&(*what, name.clone()))
                        .then(|| plane.clone()),
                };
                if let Some(first) = first {
                    return Err(CompositionError::Collision {
                        what,
                        name: name.clone(),
                        first,
                        second: plane,
                    });
                }
            }
            for (what, name) in claimed {
                claims.by_kind.insert((what, name), plane.clone());
            }
            claims.planes.push(key.to_owned());
            claims.kinds.insert(plane.clone(), space.is_some());
            if let Some(space) = space {
                claims.spaces.push(space.identifier().clone());
            }
        }
        let space = self.spaces.get(key).cloned();
        // Each space's membership handles are its own side's (Host Space Capabilities, Membership
        // sides). A composition that gives a space none hands the Host's to the Plane it runs
        // alone of its kind, and none to Planes of a kind it runs several of.
        let alone = space.as_ref().is_none_or(|space| {
            self.spaces
                .values()
                .filter(|other| other.kind() == space.kind())
                .count()
                == 1
        });
        let own = space
            .as_ref()
            .and_then(|space| self.space_members.get(&space.plane_id()));
        let fallback = SpaceMembers {
            task_slots: if alone {
                self.task_slots.clone()
            } else {
                BTreeMap::new()
            },
            serving: self.memberships.clone().filter(|_| alone),
            mirror_tasks: self.mirror_tasks.clone().filter(|_| alone),
            run_receipts: None,
            import_receipts: None,
            zone_keys: None,
            tenant_fences: None,
            revoked_hosts: None,
            registrations: None,
            secrets: None,
            sessions: None,
        };
        let members = own.unwrap_or(&fallback);
        // The hub carries hints by resource, a zone being one Control Plane's: it is the Host's.
        let hinted = own.is_some() || alone;
        let streams = match &space {
            Some(space) => self.space_streams.get(&space.plane_id()),
            None => self.plane_streams.get(&plane),
        };

        let owned = |stream: &&String| {
            stream
                .split_once('/')
                .is_some_and(|(owner, _)| owner == plane)
        };
        let producers = declaration
            .produced_streams()
            // A Plane reaches the producers of its own streams only, `<plane>/<type>`.
            .filter(owned)
            .filter_map(|stream| {
                streams
                    .and_then(|engine| engine.producer(stream))
                    .map(|producer| (stream.clone(), producer))
            })
            .collect();
        let consumers = declaration
            .consumed_streams()
            .filter_map(|stream| {
                streams
                    .and_then(|engine| engine.consumer(stream))
                    .map(|consumer| (stream.clone(), consumer))
            })
            .collect();
        // The tasks this Plane answers its members' messages of, and among them those it provides:
        // what it publishes hints of and names its members under.
        let answered = declaration.answered_tasks();
        let provides = |role: permguard_host_core::manifest::Role| {
            declaration.tasks.iter().filter(move |(contract, side)| {
                *side == crate::membership::record::ContractRole::Provider
                    && contract.provider == role
            })
        };
        let provided: Vec<permguard_host_core::manifest::TaskType> =
            provides(permguard_host_core::manifest::Role::Coordinator)
                .map(|(contract, _)| contract.task_type)
                .collect();
        Ok(Registration {
            task_slots: answered
                .iter()
                .filter_map(|key| {
                    members
                        .task_slots
                        .get(key)
                        .map(|slot| (*key, Arc::clone(slot)))
                })
                .collect(),
            hints: self.hub.as_ref().filter(|_| hinted).map(|hub| Hints {
                hub: Arc::clone(hub),
                tasks: provided.clone(),
            }),
            answered,
            declared_tasks: declaration
                .tasks
                .iter()
                .map(|(contract, _)| contract.task_type)
                .collect(),
            mutations: self.mutations.as_ref().map(Arc::clone),
            declared_mutations: declaration.mutations.clone(),
            plane,
            signers: declaration
                .signers
                .iter()
                .filter_map(|(artifact, ring)| {
                    self.ring_in(space.as_ref(), *ring)
                        .map(|keys| (*artifact, (*ring, Arc::clone(keys))))
                })
                .collect(),
            declared_signers: declaration
                .signers
                .iter()
                .map(|(artifact, _)| *artifact)
                .collect(),
            public: declaration
                .public_rings
                .iter()
                .filter_map(|ring| {
                    self.ring_in(space.as_ref(), *ring)
                        .map(|keys| (*ring, Arc::clone(keys)))
                })
                .collect(),
            declared_public: declaration.public_rings.clone(),
            audit: declaration.audit.iter().map(|(name, _)| *name).collect(),
            // Every record the Plane writes names its space, and is kept in that space's trails.
            recorder: self.recorder.clone().map(|recorder| match &space {
                Some(space) => recorder.in_space(*space.plane_id().as_bytes()),
                None => recorder,
            }),
            zone_keys: members
                .zone_keys
                .clone()
                .unwrap_or_else(|| Arc::clone(&self.zone_keys)),
            declared_zone_keys: declaration.zone_keys.clone(),
            producers,
            declared_streams: declaration.produced_streams().cloned().collect(),
            consumers,
            declared_reads: declaration.consumed_streams().cloned().collect(),
            host_id: self.host_id,
            authorization: self
                .authorization
                .clone()
                .unwrap_or_else(|| Arc::new(Authorization::closed())),
            time: Arc::clone(&self.time),
            // Who the Plane serves what it provides to.
            memberships: (!provided.is_empty())
                .then(|| members.serving.clone())
                .flatten(),
            provided,
            // The tasks a coordinator provides and this Plane consumes: a member's side.
            mirror_tasks: declaration
                .tasks
                .iter()
                .any(|(contract, side)| {
                    *side == crate::membership::record::ContractRole::Consumer
                        && contract.provider == permguard_host_core::manifest::Role::Coordinator
                })
                .then(|| members.mirror_tasks.clone())
                .flatten(),
            presenter: (!declaration.presented.is_empty())
                .then(|| self.presenter.clone())
                .flatten(),
            presented: declaration
                .presented
                .iter()
                .map(|ring| (*ring, ring_name(space.as_ref(), *ring)))
                .collect(),
            holds: declaration
                .reads_holds
                .then(|| self.holds.clone())
                .flatten(),
            gc_jobs: (!declaration.gc_jobs.is_empty())
                .then(|| self.gc_jobs.clone())
                .flatten(),
            declared_gc_jobs: declaration.gc_jobs.clone(),
            run_receipts: declaration
                .receives_runs
                .then(|| members.run_receipts.clone())
                .flatten(),
            import_receipts: declaration
                .receives_imports
                .then(|| members.import_receipts.clone())
                .flatten(),
            tenant_fences: declaration
                .fences_tenants
                .then(|| members.tenant_fences.clone())
                .flatten()
                .inspect(|gate| gate.claim()),
            revoked_hosts: declaration
                .learns_revoked_hosts
                .then(|| members.revoked_hosts.clone())
                .flatten(),
            registrations: declaration
                .coordinates_registrations
                .then(|| members.registrations.clone())
                .flatten(),
            sessions: declaration
                .coordinates_registrations
                .then(|| members.sessions.clone())
                .flatten(),
            authority_trust: declaration
                .feeds_trust
                .then(|| self.authority_trust.clone())
                .flatten(),
            secrets: members.secrets.clone(),
            volume: self.volume.clone(),
            space,
        })
    }
}

/// A Plane's handles: what its declaration granted, and nothing else.
pub struct Registration {
    task_slots: BTreeMap<
        (permguard_host_core::manifest::TaskType, u64),
        Arc<crate::membership::task::Deferred>,
    >,
    /// The tasks the Plane answers the messages of, as the coordinator.
    answered: Vec<(permguard_host_core::manifest::TaskType, u64)>,
    /// Those of them it provides.
    provided: Vec<permguard_host_core::manifest::TaskType>,
    /// Every task the Plane declared, provided or consumed: what it may name members under.
    declared_tasks: Vec<permguard_host_core::manifest::TaskType>,
    hints: Option<Hints>,
    mutations: Option<Arc<dyn crate::operations::mutation::Engine>>,
    declared_mutations: Vec<&'static str>,
    plane: String,
    signers: BTreeMap<&'static str, (RingId, Arc<dyn KeyManager>)>,
    declared_signers: Vec<&'static str>,
    public: BTreeMap<RingId, Arc<dyn KeyManager>>,
    declared_public: Vec<RingId>,
    audit: Vec<&'static str>,
    recorder: Option<AuditRecorder>,
    zone_keys: Arc<crate::secrets::ZoneKeyring>,
    declared_zone_keys: Vec<crate::secrets::ZonePurpose>,
    producers: BTreeMap<String, Arc<dyn StreamAppender>>,
    declared_streams: Vec<String>,
    consumers: BTreeMap<String, Arc<dyn StreamConsumerReads>>,
    declared_reads: Vec<String>,
    host_id: Option<HostId>,
    authorization: Arc<Authorization>,
    time: Arc<TimeGuard>,
    memberships: Option<Arc<dyn ServingMembers>>,
    mirror_tasks: Option<Arc<dyn MirrorTasks>>,
    presenter: Option<Arc<dyn Presenter>>,
    /// Each ring the Plane presents, with the name of its space's set.
    presented: Vec<(RingId, &'static str)>,
    holds: Option<Arc<dyn crate::holds::HoldStore>>,
    gc_jobs: Option<Arc<crate::gc::Jobs>>,
    declared_gc_jobs: Vec<&'static str>,
    run_receipts: Option<Arc<RunReceipts>>,
    import_receipts: Option<Arc<RunReceipts>>,
    tenant_fences: Option<Arc<FenceGate>>,
    revoked_hosts: Option<Arc<RevocationSlot>>,
    registrations: Option<Arc<RegistrationSlot>>,
    sessions: Option<Arc<dyn crate::registration::registrar::Sessions>>,
    authority_trust: Option<Arc<crate::authz::AuthorityTrust>>,
    secrets: Option<Arc<dyn crate::secrets::SpaceSecrets>>,
    volume: Option<(
        std::path::PathBuf,
        permguard_host_core::storage::journal::Options,
    )>,
    space: Option<crate::spaces::Space>,
}

/// A member as the reads of the Planes that coordinate it name it (owner decision of 2026-11-15):
/// the id the coordinator bound to its Host id at the first approval, and its name. What a reader
/// joins a record's Host id to, without a members list of its own.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct MemberName {
    #[serde(with = "host_id::hyphenated")]
    pub member_id: HostId,
    pub name: String,
}

/// Who serves a resource under this Host's memberships, and what was observed of them: the Host
/// API answers it (WP-4.4).
pub trait ServingMembers: Send + Sync {
    /// The members this Host coordinates whose `policy.mirror` task covers `resource`.
    fn serving_members(
        &self,
        resource: &permguard_core::authz::Resource,
    ) -> Vec<crate::api::members::ServingMemberView>;

    /// The required origins of `resource` for `events.import` (WP-6.2c1, owner decision of
    /// 2026-10-19): the members this Host coordinates whose `events.ship` task covers it.
    fn import_origins(
        &self,
        resource: &permguard_core::authz::Resource,
    ) -> Result<crate::membership::import::OriginSet, String> {
        let _ = resource;
        Ok(crate::membership::import::OriginSet::default())
    }

    /// The member this Host coordinates whose Host id is `host_id`, active or suspended, by the
    /// id and the name its record carries; `None` for a Host id no membership names.
    fn member_named(&self, host_id: &HostId) -> Option<MemberName> {
        let _ = host_id;
        None
    }
}

/// One `policy.mirror` task this Host holds as a member, as a mirror round snapshots it (WP-7.2a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorTask {
    pub membership_id: [u8; 16],
    pub task_id: String,
    /// The coordinator: the authority of every ledger the task serves.
    pub coordinator: HostId,
    /// The epoch of the manifest the task was read from: the task's revision.
    pub revision: u64,
    /// The resource the task's selector covers, which a session reads under.
    pub resource: String,
    /// Whether the coordinator marked the task required: what the plane's readiness waits for.
    pub required: bool,
    /// The largest message the signed task lets a session carry.
    pub max_body_bytes: u64,
    /// The most sessions the signed task lets the member hold at once: a watch takes one, so a
    /// task signed with one is not watched, and its rounds keep the session (BUG-0434).
    pub max_concurrency: u64,
    /// The most messages a minute the signed task lets the member send, every session of the
    /// task together: what its sessions pace their messages to (BUG-0435).
    pub max_rate_per_minute: u64,
}

/// A `policy.mirror` task past the offline grace its signed lease policy gives (BUG-0437): its
/// coordinator has not leased it again since, and what it mirrors is no longer served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LapsedTask {
    pub membership_id: [u8; 16],
    pub task_id: String,
    /// When the grace ended, in Unix seconds.
    pub since: u64,
}

/// A coordinator's key set as a member verified it (WP-7.2b): its binding under the coordinator's
/// Host identity a session proved, its epoch, the digest of its keys, and the keys, each the
/// RFC 7517 JSON its statement carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRing {
    pub epoch: u64,
    pub key_set_digest: [u8; 32],
    /// The exact `COSE_Sign1` binding of the set under the coordinator's identity.
    pub binding: Vec<u8>,
    pub keys: Vec<String>,
}

/// A refusal on a `policy.mirror` session: the stable code, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorRefusal {
    pub code: String,
    pub reason: String,
}

impl std::fmt::Display for MirrorRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

/// An open `policy.mirror` task session (WP-7.2a): one message, one answer, in order.
pub trait MirrorSession: Send {
    fn call(&mut self, body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, MirrorRefusal>>;

    /// The coordinator's `control.attest` set the session's proof presented, its binding
    /// verified under the coordinator's Host identity the session proved (WP-7.2b): what the
    /// ledgers' head statements verify under. `None` when the binding does not verify.
    fn ring(&self) -> Option<VerifiedRing>;

    /// Reports `resources`, one per ledger the task mirrors, as this session's task progress
    /// (WP-7.2d, `policy.mirror` progress): one bounded snapshot, numbered in this incarnation,
    /// which the coordinator keeps as member-reported state.
    fn report(
        &mut self,
        resources: Vec<crate::membership::record::ProgressResource>,
    ) -> BoxFuture<'_, Result<(), MirrorRefusal>>;
}

/// A `policy.mirror` watch (WP-7.2c, `WatchRefs`): the hints the coordinator sends as refs move.
pub trait MirrorWatch: Send {
    /// The next hints, each `(zone_id/ledger_id/ref, counter)` of a ref that moved past what the
    /// member holds; none for a heartbeat. A refusal ends the watch: lost, overflowed, fenced or
    /// silent past its bound.
    fn next(&mut self) -> BoxFuture<'_, Result<Vec<(String, u64)>, MirrorRefusal>>;
}

/// The member side of `policy.mirror` (WP-7.2a): the tasks this Host holds, and a session on
/// one. The member opens every session; the coordinator never dials.
pub trait MirrorTasks: Send + Sync {
    /// The active `policy.mirror` tasks of every membership this Host holds as a member.
    fn mirror_tasks(&self) -> Vec<MirrorTask>;

    /// The memberships this Host held as a member that have ended for good — revoked, rejected,
    /// expired or orphaned — as UUID text: the mirrors their tasks listed are no longer served,
    /// whatever the grace (BUG-0190). A suspended membership is not among them.
    fn ended_memberships(&self) -> Vec<String> {
        Vec::new()
    }

    /// The `control` memberships this Host ignores, as UUID text (iteration 05, decision C6):
    /// the mirrors their tasks listed end as those of an ended membership do.
    fn ignored_memberships(&self) -> Vec<String> {
        Vec::new()
    }

    /// The tasks of [`MirrorTasks::mirror_tasks`] past their offline grace (BUG-0437).
    fn lapsed_tasks(&self) -> Vec<LapsedTask> {
        Vec::new()
    }

    /// Opens a task session over `task`'s resource, its lease verified and kept.
    fn open_mirror<'a>(
        &'a self,
        task: &'a MirrorTask,
    ) -> BoxFuture<'a, Result<Box<dyn MirrorSession>, MirrorRefusal>>;

    /// Opens a session over `task`'s resource and turns it into a watch from `positions`, the
    /// counter held per `zone_id/ledger_id/ref` (WP-7.2c).
    fn watch_mirror<'a>(
        &'a self,
        task: &'a MirrorTask,
        positions: Vec<(String, u64)>,
    ) -> BoxFuture<'a, Result<Box<dyn MirrorWatch>, MirrorRefusal>>;
}

/// What a Host presents to a caller that pins its identity rather than trusting a transport
/// (iteration 06, D9): its presentation, and the statement of one of its rings.
pub trait Presenter: Send + Sync {
    /// The Host's presentation, as a peer session carries it: its identity document, its
    /// successions and its first public key, the chain a pin of its first fingerprint verifies.
    fn presentation(&self) -> Result<Vec<u8>, String>;

    /// The statement of the ring named `ring`, as
    /// [`permguard_host_core::statement::RingStatement::encode`] writes it: its published keys and the
    /// identity-signed binding of their set at its epoch.
    fn ring_statement(&self, ring: &str) -> Result<Vec<u8>, String>;
}

/// The Host's presentation and the statement of one ring, as `GetRingStatement` answers them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    pub presentation: Vec<u8>,
    pub statement: Vec<u8>,
}

/// A Plane's handle on the ring it presents (iteration 06, D9).
#[derive(Clone)]
pub struct RingPresentation {
    ring: RingId,
    /// The name of the space's set it presents.
    name: &'static str,
    presenter: Arc<dyn Presenter>,
}

impl std::fmt::Debug for RingPresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingPresentation")
            .field("ring", &self.name)
            .finish_non_exhaustive()
    }
}

impl RingPresentation {
    /// The ring this handle presents.
    pub fn ring(&self) -> RingId {
        self.ring
    }

    /// The name of the space's set it presents, `<plane_id>.<kind>`.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The presentation and the statement, the statement read first: an identity rotation
    /// between the two reads leaves a presentation that still holds the epoch the binding was
    /// signed at, never a binding under an identity key the presentation does not name.
    pub fn present(&self) -> Result<Presented, String> {
        let statement = self.presenter.ring_statement(self.name)?;
        let presentation = self.presenter.presentation()?;
        Ok(Presented {
            presentation,
            statement,
        })
    }
}

impl Presenter for crate::api::HostApi {
    fn presentation(&self) -> Result<Vec<u8>, String> {
        crate::api::HostApi::presentation(self)
    }

    fn ring_statement(&self, ring: &str) -> Result<Vec<u8>, String> {
        crate::api::HostApi::ring_statement(self, ring)
    }
}

/// The key registry presents as the Operations API does, from the identity and the rings it holds:
/// a Server whose Operations API has no listener still presents its Host, or a workspace pinning it
/// could pull nothing from its Control Plane (iteration 06, D9).
impl Presenter for crate::keys::registry::Registry {
    fn presentation(&self) -> Result<Vec<u8>, String> {
        crate::api::identity::presentation_of(served(self)?)
    }

    fn ring_statement(&self, ring: &str) -> Result<Vec<u8>, String> {
        served(self)?;
        crate::api::identity::ring_statement_of(self, ring)
    }
}

/// The identity `keys` serves: none open, or one reset, presents nothing.
fn served(keys: &crate::keys::registry::Registry) -> Result<&crate::identity::Identity, String> {
    keys.identity()
        .filter(|identity| !identity.is_retired())
        .map(AsRef::as_ref)
        .ok_or_else(|| "no Host identity is served on this process".to_owned())
}

impl MirrorTasks for crate::api::HostApi {
    fn mirror_tasks(&self) -> Vec<MirrorTask> {
        crate::api::HostApi::mirror_tasks(self)
    }

    fn ended_memberships(&self) -> Vec<String> {
        crate::api::HostApi::ended_memberships(self)
    }

    fn ignored_memberships(&self) -> Vec<String> {
        crate::api::HostApi::ignored_memberships(self)
    }

    fn lapsed_tasks(&self) -> Vec<LapsedTask> {
        crate::api::HostApi::lapsed_tasks(self)
    }

    fn open_mirror<'a>(
        &'a self,
        task: &'a MirrorTask,
    ) -> BoxFuture<'a, Result<Box<dyn MirrorSession>, MirrorRefusal>> {
        Box::pin(crate::api::HostApi::open_mirror(self, task))
    }

    fn watch_mirror<'a>(
        &'a self,
        task: &'a MirrorTask,
        positions: Vec<(String, u64)>,
    ) -> BoxFuture<'a, Result<Box<dyn MirrorWatch>, MirrorRefusal>> {
        Box::pin(crate::api::HostApi::watch_mirror(self, task, positions))
    }
}

impl ServingMembers for crate::api::HostApi {
    fn serving_members(
        &self,
        resource: &permguard_core::authz::Resource,
    ) -> Vec<crate::api::members::ServingMemberView> {
        crate::api::HostApi::serving_members(self, resource)
    }

    fn import_origins(
        &self,
        resource: &permguard_core::authz::Resource,
    ) -> Result<crate::membership::import::OriginSet, String> {
        crate::api::HostApi::import_origins(self, resource)
    }

    fn member_named(&self, host_id: &HostId) -> Option<MemberName> {
        crate::api::HostApi::member_named(self, host_id)
    }
}

/// One space's side of the Host's memberships, as the Plane of that space is handed it
/// (`req1-iam-community.md` Host Space Capabilities, Membership sides): what the Operations API
/// answers of that side alone, so two Data Planes of one Host each mirror from their own Control
/// Plane and two Control Planes each serve their own members.
pub struct SpaceSide {
    pub api: Arc<crate::api::HostApi>,
    pub space: permguard_host_core::ids::PlaneId,
}

impl MirrorTasks for SpaceSide {
    fn mirror_tasks(&self) -> Vec<MirrorTask> {
        self.api
            .side(self.space)
            .map(|side| self.api.mirror_tasks_in(side))
            .unwrap_or_default()
    }

    fn ended_memberships(&self) -> Vec<String> {
        self.api
            .side(self.space)
            .map(|side| self.api.ended_memberships_in(side))
            .unwrap_or_default()
    }

    fn ignored_memberships(&self) -> Vec<String> {
        self.api
            .side(self.space)
            .map(|side| {
                side.store
                    .ignored()
                    .keys()
                    .map(|id| Uuid::from_bytes(*id).to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn lapsed_tasks(&self) -> Vec<LapsedTask> {
        self.api
            .side(self.space)
            .map(|side| self.api.lapsed_tasks_in(side))
            .unwrap_or_default()
    }

    fn open_mirror<'a>(
        &'a self,
        task: &'a MirrorTask,
    ) -> BoxFuture<'a, Result<Box<dyn MirrorSession>, MirrorRefusal>> {
        Box::pin(crate::api::HostApi::open_mirror(&self.api, task))
    }

    fn watch_mirror<'a>(
        &'a self,
        task: &'a MirrorTask,
        positions: Vec<(String, u64)>,
    ) -> BoxFuture<'a, Result<Box<dyn MirrorWatch>, MirrorRefusal>> {
        Box::pin(crate::api::HostApi::watch_mirror(
            &self.api, task, positions,
        ))
    }
}

impl ServingMembers for SpaceSide {
    fn serving_members(
        &self,
        resource: &permguard_core::authz::Resource,
    ) -> Vec<crate::api::members::ServingMemberView> {
        self.api
            .side(self.space)
            .map(|side| self.api.serving_members_in(side, resource))
            .unwrap_or_default()
    }

    fn import_origins(
        &self,
        resource: &permguard_core::authz::Resource,
    ) -> Result<crate::membership::import::OriginSet, String> {
        self.api.side(self.space).map_or_else(
            || Ok(crate::membership::import::OriginSet::default()),
            |side| self.api.import_origins_in(side, resource),
        )
    }

    fn member_named(&self, host_id: &HostId) -> Option<MemberName> {
        let record = self.api.side(self.space)?.store.live_member(host_id)?;
        Some(MemberName {
            member_id: record.member_id,
            name: record.name,
        })
    }
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registration")
            .field("plane", &self.plane)
            .field("signers", &self.declared_signers)
            .field("public", &self.declared_public)
            .field("audit", &self.audit)
            .field("zone_keys", &self.declared_zone_keys)
            .finish()
    }
}

impl Registration {
    /// The signer for artifact `T`: `None` when the Plane's configuration turns its ring off
    /// ([`Declaration::turns_ring_off`]), or the ring is not composed in this deployment.
    pub fn signer<T: Artifact>(&self) -> Result<Option<Signer<T>>, CompositionError> {
        if !self.declared_signers.contains(&T::TYPE) {
            return Err(self.undeclared(format!("a signer for `{}`", T::TYPE)));
        }
        Ok(self.signers.get(T::TYPE).map(|(_, keys)| Signer {
            keys: Arc::clone(keys),
            time: Arc::clone(&self.time),
            artifact: PhantomData,
        }))
    }

    /// The producer of `stream`, which the Plane declared (WP-5.1): `None` when no stream engine
    /// is composed in this deployment, or it has no producer of that stream.
    pub fn stream_producer(
        &self,
        stream: &str,
    ) -> Result<Option<StreamProducer>, CompositionError> {
        if !self
            .declared_streams
            .iter()
            .any(|declared| declared == stream)
        {
            return Err(self.undeclared(format!("the producer of stream `{stream}`")));
        }
        Ok(self.producers.get(stream).map(|appender| StreamProducer {
            appender: Arc::clone(appender),
        }))
    }

    /// The Host's consumer of `stream`, which the Plane declared it reads (WP-6.1): `None` when no
    /// stream engine is composed, or it consumes no such stream.
    pub fn stream_consumer(
        &self,
        stream: &str,
    ) -> Result<Option<StreamConsumer>, CompositionError> {
        if !self
            .declared_reads
            .iter()
            .any(|declared| declared == stream)
        {
            return Err(self.undeclared(format!("the consumer of stream `{stream}`")));
        }
        Ok(self.consumers.get(stream).map(|reads| StreamConsumer {
            reads: Arc::clone(reads),
        }))
    }

    /// The public set of `ring`: `None` when the ring is not composed in this deployment.
    pub fn public_keys(&self, ring: RingId) -> Result<Option<PublicKeys>, CompositionError> {
        if !self.declared_public.contains(&ring) {
            return Err(self.undeclared(format!("the public keys of `{}`", ring.as_str())));
        }
        Ok(self.public.get(&ring).map(|keys| PublicKeys {
            ring,
            keys: Arc::clone(keys),
        }))
    }

    /// The presentation of `ring` (iteration 06, D9): `None` when the Host composes no identity
    /// to present it under.
    pub fn ring_presentation(
        &self,
        ring: RingId,
    ) -> Result<Option<RingPresentation>, CompositionError> {
        let Some((_, name)) = self.presented.iter().find(|(held, _)| *held == ring) else {
            return Err(self.undeclared(format!("the presentation of `{}`", ring.as_str())));
        };
        Ok(self.presenter.as_ref().map(|presenter| RingPresentation {
            ring,
            name,
            presenter: Arc::clone(presenter),
        }))
    }

    /// The audit handle for schema `T`: `None` when no audit recorder is composed.
    pub fn audit<T: AuditSchema>(&self) -> Result<Option<AuditHandle<T>>, CompositionError> {
        if !self.audit.contains(&T::NAME) {
            return Err(self.undeclared(format!("the audit schema `{}`", T::NAME)));
        }
        Ok(self.recorder.clone().map(|recorder| AuditHandle {
            recorder,
            schema: PhantomData,
        }))
    }

    /// The space this Plane runs in, its plane id and identifier, as the Host's registry holds it,
    /// on a volume or in the Host's shared state: `None` for a Plane registered with no space.
    pub fn space(&self) -> Option<&crate::spaces::Space> {
        self.space.as_ref()
    }

    /// The `security_seq` of this Plane's space, which every security mutation it makes takes the
    /// next number of in its own operation: the journal's on a volume, the space's row of the
    /// Host's shared state on `postgresql-s3`; `None` without a space or a mutation engine.
    pub fn security_seq(&self) -> Option<crate::spaces::SecurityCounter> {
        let (Some(space), Some(engine)) = (&self.space, &self.mutations) else {
            return None;
        };
        Some(crate::spaces::SecurityCounter::new(
            Arc::clone(engine),
            space.plane_id(),
        ))
    }

    /// The layout of `subsystem` on the volume this process claimed,
    /// `host/layout/<subsystem>/MANIFEST`: `None` when the Host composes no volume.
    pub fn layout(
        &self,
        subsystem: &str,
    ) -> Result<
        Option<permguard_host_core::storage::layout::Layout>,
        permguard_host_core::storage::StorageError,
    > {
        let Some((root, _)) = &self.volume else {
            return Ok(None);
        };
        permguard_host_core::storage::layout::Layout::at(root, subsystem).map(Some)
    }

    /// This Plane's own state in its space, `spaces/<plane_id>/data/`, created on first use, and
    /// the options its journals open with: `None` when the Host composes no volume.
    pub fn state_dir(
        &self,
    ) -> Result<
        Option<(
            permguard_host_core::storage::Dir,
            permguard_host_core::storage::journal::Options,
        )>,
        permguard_host_core::storage::StorageError,
    > {
        let (Some((root, options)), Some(space)) = (&self.volume, &self.space) else {
            return Ok(None);
        };
        let data = crate::spaces::state_dir(root, space)?;
        Ok(Some((data, *options)))
    }

    /// The registry this Plane's space keeps as a coordinator of Key registration
    /// (`req1-iam-community.md`), `spaces/<plane_id>/members/registrations`: `None` when the
    /// Host composes no volume, or gives the Plane no space.
    pub fn registrations(
        &self,
    ) -> Option<Arc<dyn crate::registration::registrar::RegistrationStore>> {
        let (Some((root, _)), Some(space)) = (&self.volume, &self.space) else {
            return None;
        };
        Some(Arc::new(
            crate::registration::store::VolumeRegistrations::new(root, space.plane_id()),
        ))
    }

    /// This Plane's data by tenant in its space, what deleting a tenant removes whole
    /// (`req1-iam-community.md` Tenants on the volume, steps 3 and 6): its directories on a volume,
    /// its secrets' rows on a shared backend, whose other stores are keyed by tenant (WP-17);
    /// `None` when the Host composes neither for its space.
    pub fn tenant_data(&self) -> Option<TenantData> {
        match &self.space {
            Some(space) => TenantData::of_space(
                self.volume.as_ref().map(|(root, _)| root.clone()),
                space.clone(),
                self.secrets.clone(),
            ),
            None => self.secrets.clone().map(|secrets| TenantData {
                volume: None,
                secrets: Some(secrets),
            }),
        }
    }

    /// The key set and status lists every token verifies under, for the Authority Plane to feed:
    /// `None` when not declared, or when the Host built none.
    pub fn authority_trust(&self) -> Option<Arc<crate::authz::AuthorityTrust>> {
        self.authority_trust.clone()
    }

    /// The Host's authorization, which every Plane decides with: deny by default, and closed
    /// when the Host built none.
    pub fn authorization(&self) -> Arc<Authorization> {
        Arc::clone(&self.authorization)
    }

    /// The zone keys of `purpose` as this Host holds them now: `None` when it holds none (no
    /// Control Plane beside it and nothing delivered), never another purpose's. A member's follow its
    /// receipts (iteration 05, decision C11), so a Plane asks at each use rather than keeping one.
    pub fn zone_key(
        &self,
        purpose: crate::secrets::ZonePurpose,
    ) -> Result<Option<Arc<crate::secrets::ZoneHandle>>, CompositionError> {
        if !self.declared_zone_keys.contains(&purpose) {
            return Err(self.undeclared(format!("the zone keys of `{}`", purpose.as_str())));
        }
        Ok(self.zone_keys.get(purpose))
    }

    /// Serves `task` at `version`, whose coordinator's side the Plane declared, with `handler`: the
    /// Host's task sessions route its messages there from now on. Answers whether the Host
    /// routes the task at all; one without task sessions does not.
    pub fn serve_task(
        &self,
        task: permguard_host_core::manifest::TaskType,
        version: u64,
        handler: Arc<dyn crate::membership::task::TaskHandler>,
    ) -> Result<bool, CompositionError> {
        if !self.answered.contains(&(task, version)) {
            return Err(self.undeclared(format!(
                "the coordinator's side of `{}` version {version}",
                task.as_str()
            )));
        }
        match self.task_slots.get(&(task, version)) {
            Some(slot) => {
                slot.fill(handler)
                    .map(|()| true)
                    .map_err(|error| CompositionError::Collision {
                        what: "task handler",
                        name: format!("{} {version}: {error}", task.as_str()),
                        first: "an earlier registration".to_owned(),
                        second: self.plane.clone(),
                    })
            }
            None => Ok(false),
        }
    }

    /// Where this Plane publishes the watch hints of the tasks it provides, when the Host keeps
    /// watches.
    pub fn hints(&self) -> Option<Hints> {
        self.hints.clone()
    }

    /// The handle to the mutation transaction for `domain`, which the Plane declared: `None`
    /// when this Host composes no mutation engine.
    pub fn mutations(
        &self,
        domain: &'static str,
    ) -> Result<Option<MutationHandle>, CompositionError> {
        if !self.declared_mutations.contains(&domain) {
            return Err(self.undeclared(format!("the mutation domain `{domain}`")));
        }
        Ok(self.mutations.as_ref().map(|engine| MutationHandle {
            engine: Arc::clone(engine),
            domain,
            space: self.space.as_ref().map(crate::spaces::Space::plane_id),
            subsystem: None,
            security: self.security_seq(),
        }))
    }

    /// This Host's `host_id`, when the composition knows it: public, the salt of a Host-local
    /// key a Plane derives from its own root.
    pub fn host_id(&self) -> Option<HostId> {
        self.host_id
    }

    /// The Host's holds (WP-7.3c): `None` for a Plane that did not declare it reads them, or a
    /// Host that composes none.
    pub fn holds(&self) -> Option<Arc<dyn crate::holds::HoldStore>> {
        self.holds.clone()
    }

    /// Provides the garbage-collection `job` this Plane declared with `handler` (WP-7.11b): the
    /// Operations API plans and runs it from now on. Answers whether the Host serves the jobs at
    /// all; one without an Operations API does not.
    pub fn provide_gc_job(
        &self,
        job: &'static str,
        handler: Arc<dyn crate::gc::GcJob>,
    ) -> Result<bool, CompositionError> {
        if !self.declared_gc_jobs.contains(&job) {
            return Err(self.undeclared(format!("the gc job `{job}`")));
        }
        match &self.gc_jobs {
            Some(jobs) => jobs
                .provide(
                    job,
                    &self.plane,
                    self.space.as_ref().map(crate::spaces::Space::identifier),
                    handler,
                )
                .map(|()| true)
                .map_err(|error| CompositionError::Collision {
                    what: "gc job",
                    name: format!("{job}: {error}"),
                    first: "an earlier registration".to_owned(),
                    second: self.plane.clone(),
                }),
            None => Ok(false),
        }
    }

    /// Decides from now on which stream runs this Host keeps of what it receives, as this Plane
    /// declared (Tenants on the volume, Filed on receipt). Answers whether the Host receives
    /// stream runs at all; one that composes no ingest does not.
    pub fn receive_runs(&self, receipt: Arc<dyn RunReceipt>) -> Result<bool, CompositionError> {
        let Some(receipts) = &self.run_receipts else {
            return Ok(false);
        };
        receipts
            .receive(receipt)
            .map(|()| true)
            .map_err(|error| CompositionError::Collision {
                what: "stream receipt",
                name: error,
                first: "an earlier registration".to_owned(),
                second: self.plane.clone(),
            })
    }

    /// Decides from now on which batches of the history this Host imports over `events.import`
    /// it keeps, as this Plane declared (Tenants on the volume, Filed on receipt). Answers whether
    /// the Host imports at all; one that composes no import does not.
    pub fn receive_imports(&self, receipt: Arc<dyn RunReceipt>) -> Result<bool, CompositionError> {
        let Some(receipts) = &self.import_receipts else {
            return Ok(false);
        };
        receipts
            .receive(receipt)
            .map(|()| true)
            .map_err(|error| CompositionError::Collision {
                what: "import receipt",
                name: error,
                first: "an earlier registration".to_owned(),
                second: self.plane.clone(),
            })
    }

    /// Holds from now on the memberships this Plane's space coordinates to `fences`, the tenant
    /// fences this Plane keeps, as it declared (Tenants). Answers whether the space holds its
    /// memberships to fences at all; one whose Host composes no gate for it does not.
    pub fn serve_fences(&self, fences: Arc<dyn TenantFences>) -> Result<bool, CompositionError> {
        let Some(gate) = &self.tenant_fences else {
            return Ok(false);
        };
        gate.fill(fences)
            .map(|()| true)
            .map_err(|error| CompositionError::Collision {
                what: "tenant fences",
                name: error,
                first: "an earlier registration".to_owned(),
                second: self.plane.clone(),
            })
    }

    /// Where this Plane hands the Hosts the Authority Plane revoked, as it declared: the
    /// coordinator of the memberships its space coordinates; `None` for a space whose Host
    /// composes none.
    pub fn revoked_hosts(&self) -> Option<Arc<dyn RevokedHosts>> {
        self.revoked_hosts
            .clone()
            .map(|slot| slot as Arc<dyn RevokedHosts>)
    }

    /// Hands the Host, once, this Plane's registrations, which its Peer API serves from now on:
    /// `false` when the Host composes no Peer API slot for the space.
    pub fn serve_registrations(
        &self,
        registrations: Arc<crate::membership::registrations::ControlRegistrations>,
    ) -> Result<bool, CompositionError> {
        let Some(slot) = &self.registrations else {
            return Ok(false);
        };
        slot.fill(registrations)
            .map(|()| true)
            .map_err(|error| CompositionError::Collision {
                what: "registrations",
                name: error,
                first: "an earlier registration".to_owned(),
                second: self.plane.clone(),
            })
    }

    /// The live task sessions of the memberships the Plane's space coordinates: what its
    /// registrations refuse another boot beside as a clone (SEC-007); `None` for a space whose
    /// Host composes no Peer API slot for it.
    pub fn sessions(&self) -> Option<Arc<dyn crate::registration::registrar::Sessions>> {
        self.sessions.clone()
    }

    /// The keys the members of the Plane's space registered there, once its registrations are
    /// handed to the Host: `None` for a space whose Host composes no Peer API slot for it.
    pub fn member_keys(&self) -> Option<Arc<dyn MemberKeys>> {
        self.registrations
            .clone()
            .map(|slot| slot as Arc<dyn MemberKeys>)
    }

    /// This Plane's registrations, once handed to the Host.
    pub fn registrations_served(
        &self,
    ) -> Option<Arc<crate::membership::registrations::ControlRegistrations>> {
        self.registrations.as_ref().and_then(|slot| slot.get())
    }

    /// The member side of `policy.mirror` (WP-7.2a): `None` for a Plane that does not consume
    /// it, or a Host that holds no memberships.
    pub fn mirror_tasks(&self) -> Option<Arc<dyn MirrorTasks>> {
        self.mirror_tasks.clone()
    }

    /// The members serving `resource`, which they receive under `task` (WP-4.4): empty for a
    /// Plane that does not provide `task`, or a Host without memberships.
    pub fn serving_members(
        &self,
        task: permguard_host_core::manifest::TaskType,
        resource: &permguard_core::authz::Resource,
    ) -> Vec<crate::api::members::ServingMemberView> {
        if !self.provides(task) {
            return Vec::new();
        }
        self.memberships
            .as_ref()
            .map(|memberships| memberships.serving_members(resource))
            .unwrap_or_default()
    }

    /// The required origins of `resource`, whose batches `task` hands over (WP-6.2c1): `None` for
    /// a Plane that does not provide `task`, or a Host without memberships.
    pub fn import_origins(
        &self,
        task: permguard_host_core::manifest::TaskType,
        resource: &permguard_core::authz::Resource,
    ) -> Option<Result<crate::membership::import::OriginSet, String>> {
        if !self.provides(task) {
            return None;
        }
        self.memberships
            .as_ref()
            .map(|memberships| memberships.import_origins(resource))
    }

    /// The member whose Host id answered a record this Plane coordinates under `task` (owner
    /// decision of 2026-11-15): `None` for a Plane that declared no side of `task`, a Host without
    /// memberships, or a Host id no membership names. Either side: the Control Plane consumes
    /// `decisions.ship` and `events.ship`, which its members' records arrive by (BUG-0425).
    pub fn member_named(
        &self,
        task: permguard_host_core::manifest::TaskType,
        host_id: &HostId,
    ) -> Option<MemberName> {
        if !self.declared_tasks.contains(&task) {
            return None;
        }
        self.memberships.as_ref()?.member_named(host_id)
    }

    /// Whether the Plane declared it provides `task` as a coordinator, at any version.
    fn provides(&self, task: permguard_host_core::manifest::TaskType) -> bool {
        self.provided.contains(&task)
    }

    fn undeclared(&self, what: String) -> CompositionError {
        CompositionError::Undeclared {
            plane: self.plane.clone(),
            what,
        }
    }
}

/// Signs artifact `T`, and nothing else, with the ring `T` names.
pub struct Signer<T: Artifact> {
    keys: Arc<dyn KeyManager>,
    time: Arc<TimeGuard>,
    artifact: PhantomData<fn() -> T>,
}

impl<T: Artifact> Clone for Signer<T> {
    fn clone(&self) -> Self {
        Self {
            keys: Arc::clone(&self.keys),
            time: Arc::clone(&self.time),
            artifact: PhantomData,
        }
    }
}

impl<T: Artifact> std::fmt::Debug for Signer<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Signer<{}>({})", T::TYPE, T::RING.as_str())
    }
}

mod sealed {
    /// Only the Host implements [`super::Payload`]: what reaches a ring is framed here.
    pub trait Sealed {}
}

/// What a typed signer signs: an artifact's payload, in the canonical form its format fixes
/// (WP-3.2, owner decision of 2026-10-08). A Plane holds a [`Signer<T>`] and hands it a payload;
/// it never reaches a `sign(bytes)`. Sealed: the Host writes every signing input — the head
/// statement's COSE structure, a batch's protected header — so no implementation outside it can
/// hand a ring bytes of its own choosing.
///
/// ```compile_fail
/// use permguard_host::composition::{DecisionBatchV1, Payload};
///
/// struct Forged;
///
/// impl Payload for Forged {
///     type Artifact = DecisionBatchV1;
///     type Signed = ();
///
///     fn sign_with(
///         &self,
///         _: &dyn permguard_core::keys::SigningRing,
///     ) -> permguard_core::keys::Result<()> {
///         Ok(())
///     }
/// }
/// ```
pub trait Payload: sealed::Sealed {
    /// The artifact the payload is the content of: a `Signer<Self::Artifact>` signs it.
    type Artifact: Artifact;
    /// The signed artifact, as its format writes it.
    type Signed;
    /// Signs `self` with `keys`, the ring of [`Self::Artifact`], as the artifact's format does:
    /// the protected header naming the ring's active key, the canonical signing input.
    fn sign_with(&self, keys: &dyn SigningRing) -> permguard_core::keys::Result<Self::Signed>;
}

impl<T: Artifact> Signer<T> {
    /// Signs `payload`, a payload of `T` and of nothing else; refused while the Host's clock is in
    /// anomaly for an artifact that carries a time (WP-2.12).
    pub fn sign<P: Payload<Artifact = T>>(
        &self,
        payload: &P,
    ) -> permguard_core::keys::Result<P::Signed> {
        if T::TIME_SENSITIVE
            && let Err(anomaly) = self.time.trusted_now()
        {
            return Err(permguard_core::KeyError::ClockAnomaly {
                detail: anomaly.to_string(),
            });
        }
        payload.sign_with(self.keys.as_ref())
    }

    /// Whether a payload of `T` could be signed now: the clock trusted for an artifact that
    /// carries a time, and an active key. What a caller asks before committing to work whose
    /// answer needs the signature (WP-6.6b).
    pub fn ready(&self) -> permguard_core::keys::Result<()> {
        if T::TIME_SENSITIVE
            && let Err(anomaly) = self.time.trusted_now()
        {
            return Err(permguard_core::KeyError::ClockAnomaly {
                detail: anomaly.to_string(),
            });
        }
        self.keys.active_key_id().map(|_| ())
    }

    /// The key that signs now.
    pub fn active_key_id(&self) -> permguard_core::keys::Result<KeyId> {
        self.keys.active_key_id()
    }

    /// The time an artifact signed now carries: the Host's time guard (WP-2.12).
    pub fn signing_time(&self) -> i64 {
        self.time.now()
    }
}

/// A NOTP head statement is the payload of [`HeadStatementV1`]: a COSE_Sign1 under the ring's
/// active key, its `kid` the key's, refused when the ring rotated mid-signature.
impl sealed::Sealed for permguard_objects::statement::HeadStatement {}

impl Payload for permguard_objects::statement::HeadStatement {
    type Artifact = HeadStatementV1;
    type Signed = Vec<u8>;

    fn sign_with(&self, keys: &dyn SigningRing) -> permguard_core::keys::Result<Vec<u8>> {
        // The ring's epoch and set, bound into the statement, and its suite (WP-7.1).
        let set = keys.key_set()?;
        let suite = permguard_objects::crypto::suite::Suite::from_jws_alg(set.algorithm)
            .ok_or_else(|| {
                permguard_core::KeyError::backend(format!(
                    "the ring signs with `{}`, no suite of a head statement",
                    set.algorithm
                ))
            })?;
        let statement = permguard_objects::statement::HeadStatement {
            ring_epoch: set.epoch,
            key_set_digest: permguard_objects::digest::Digest::from_raw(set.digest),
            ..self.clone()
        };
        let kid = keys.active_key_id()?;
        let failed = std::cell::RefCell::new(None::<permguard_core::KeyError>);
        let signed = permguard_objects::statement::SignedHead::sign_with(
            &statement,
            suite,
            kid.as_str().as_bytes(),
            |bytes| {
                let signature = keys.sign(bytes).map_err(|error| {
                    let detail = error.to_string();
                    *failed.borrow_mut() = Some(error);
                    permguard_objects::statement::StatementError::Signer(detail)
                })?;
                if signature.key_id() != &kid {
                    return Err(permguard_objects::statement::StatementError::Signer(
                        "the signing key rotated mid-signature".to_owned(),
                    ));
                }
                // The set the statement binds is the one in force once the signature is made:
                // a ring that moved its epoch or set in between names another, refused.
                if keys.key_set().ok() != Some(set) {
                    return Err(permguard_objects::statement::StatementError::Signer(
                        "the ring's key set moved mid-signature".to_owned(),
                    ));
                }
                Ok(signature.bytes().to_vec())
            },
        )
        .map_err(|error| {
            failed.take().unwrap_or_else(|| {
                permguard_core::KeyError::backend(format!("signing the head statement: {error}"))
            })
        })?;
        signed.encode().map_err(|error| {
            permguard_core::KeyError::backend(format!("encoding the head statement: {error}"))
        })
    }
}

/// An import checkpoint is the payload of [`ImportCheckpointV1`]: a COSE_Sign1 under the ring's
/// active key, binding the ring's epoch and key set, refused when the ring moved mid-signature.
impl sealed::Sealed for crate::exports::Manifest {}

/// An export manifest is the payload of [`LedgerExportV1`]: a COSE_Sign1 under the ring's active
/// key, refused when the key rotated mid-signature.
impl Payload for crate::exports::Manifest {
    type Artifact = LedgerExportV1;
    type Signed = Vec<u8>;

    fn sign_with(&self, keys: &dyn SigningRing) -> permguard_core::keys::Result<Vec<u8>> {
        let set = keys.key_set()?;
        let suite = permguard_objects::crypto::suite::Suite::from_jws_alg(set.algorithm)
            .ok_or_else(|| {
                permguard_core::KeyError::backend(format!(
                    "the ring signs with `{}`, no suite of an export manifest",
                    set.algorithm
                ))
            })?;
        let payload = self.encode().map_err(|error| {
            permguard_core::KeyError::backend(format!("encoding the export manifest: {error}"))
        })?;
        let kid = keys.active_key_id()?;
        let failed = std::cell::RefCell::new(None::<permguard_core::KeyError>);
        let signed = permguard_objects::cose::Sign1::sign_with(
            suite,
            LedgerExportV1::TYPE,
            kid.as_str().as_bytes(),
            payload,
            |bytes| {
                let signature = keys.sign(bytes).map_err(|error| {
                    let detail = error.to_string();
                    *failed.borrow_mut() = Some(error);
                    detail
                })?;
                if signature.key_id() != &kid {
                    return Err("the signing key rotated mid-signature".to_owned());
                }
                Ok(signature.bytes().to_vec())
            },
        )
        .map_err(|error| {
            failed.take().unwrap_or_else(|| {
                permguard_core::KeyError::backend(format!("signing the export manifest: {error}"))
            })
        })?;
        signed.encode().map_err(|error| {
            permguard_core::KeyError::backend(format!("encoding the export manifest: {error}"))
        })
    }
}

impl sealed::Sealed for crate::membership::import::Checkpoint {}

impl Payload for crate::membership::import::Checkpoint {
    type Artifact = ImportCheckpointV1;
    type Signed = Vec<u8>;

    fn sign_with(&self, keys: &dyn SigningRing) -> permguard_core::keys::Result<Vec<u8>> {
        let set = keys.key_set()?;
        let suite = permguard_objects::crypto::suite::Suite::from_jws_alg(set.algorithm)
            .ok_or_else(|| {
                permguard_core::KeyError::backend(format!(
                    "the ring signs with `{}`, no suite of an import checkpoint",
                    set.algorithm
                ))
            })?;
        let checkpoint = crate::membership::import::Checkpoint {
            ring_epoch: set.epoch,
            key_set_digest: set.digest,
            ..self.clone()
        };
        let payload = checkpoint.encode().map_err(|error| {
            permguard_core::KeyError::backend(format!("encoding the import checkpoint: {error}"))
        })?;
        let kid = keys.active_key_id()?;
        let failed = std::cell::RefCell::new(None::<permguard_core::KeyError>);
        let signed = permguard_objects::cose::Sign1::sign_with(
            suite,
            ImportCheckpointV1::TYPE,
            kid.as_str().as_bytes(),
            payload,
            |bytes| {
                let signature = keys.sign(bytes).map_err(|error| {
                    let detail = error.to_string();
                    *failed.borrow_mut() = Some(error);
                    detail
                })?;
                if signature.key_id() != &kid {
                    return Err("the signing key rotated mid-signature".to_owned());
                }
                if keys.key_set().ok() != Some(set) {
                    return Err("the ring's key set moved mid-signature".to_owned());
                }
                Ok(signature.bytes().to_vec())
            },
        )
        .map_err(|error| {
            failed.take().unwrap_or_else(|| {
                permguard_core::KeyError::backend(format!("signing the import checkpoint: {error}"))
            })
        })?;
        signed.encode().map_err(|error| {
            permguard_core::KeyError::backend(format!("encoding the import checkpoint: {error}"))
        })
    }
}

/// An artifact signed as a JWS whose protected header the Host writes (WP-3.2). Sealed: the
/// framings are the Host's, so no Plane makes a JWS of its own on its ring.
pub trait JwsArtifact: Artifact + sealed::Sealed {
    /// The algorithm the header declares, and the only one the signature may be made with.
    const ALGORITHM: &'static str;
    /// Whether the header declares [`Artifact::TYPE`] as its `typ`.
    const DECLARES_TYPE: bool;
    /// Whether the header is written in its JCS form, members sorted (`alg`, `kid`, `typ`): what
    /// a signed decision response's contract fixes (WP-6.6b). The batches keep the bytes they
    /// were always signed with.
    const CANONICAL_HEADER: bool = false;
}

/// An access token: RFC 9068's `at+jwt`, signed by the Authority Plane alone.
pub struct AccessTokenV1;

impl Artifact for AccessTokenV1 {
    const TYPE: &'static str = permguard_core::domains::jwt::ACCESS_TOKEN;
    const RING: RingId = AUTHORITY_TOKENS;
    /// `iat`, `nbf` and `exp` are what a Plane judges it by.
    const TIME_SENSITIVE: bool = true;
}

/// A token status list: `statuslist+jwt`, signed by the Authority Plane alone.
pub struct StatusListTokenV1;

impl Artifact for StatusListTokenV1 {
    const TYPE: &'static str = permguard_core::domains::jwt::STATUS_LIST_TOKEN;
    const RING: RingId = AUTHORITY_TOKENS;
    /// `iat` orders a list's versions and `exp` bounds how long a revocation may go unseen.
    const TIME_SENSITIVE: bool = true;
}

/// The Identity Sources the Authority Plane publishes: `identity-sources+jwt`, one document signed
/// with its `trust` key set alone (`req1-iam-community.md` Who the server is).
pub struct IdentitySourcesV1;

impl Artifact for IdentitySourcesV1 {
    const TYPE: &'static str = permguard_core::domains::jwt::IDENTITY_SOURCES;
    const RING: RingId = AUTHORITY_TRUST;
    /// `issued_at` orders two documents of one revision and `expires_at` bounds its use.
    const TIME_SENSITIVE: bool = true;
}

impl sealed::Sealed for AccessTokenV1 {}
impl sealed::Sealed for StatusListTokenV1 {}
impl sealed::Sealed for IdentitySourcesV1 {}

/// The published Identity Sources' header is the JCS `{"alg","kid","typ"}`.
impl JwsArtifact for IdentitySourcesV1 {
    const ALGORITHM: &'static str = "EdDSA";
    const DECLARES_TYPE: bool = true;
    const CANONICAL_HEADER: bool = true;
}

/// The access tokens' header is the JCS `{"alg","kid","typ"}`.
impl JwsArtifact for AccessTokenV1 {
    const ALGORITHM: &'static str = "EdDSA";
    const DECLARES_TYPE: bool = true;
    const CANONICAL_HEADER: bool = true;
}

/// A status list token's header is the JCS `{"alg","kid","typ"}`.
impl JwsArtifact for StatusListTokenV1 {
    const ALGORITHM: &'static str = "EdDSA";
    const DECLARES_TYPE: bool = true;
    const CANONICAL_HEADER: bool = true;
}

impl sealed::Sealed for DecisionBatchV1 {}
impl sealed::Sealed for EventBatchV1 {}
impl sealed::Sealed for DecisionResponseV1 {}

/// A signed decision response's header is the closed JCS `{"alg","kid","typ"}`.
impl JwsArtifact for DecisionResponseV1 {
    const ALGORITHM: &'static str = "EdDSA";
    const DECLARES_TYPE: bool = true;
    const CANONICAL_HEADER: bool = true;
}

/// A decision batch's header is `{"alg","kid"}`.
impl JwsArtifact for DecisionBatchV1 {
    const ALGORITHM: &'static str = "EdDSA";
    const DECLARES_TYPE: bool = false;
}

/// An event batch's header is `{"alg","typ","kid"}`.
impl JwsArtifact for EventBatchV1 {
    const ALGORITHM: &'static str = "EdDSA";
    const DECLARES_TYPE: bool = true;
}

/// A JWS artifact a Plane defines for itself (HX-3): a compact JWS signed with EdDSA under the
/// Plane's own ring, its header the closed JCS `{"alg","kid","typ"}` with [`Artifact::TYPE`] as
/// its `typ`.
///
/// The framing is fixed, not chosen: a Plane names what it signs and the ring it signs with, and
/// the Host writes the header and the signing input as it does for its own artifacts, so a Plane
/// still never reaches a `sign(bytes)` (WP-3.2). Implementing this trait makes the artifact a
/// [`JwsArtifact`]; [`Host::register`] still refuses a type the Host reserves, a type or a ring
/// another Plane declared, and a ring not named under the Plane.
///
/// ```
/// use permguard_host::composition::{Artifact, PlaneJwsArtifact, RingId};
///
/// /// What the `edge` Plane signs for a delivery it made.
/// struct DeliveryReceiptV1;
///
/// impl Artifact for DeliveryReceiptV1 {
///     const TYPE: &'static str = "edge.delivery.receipt.v1";
///     const RING: RingId = RingId::new("edge.attest");
///     const TIME_SENSITIVE: bool = true;
/// }
///
/// impl PlaneJwsArtifact for DeliveryReceiptV1 {}
/// ```
pub trait PlaneJwsArtifact: Artifact {}

impl<T: PlaneJwsArtifact> sealed::Sealed for T {}

impl<T: PlaneJwsArtifact> JwsArtifact for T {
    const ALGORITHM: &'static str = "EdDSA";
    const DECLARES_TYPE: bool = true;
    const CANONICAL_HEADER: bool = true;
}

/// A JWS payload of `T`: the canonical bytes its format fixes. The Host writes the protected
/// header and the signing input `protected || "." || payload`.
pub struct Jws<'a, T> {
    payload: &'a [u8],
    artifact: PhantomData<T>,
}

impl<'a, T: JwsArtifact> Jws<'a, T> {
    /// The payload `bytes`, to be signed as `T`.
    pub fn new(payload: &'a [u8]) -> Self {
        Self {
            payload,
            artifact: PhantomData,
        }
    }
}

pub use permguard_objects::jws::{JwsError, Parts as JwsParts};

/// How `T` is framed: the algorithm and the header its contract fixes.
fn framing<T: JwsArtifact>() -> permguard_objects::jws::Framing {
    use permguard_objects::jws::Header;

    permguard_objects::jws::Framing {
        algorithm: T::ALGORITHM,
        header: if T::CANONICAL_HEADER {
            Header::Canonical(T::TYPE)
        } else if T::DECLARES_TYPE {
            Header::Typed(T::TYPE)
        } else {
            Header::Bare
        },
    }
}

/// Signs `payload` as a JWS of `T` under `keys`' active key: the one framing of a batch, used by
/// the Host's [`Signer<T>`] and by a tool that holds a ring itself. The framing is
/// `permguard_objects::jws`'s, the one an evidence model signs a batch with.
pub fn sign_jws<T: JwsArtifact>(
    payload: &[u8],
    keys: &dyn permguard_core::keys::Sign,
) -> Result<JwsParts, JwsError> {
    permguard_objects::jws::sign(&framing::<T>(), payload, keys)
}

impl<T: JwsArtifact> sealed::Sealed for Jws<'_, T> {}

impl<T: JwsArtifact> Payload for Jws<'_, T> {
    type Artifact = T;
    type Signed = JwsParts;

    fn sign_with(&self, keys: &dyn SigningRing) -> permguard_core::keys::Result<JwsParts> {
        sign_jws::<T>(self.payload, keys).map_err(|error| match error {
            JwsError::Key(error) => error,
            JwsError::Algorithm(_) => permguard_core::KeyError::backend(error.to_string()),
        })
    }
}

impl<T: Artifact> permguard_core::keys::PublicSet for Signer<T> {
    fn public_keys(&self) -> permguard_core::keys::Result<Vec<Jwk>> {
        self.keys.public_keys()
    }

    fn key_set(&self) -> permguard_core::keys::Result<permguard_core::keys::KeySetView> {
        self.keys.key_set()
    }
}

/// A ring's public set: read, never signed with.
#[derive(Clone)]
pub struct PublicKeys {
    ring: RingId,
    keys: Arc<dyn KeyManager>,
}

impl std::fmt::Debug for PublicKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKeys({})", self.ring.as_str())
    }
}

impl permguard_core::keys::PublicSet for PublicKeys {
    fn public_keys(&self) -> permguard_core::keys::Result<Vec<Jwk>> {
        self.keys.public_keys()
    }

    fn key_set(&self) -> permguard_core::keys::Result<permguard_core::keys::KeySetView> {
        self.keys.key_set()
    }
}

/// The watch hints of the tasks one Plane provides (WP-4.4): a hint grants nothing, it schedules
/// the member's ordinary round.
#[derive(Clone)]
pub struct Hints {
    hub: Arc<crate::membership::watch::Hub>,
    tasks: Vec<permguard_host_core::manifest::TaskType>,
}

impl std::fmt::Debug for Hints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hints")
            .field("tasks", &self.tasks)
            .finish_non_exhaustive()
    }
}

impl Hints {
    /// Offers `hint` about `resource` to the live watches of `task`; a task this Plane does not
    /// provide reaches no one.
    pub fn publish(
        &self,
        task: permguard_host_core::manifest::TaskType,
        resource: &permguard_core::authz::Resource,
        hint: &crate::membership::record::WatchHint,
    ) {
        if self.tasks.contains(&task) {
            self.hub.publish(task, resource, hint);
        }
    }
}

/// The mutation transaction of one declared domain (WP-3.6): it runs and recovers that domain's
/// operations, and no other domain's.
#[derive(Clone)]
pub struct MutationHandle {
    /// The engine of the process's backend (iteration 03, decision E23): a domain never learns
    /// which.
    engine: Arc<dyn crate::operations::mutation::Engine>,
    domain: &'static str,
    /// The space whose copy of the domain this handle applies, when the Plane runs in one: its
    /// operations are journalled and recovered under the domain's name in that space, so two
    /// Planes of one kind never recover each other's (Host Space Capabilities, Mutations and jobs).
    space: Option<permguard_host_core::ids::PlaneId>,
    /// The subsystem whose gate every operation of this handle holds while it applies.
    subsystem: Option<crate::operations::mutation::Subsystem>,
    /// The `security_seq` of the Plane's space, when its Host keeps one.
    security: Option<crate::spaces::SecurityCounter>,
}

impl std::fmt::Debug for MutationHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MutationHandle({})", self.domain)
    }
}

impl MutationHandle {
    /// A handle over `engine` for `domain`, for a test or a composition that holds the engine
    /// itself.
    pub fn new(engine: Arc<crate::operations::mutation::Mutations>, domain: &'static str) -> Self {
        Self::over(engine, domain)
    }

    /// A handle over any engine for `domain`: what a composition root makes once it has chosen
    /// the process's backend.
    pub fn over(
        engine: Arc<dyn crate::operations::mutation::Engine>,
        domain: &'static str,
    ) -> Self {
        Self {
            engine,
            domain,
            space: None,
            subsystem: None,
            security: None,
        }
    }

    /// The name the engine journals and recovers this handle's operations under: the domain's,
    /// in the space of the Plane when it runs in one.
    fn journaled(&self) -> &'static str {
        match self.space {
            Some(space) => crate::spaces::qualified(self.domain, space),
            None => self.domain,
        }
    }

    /// This handle, the security mutations of its domain numbered by `counter`, the space's.
    #[must_use]
    pub fn numbered_by(mut self, counter: crate::spaces::SecurityCounter) -> Self {
        self.security = Some(counter);
        self
    }

    /// The number of the space's `security_seq` the operation `applying` names takes, a security
    /// mutation of a registered type (`req1-iam-community.md` Restore and clone): its outcome
    /// record carries it. `None` on a handle numbered by no space.
    pub fn security_seq(
        &self,
        applying: &crate::operations::mutation::Applying<'_>,
    ) -> Result<Option<permguard_core::security::SecuritySeq>, String> {
        match &self.security {
            Some(counter) => counter.next(applying),
            None => Ok(None),
        }
    }

    /// Writes `event`, a record of the operation's own facts beside its phases, from inside the
    /// operation's write ([`crate::operations::mutation::Engine::project`]), kept in the trails
    /// of this handle's space when the Plane runs in one: what a Plane records a security
    /// mutation whole in (`req1-iam-community.md` Restore and clone).
    pub fn project(&self, event: permguard_core::audit::AuditEvent<'_>) -> Result<(), String> {
        let event = match self.space {
            Some(space) => event.in_space(*space.as_bytes()),
            None => event,
        };
        self.engine.project(&event)
    }

    /// This handle, its operations applied under the gate of the subsystem `name` (iteration
    /// 03, decision E26): the domain write of each, every store it changes, is one step for
    /// every other operation of the subsystem and for every read made through
    /// [`MutationHandle::consistent`].
    #[must_use]
    pub fn in_subsystem(mut self, name: &str) -> Self {
        self.subsystem = Some(self.engine.subsystem(name));
        self
    }

    /// A handle for another domain of the same Plane, in the same subsystem: a Plane that
    /// declared two domains runs the second on it.
    #[must_use]
    pub fn for_domain(&self, domain: &'static str) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            domain,
            space: self.space,
            subsystem: self.subsystem.clone(),
            security: self.security.clone(),
        }
    }

    /// Runs `read` while no operation of this handle's subsystem applies: what it reads of the
    /// subsystem's stores is as one operation left them, never between two of its writes. A
    /// handle in no subsystem runs it as it is.
    ///
    /// `Err` when the subsystem could not be held, and `read` was then not run, or when what
    /// `read` did under it could not be kept, and nothing of it is.
    pub fn consistent<R>(&self, read: impl FnOnce() -> R) -> Result<R, String> {
        match &self.subsystem {
            Some(subsystem) => subsystem.hold(read),
            None => Ok(read()),
        }
    }

    /// The domain it applies.
    pub fn domain(&self) -> &'static str {
        self.domain
    }

    /// Runs `write`, a write of the Plane outside the mutation transaction, held by the backup
    /// barrier as a mutation is ([`crate::operations::mutation::Engine::beside`]): `Err` while a
    /// barrier holds, and `write` was then not run.
    pub fn beside<R>(&self, write: impl FnOnce() -> R) -> Result<R, String> {
        let mut write = Some(write);
        let mut answer = None;
        self.engine.beside(&mut || {
            if let Some(write) = write.take() {
                answer = Some(write());
            }
        })?;
        answer.ok_or_else(|| "the write was not run".to_owned())
    }

    /// The engine behind it: a Plane that declared two domains runs the second on a handle of
    /// its own, [`MutationHandle::new`].
    pub fn engine(&self) -> Arc<dyn crate::operations::mutation::Engine> {
        Arc::clone(&self.engine)
    }

    /// [`crate::operations::mutation::Mutations::run_checked`], for an operation of this domain;
    /// one of another domain is refused before anything is written.
    pub fn run_checked<T, E>(
        &self,
        begin: crate::operations::mutation::Begin,
        check: impl FnMut() -> Result<(), E>,
        apply: impl FnMut(
            &crate::operations::mutation::Applying<'_>,
        ) -> Result<
            crate::operations::mutation::Applied<T>,
            crate::operations::mutation::Failure<E>,
        >,
    ) -> Result<
        crate::operations::mutation::Outcome<T>,
        crate::operations::mutation::MutationError<E>,
    >
    where
        T: serde::Serialize + serde::de::DeserializeOwned,
    {
        if begin.domain != self.domain {
            return Err(crate::operations::mutation::MutationError::Unavailable(
                format!(
                    "this handle applies `{}`, not `{}`",
                    self.domain, begin.domain
                ),
            ));
        }
        let begin = crate::operations::mutation::Begin {
            domain: self.journaled(),
            ..begin
        };
        use crate::operations::mutation::run_checked_on;
        match &self.subsystem {
            Some(subsystem) => {
                let mut apply = apply;
                run_checked_on(self.engine.as_ref(), begin, check, |applying| {
                    // Inside an operation the gate always runs the write: one it could not take
                    // fails the operation's unit of work, and the write's own change with it.
                    let mut applied = None;
                    let _ = subsystem.hold(|| applied = Some(apply(applying)));
                    match applied {
                        Some(applied) => applied,
                        // A gate that broke its rule and did not run the write: run without it.
                        None => apply(applying),
                    }
                })
            }
            None => run_checked_on(self.engine.as_ref(), begin, check, apply),
        }
    }

    /// [`crate::operations::mutation::Mutations::replayed`], for a request of this domain: the
    /// answer a retry learns before the caller resolves anything; one of another domain is
    /// refused.
    pub fn replayed<T, E>(
        &self,
        begin: &crate::operations::mutation::Begin,
    ) -> Result<
        Option<crate::operations::mutation::Outcome<T>>,
        crate::operations::mutation::MutationError<E>,
    >
    where
        T: serde::de::DeserializeOwned,
    {
        if begin.domain != self.domain {
            return Err(crate::operations::mutation::MutationError::Unavailable(
                format!(
                    "this handle applies `{}`, not `{}`",
                    self.domain, begin.domain
                ),
            ));
        }
        let begin = crate::operations::mutation::Begin {
            domain: self.journaled(),
            ..begin.clone()
        };
        crate::operations::mutation::replayed_on(self.engine.as_ref(), &begin)
    }

    /// Resolves the open operations this domain left at a crash.
    pub fn recover(
        &self,
        domain: &dyn crate::operations::mutation::Domain,
    ) -> Result<crate::operations::mutation::Recovered, permguard_host_core::storage::StorageError>
    {
        if domain.name() != self.domain {
            return Err(permguard_host_core::storage::StorageError::Refused(
                format!(
                    "this handle recovers `{}`, not `{}`",
                    self.domain,
                    domain.name()
                ),
            ));
        }
        self.engine
            .recover(&InSpace {
                domain,
                name: self.journaled(),
            })
            .map_err(permguard_host_core::storage::StorageError::Refused)
    }
}

/// A domain as the engine journals it: under its name in the space of the Plane that applies it.
struct InSpace<'a> {
    domain: &'a dyn crate::operations::mutation::Domain,
    name: &'static str,
}

impl crate::operations::mutation::Domain for InSpace<'_> {
    fn name(&self) -> &'static str {
        self.name
    }

    fn observe(
        &self,
        operation_id: &permguard_host_core::ids::OperationId,
        target: Option<&str>,
    ) -> Result<Option<crate::operations::mutation::Observed>, String> {
        self.domain.observe(operation_id, target)
    }
}

/// Records the actions schema `T` declares, and refuses any other.
pub struct AuditHandle<T: AuditSchema> {
    recorder: AuditRecorder,
    schema: PhantomData<fn() -> T>,
}

impl<T: AuditSchema> Clone for AuditHandle<T> {
    fn clone(&self) -> Self {
        Self {
            recorder: self.recorder.clone(),
            schema: PhantomData,
        }
    }
}

impl<T: AuditSchema> std::fmt::Debug for AuditHandle<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AuditHandle<{}>", T::NAME)
    }
}

/// A Plane's data by tenant in its space: on the volume `data/tenants/<tenant>/` and
/// `secrets/tenants/<tenant>/`, on a shared backend the rows of its secrets, which deleting a
/// tenant removes whole (`req1-iam-community.md` Tenants on the volume, steps 3 and 6).
#[derive(Clone)]
pub struct TenantData {
    volume: Option<(std::path::PathBuf, crate::spaces::Space)>,
    secrets: Option<Arc<dyn crate::secrets::SpaceSecrets>>,
}

impl std::fmt::Debug for TenantData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantData")
            .field("volume", &self.volume)
            .field("secrets", &self.secrets.is_some())
            .finish()
    }
}

impl TenantData {
    /// The data of the space `space` on the volume at `root`: what a test of a Plane composes
    /// without a Host.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(root: std::path::PathBuf, space: crate::spaces::Space) -> Self {
        Self {
            volume: Some((root, space)),
            secrets: None,
        }
    }

    /// The data of `space` by tenant: its directories on the volume at `root`, when the Host
    /// composes one, and `secrets`, its secrets on either backend; `None` when there is neither.
    pub fn of_space(
        root: Option<std::path::PathBuf>,
        space: crate::spaces::Space,
        secrets: Option<Arc<dyn crate::secrets::SpaceSecrets>>,
    ) -> Option<Self> {
        if root.is_none() && secrets.is_none() {
            return None;
        }
        Some(Self {
            volume: root.map(|root| (root, space)),
            secrets,
        })
    }

    /// Removes every tenant's data the Plane keeps in its space, its mirrors' fences with it, and
    /// every row of its secrets: what a Data Plane's space drops of the cluster it leaves
    /// (`req1-iam-community.md` Moving a Data Plane to another cluster, step 5). Answers whether
    /// anything was there.
    pub fn remove_cluster(&self) -> Result<bool, String> {
        let mut removed = false;
        if let Some((root, space)) = &self.volume {
            removed |=
                crate::spaces::remove_cluster(root, space).map_err(|error| error.to_string())?;
        }
        if let Some(secrets) = &self.secrets {
            removed |= secrets
                .remove_every_tenant()
                .map_err(|error| error.to_string())?;
        }
        Ok(removed)
    }

    /// Removes everything of `tenant` the Plane keeps in its space, each directory whole and every
    /// row of its secrets; answers whether anything was there.
    pub fn remove(&self, tenant: permguard_core::identifier::Tenant) -> Result<bool, String> {
        let mut removed = false;
        if let Some((root, space)) = &self.volume {
            removed |= crate::spaces::remove_tenant(root, space, tenant)
                .map_err(|error| error.to_string())?;
        }
        if let Some(secrets) = &self.secrets {
            removed |= secrets
                .remove_tenant(tenant)
                .map_err(|error| error.to_string())?;
        }
        Ok(removed)
    }
}

/// What a Data Plane's space keeps of the cluster it follows, dropped whole before it joins
/// another Control Plane (`req1-iam-community.md` Moving a Data Plane to another cluster, step 5):
/// its data by tenant, mirrors, `ZONE_KEYS` and the mirrors' fences, its secrets, the zone keys
/// among them, and the runs its consumers received, `streams/…/consumer/`. Its producer spool
/// stays: a run left in it is refused by the new Control Plane, dropped and recorded.
#[derive(Clone, Default)]
pub struct ClusterData {
    pub tenants: Option<TenantData>,
    pub consumers: Vec<Arc<dyn StreamConsumerReads>>,
}

impl std::fmt::Debug for ClusterData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterData")
            .field("tenants", &self.tenants)
            .field("consumers", &self.consumers.len())
            .finish()
    }
}

impl ClusterData {
    /// Drops all of it; answers whether anything was there.
    pub fn remove(&self) -> Result<bool, String> {
        let mut removed = false;
        for consumer in &self.consumers {
            // A resource that names no tenant is the platform's, filed under `platform`. Every one
            // is needed: a run held under a name that is no id may be the only one of its tenant,
            // and would stay while the cluster's data is said to be gone.
            let tenants: std::collections::BTreeSet<_> = consumer
                .resources()?
                .whole()?
                .iter()
                .map(permguard_core::authz::Resource::filed_under)
                .collect();
            for tenant in tenants {
                removed |= consumer.remove_tenant(tenant)?;
            }
        }
        if let Some(tenants) = &self.tenants {
            removed |= tenants.remove_cluster()?;
        }
        Ok(removed)
    }
}

/// Why an audit handle did not record.
#[derive(Debug)]
pub enum AuditRefusal {
    /// The action is not one the handle's schema declares: nothing was recorded.
    Undeclared {
        schema: &'static str,
        action: String,
    },
    /// The sink refused or could not be reached.
    Sink(AuditError),
}

impl std::fmt::Display for AuditRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Undeclared { schema, action } => write!(
                f,
                "the action `{action}` is not in the audit schema `{schema}`; nothing was recorded"
            ),
            Self::Sink(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for AuditRefusal {}

impl<T: AuditSchema> AuditHandle<T> {
    fn check(action: &str) -> Result<(), AuditRefusal> {
        if T::ACTIONS.contains(&action) {
            Ok(())
        } else {
            Err(AuditRefusal::Undeclared {
                schema: T::NAME,
                action: action.to_owned(),
            })
        }
    }

    /// The privacy policy the Host records subjects under, for a Plane that tokenises identifiers
    /// before they leave it: a capability that pseudonymises, never its key.
    pub fn pseudonymizer(&self) -> Option<Arc<dyn permguard_core::Pseudonymizer>> {
        self.recorder.pseudonymizer()
    }

    /// Records `action`, one of the schema's.
    pub async fn record(&self, action: &str, subject: Subject<'_>) -> Result<(), AuditRefusal> {
        Self::check(action)?;
        self.recorder
            .record(action, subject)
            .await
            .map_err(AuditRefusal::Sink)
    }

    /// Records `action`, one of the schema's, naming what it was done to.
    pub async fn record_on(
        &self,
        action: &str,
        subject: Subject<'_>,
        target: &str,
    ) -> Result<(), AuditRefusal> {
        Self::check(action)?;
        self.recorder
            .record_on(action, subject, target)
            .await
            .map_err(AuditRefusal::Sink)
    }

    /// Records `event`, whose action is one of the schema's, as built: a resource narrowed below
    /// the root the Host assigns the Plane, an outcome, facts or an operation's phase.
    pub async fn record_event(&self, event: &AuditEvent<'_>) -> Result<(), AuditRefusal> {
        Self::check(event.action())?;
        self.recorder
            .record_event(event)
            .await
            .map_err(AuditRefusal::Sink)
    }
}

/// What appending a record answers: the run and the sequence it took (WP-5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamReceipt {
    pub run_id: [u8; 16],
    pub seq: u64,
}

/// Where the next record of a stream lands (WP-6.1): its run, its sequence and the digest of the
/// record before it in the run, zeros at sequence 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamPosition {
    pub run_id: [u8; 16],
    pub seq: u64,
    pub prev: [u8; 32],
}

/// The records a Plane builds from a stream's next position: consecutive sequences from it.
pub type BuildRecords<'a> = &'a mut dyn FnMut(StreamPosition) -> Result<Vec<Vec<u8>>, String>;

/// Where a carried record was first written: its run and its sequence there (BUG-0398).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarriedFrom {
    pub run_id: [u8; 16],
    pub seq: u64,
}

/// How a Plane rewrites one of its records for another place in the stream (BUG-0115): the same
/// record, its run, sequence and predecessor those of `StreamPosition`, naming the place it was
/// first written, `CarriedFrom`, so a reader holding the original reads it once (BUG-0398).
pub type Rebase =
    Arc<dyn Fn(&[u8], StreamPosition, CarriedFrom) -> Result<Vec<u8>, String> + Send + Sync>;

/// One stream's producer as the Host's engine serves it: a record's bytes, checked by the codec
/// the stream registered, appended durably (WP-5.1).
pub trait StreamAppender: Send + Sync {
    fn append(&self, resource: &Resource, record: &[u8]) -> Result<StreamReceipt, String>;

    /// Whether the spool still holds a run of `tenant`'s resources that its subscriptions have
    /// neither acknowledged nor dropped (`req1-iam-community.md`, Tenants on the volume): a
    /// replica acknowledges its cleanup of a tenant only once it holds none.
    fn holds_tenant(&self, tenant: permguard_core::identifier::Tenant) -> Result<bool, String> {
        let _ = tenant;
        Err("this producer cannot say which tenants its spool holds".to_owned())
    }

    /// Registers how the Plane rewrites its records for another place (BUG-0115): what carries
    /// the records of a run no membership fences into the run the first one fences. Without it,
    /// such records stay where they are, and are said to.
    fn carry_with(&self, rebase: Rebase) {
        let _ = rebase;
    }

    /// Appends the records `build` makes from the stream's next position, called once under the
    /// lock that gives sequences: what a record naming its own place needs (WP-6.1). Answers the
    /// last record's receipt once it is durable.
    fn append_with(
        &self,
        resource: &Resource,
        build: BuildRecords<'_>,
    ) -> Result<StreamReceipt, String>;

    /// Whether the stream of `resource` holds more than `max_bytes` or older than `max_age_secs`
    /// that no required subscription acknowledged: the code naming which, or `None` (WP-6.1).
    fn pressure(
        &self,
        resource: &Resource,
        max_bytes: u64,
        max_age_secs: u64,
    ) -> Result<Option<&'static str>, String>;

    /// [`StreamAppender::pressure`] with what it measured, so a caller that appends between two
    /// measures can tell when it would cross a bound without measuring again (BUG-0119). The
    /// default measures nothing beside the verdict.
    fn measure_pressure(
        &self,
        resource: &Resource,
        max_bytes: u64,
        max_age_secs: u64,
    ) -> Result<PressureMeasure, String> {
        self.pressure(resource, max_bytes, max_age_secs)
            .map(|verdict| PressureMeasure {
                verdict,
                unacknowledged_bytes: None,
                oldest_unacknowledged_at: None,
            })
    }

    /// The runs of `resource`'s stream, in the order the producer opened them; none for a stream
    /// it never opened (WP-6.2a).
    fn runs(&self, resource: &Resource) -> Result<Vec<ProducedRun>, String> {
        let _ = resource;
        Err("this producer reads nothing back".to_owned())
    }

    /// The records of `run` from sequence `from`, at most `limit`, as their bytes; a read below
    /// what the run deleted answers from its low watermark, which the page names (WP-6.2a).
    fn records(
        &self,
        resource: &Resource,
        run: &[u8; 16],
        from: u64,
        limit: usize,
    ) -> Result<ConsumedPage, String> {
        let _ = (resource, run, from, limit);
        Err("this producer reads nothing back".to_owned())
    }

    /// Keeps the `history` streams of this producer above `floor` from now on (WP-6.2a).
    fn retain_above(&self, floor: Arc<dyn StreamFloor>) -> Result<(), String> {
        let _ = floor;
        Err("this producer keeps no floor".to_owned())
    }
}

/// One run of a stream its producer holds (WP-6.2a).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProducedRun {
    pub run: [u8; 16],
    /// The last sequence it holds; zero before its first record.
    pub last_seq: u64,
    /// The first sequence still held: past a deleted prefix, 1 otherwise.
    pub low_watermark: u64,
    pub ended: bool,
}

/// The `history` floor a Plane registers on a stream it produces (WP-6.2a, after WP-5.6b): per
/// resource and run, the last sequence no loaded contract reads any more; `None` keeps the run
/// whole.
pub trait StreamFloor: Send + Sync {
    fn retention_safe(&self, resource: &str, run: &[u8; 16]) -> Option<u64>;
}

/// One subscription a member ships under: its membership's task, as the manifest holds it
/// (WP-5.4, owner decision).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subscribed<'a> {
    pub membership_id: [u8; 16],
    pub task_type: permguard_host_core::manifest::TaskType,
    pub task_id: &'a str,
    /// Whether the manifest makes it required: only a required subscription blocks deletion.
    pub required: bool,
    /// The membership's epoch: a subscription paused on `unverifiable` resumes once it moves.
    pub epoch: u64,
    /// The task's selector: a stream it covers whose run is not fenced by this subscription rolls
    /// over to one that is (WP-6.1).
    pub selector: &'a permguard_core::authz::Selector,
    /// The coordinator boot id of the session it ships on, `None` outside one (WP-7.9b): an
    /// answer below the acknowledgement under another incarnation is a restored coordinator's.
    pub coordinator_boot_id: Option<[u8; 16]>,
}

/// A message the engine has ready to ship, and what it ships.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shipment {
    /// Fresh for each delivery, so a resend is answered afresh.
    pub request_id: String,
    pub body: Vec<u8>,
    pub run: [u8; 16],
    pub first_seq: u64,
    pub last_seq: u64,
    /// For the local task alone, the first batch of a run whose records before it were deleted
    /// before that task read the stream: the anchor the engine keeps of them, which the consumer
    /// starts the run with ([`crate::membership::task::TaskHandler::start`]). A coordinator is
    /// sent none: what was deleted of a run its membership fences, it acknowledged.
    pub start: Option<Vec<u8>>,
}

/// What an engine calls once an append is durable (iteration 04, WP-31.1): the shipper's wake.
/// It must return at once, holding no lock the append path takes: it only signals.
pub type Wake = Arc<dyn Fn() + Send + Sync>;

/// Tells the other instances of a backend they share that a consumer here acknowledged a batch of
/// `stream`, `decisions` or `events`, and hears theirs (iteration 04, WP-33.2,
/// `3-control-plane/3` Reads): a tail waiting on another instance reads again. A notification lost
/// costs a waiting read its wait at most.
pub trait ArrivalRelay: Send + Sync {
    /// Tells the other instances.
    fn send(&self, stream: &str);

    /// Hands `heard` each stream another instance announces, until the answer is dropped.
    fn listen(
        &self,
        heard: Box<dyn Fn(&str) + Send + Sync>,
    ) -> Box<dyn std::any::Any + Send + Sync>;
}

/// The arrivals relay a backend hands the composition, as one of its handles.
#[derive(Clone)]
pub struct ArrivalsRelayed(pub Arc<dyn ArrivalRelay>);

impl std::fmt::Debug for ArrivalsRelayed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArrivalsRelayed").finish_non_exhaustive()
    }
}

/// What shipping a stream's batches to a coordinator needs of the engine (WP-5.4, owner
/// decision): the shippers drive the task sessions, the engine keeps the subscriptions.
pub trait StreamShipping: Send + Sync {
    /// Registers `wake`, called once every append is durable, so a shipper ships what an append
    /// made due without waiting for a pass (iteration 04, `1-architecture/6` Shipping). An engine
    /// that produces nothing calls it never.
    fn on_append(&self, wake: Wake) {
        let _ = wake;
    }

    /// The resources of the streams `subscription` ships now: a paused subscription whose epoch
    /// moved resumes; one backing off or stopped is not due.
    /// One stream that cannot be read keeps no other from being answered: [`Self::unread`] says it.
    fn due(&self, subscription: &Subscribed<'_>) -> Result<Vec<String>, String>;

    /// The streams the last [`Self::due`] of `subscription` could not read, or carry into its run,
    /// each with why: nothing of them is shipped, they are named by [`Self::refused`], and the next
    /// pass tries them again. Empty for an engine whose streams fail together.
    fn unread(&self, subscription: &Subscribed<'_>) -> Vec<String> {
        let _ = subscription;
        Vec::new()
    }

    /// The resources of the streams `subscription`'s task holds a subscription on, active or not:
    /// where an idle pass opens the one session that tells it the coordinator's incarnation
    /// (BUG-0186). Empty for an engine that keeps none.
    fn held(&self, subscription: &Subscribed<'_>) -> Result<Vec<String>, String> {
        let _ = subscription;
        Ok(Vec::new())
    }

    /// The resources of the active streams `subscription` ships that a coordinator incarnation
    /// other than its `coordinator_boot_id` acknowledged whole (BUG-0186): what a coordinator
    /// restored from a snapshot may have lost though nothing new is due, each probed by
    /// [`StreamShipping::next`] with its last retained batch. Empty for an engine that keeps no
    /// incarnation, or without one named.
    fn acked_elsewhere(&self, subscription: &Subscribed<'_>) -> Result<Vec<String>, String> {
        let _ = subscription;
        Ok(Vec::new())
    }

    /// The next message to ship on `resource`, within `max_bytes` and a batch of at most
    /// `max_records`, the task's signed `max_batch_records` (BUG-0399); `None` when nothing is
    /// due.
    fn next(
        &self,
        subscription: &Subscribed<'_>,
        resource: &str,
        max_bytes: u64,
        max_records: u64,
    ) -> Result<Option<Shipment>, String>;

    /// The coordinator answered `answer` to `shipment`: whether to ship on.
    fn answered(
        &self,
        subscription: &Subscribed<'_>,
        resource: &str,
        shipment: &Shipment,
        answer: &[u8],
    ) -> Result<bool, String>;

    /// The coordinator could not keep a batch now: the subscription backs off.
    fn deferred(&self, subscription: &Subscribed<'_>, resource: &str) -> Result<(), String>;

    /// The coordinator refused `shipment` `ledger_not_held` (Tenants on the volume, Refused,
    /// dropped): its run is dropped, every record of it sealed so far counted as gone for the
    /// subscription, and never sent again. Answers the last sequence dropped.
    fn dropped(
        &self,
        subscription: &Subscribed<'_>,
        resource: &str,
        shipment: &Shipment,
    ) -> Result<u64, String> {
        let _ = (subscription, resource, shipment);
        Err("this engine drops no run".to_owned())
    }

    /// The ship tasks `membership_id`'s manifest still holds: every other subscription of it
    /// is dropped, which only a signed manifest revision does.
    fn retain(&self, membership_id: &[u8; 16], task_ids: &[String]) -> Result<(), String>;

    /// The streams a required subscription is behind on now, with the mark each would take
    /// (WP-5.8): what a drain still has to ship.
    fn behind(&self) -> Result<Vec<Unshipped>, String> {
        Ok(Vec::new())
    }

    /// Marks every stream behind in its STATE, as an incomplete drain leaves it, and answers the
    /// marks (WP-5.8).
    fn mark_unshipped(&self) -> Result<Vec<Unshipped>, String> {
        Ok(Vec::new())
    }

    /// Removes the mark of every stream no longer behind, and answers the marks that remain
    /// (WP-5.8).
    fn settle_unshipped(&self) -> Result<Vec<Unshipped>, String> {
        Ok(Vec::new())
    }

    /// The mark of `resource`'s stream that `subscription`'s task ships, settled first: `None`
    /// when it holds none, or no longer needs one (WP-5.8).
    fn unshipped_on(
        &self,
        subscription: &Subscribed<'_>,
        resource: &str,
    ) -> Result<Option<Unshipped>, String> {
        let _ = (subscription, resource);
        Ok(None)
    }

    /// Every subscription the coordinator's answers left paused or stopped (F-08): what keeps a
    /// stream from shipping until its membership moves or an operator acts, so health can name
    /// it rather than let shipping stop silently. Required of every engine: one that forgot it
    /// would report nothing, which is the silence this exists to end.
    fn refused(&self) -> Result<Vec<RefusedShipping>, String>;

    /// The streams another identity produced on this volume, one an identity reset retired, that
    /// hold records no subscription acknowledged (BUG-0163): they can never ship, as their
    /// memberships ended with the identity and their batches name it; stated at every start and
    /// listed as `retired`, never degrading the Host.
    fn retired(&self) -> Result<Vec<Retired>, String> {
        Ok(Vec::new())
    }

    /// Closes every stream to appends, then seals every record appended, while the rings that
    /// sign them are still active: what an identity reset does before it retires them, so no
    /// record is journaled into a run its identity can no longer seal (BUG-0163). Answers how many
    /// batches were sealed.
    fn close(&self) -> Result<usize, String> {
        Ok(0)
    }
}

/// A subscription that does not ship now because the coordinator refused it (F-08).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedShipping {
    /// The membership whose ship task the subscription is.
    pub membership_id: [u8; 16],
    /// `<plane>/<type>`, as the Plane declared the stream.
    pub stream: String,
    /// The resource the stream is of.
    pub resource: String,
    /// The ship task the subscription is of.
    pub task_id: String,
    /// `paused at epoch <n>` until the membership's epoch moves, or `stopped: <reason>` until an
    /// operator acts.
    pub state: String,
}

/// A stream an identity a reset retired produced on this volume, holding records no subscription
/// acknowledged (BUG-0163).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retired {
    /// `<plane>/<type>`, as the Plane declared the stream.
    pub stream: String,
    /// The resource the stream is of, as its first run statement names it.
    pub resource: String,
    /// The identity that produced it, which a reset retired.
    pub producer: HostId,
    /// The records of its last run no subscription acknowledged.
    pub records: u64,
}

/// What a pressure measure found of a stream (BUG-0119): the verdict, and, when the producer
/// counts them, the bytes no required subscription acknowledged and when the oldest batch among
/// them was sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PressureMeasure {
    /// The code naming the bound crossed, or `None`.
    pub verdict: Option<&'static str>,
    /// The bytes no required subscription acknowledged; `None` when not counted, or when no
    /// subscription is required and nothing is bounded.
    pub unacknowledged_bytes: Option<u64>,
    /// When the oldest sealed batch past an acknowledgement was made, in seconds.
    pub oldest_unacknowledged_at: Option<u64>,
}

/// A stream an incomplete drain left behind its required subscriptions (WP-5.8, owner decision
/// of 2026-10-15): the last sequence of its newest run still behind, and that run's
/// `truncate_safe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unshipped {
    /// `<plane>/<type>`, as the Plane declared the stream.
    pub stream: String,
    /// The resource the stream is of.
    pub resource: String,
    pub tail: u64,
    pub truncate_safe: u64,
}

/// Whether the Plane receiving a stream run keeps it (`req1-iam-community.md`, Tenants on the
/// volume, Filed on receipt): a Control or Data Plane files a batch only for a zone and a ledger
/// its catalog holds, and only while its tenant's fence takes it.
pub trait RunReceipt: Send + Sync {
    /// `Ok` when the run of `resource` is kept. Refused `ledger_not_held` for a zone or a ledger
    /// the Plane does not hold, deleted or never created, and for a tenant fenced `deleting`, so
    /// its producer drops the run; `tenant_fenced` under `suspended`, sent again once `open`;
    /// `store_unavailable` when the Plane cannot say now. A refused batch is kept nowhere.
    fn receives(&self, resource: &Resource) -> Result<(), crate::refusal::Refusal>;
}

/// What a coordinator does of the Hosts the Authority Plane revoked (`req1-iam-community.md`,
/// Revocation, Host compromised): suspends every membership of each and refuses its enrollments.
pub trait RevokedHosts: Send + Sync {
    /// Takes `hosts`, every Host revoked as the Authority Plane's revocations read whole now, by
    /// `host_id`, and holds the read as fresh; answers what it learnt.
    fn revoked(&self, hosts: &std::collections::BTreeSet<HostId>) -> HostsRevoked;

    /// Whether the coordinator runs degraded now: the revocations not read within
    /// `revocation.max_staleness`, so it admits no enrollment and no lease
    /// (`registration::revocations::Freshness`).
    fn degraded(&self) -> bool;
}

/// What a coordinator learnt of a read of the revoked Hosts: how many it holds revoked now that it
/// did not before, and how many memberships of theirs it suspended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostsRevoked {
    pub hosts: usize,
    pub memberships: usize,
}

/// The coordinator of the memberships one space coordinates, filled once it is composed: what the
/// Plane of that space, which learns the revoked Hosts, hands them to. Until it is filled nothing
/// is suspended, and the next reading hands them again.
#[derive(Default)]
pub struct RevocationSlot(std::sync::OnceLock<Arc<dyn RevokedHosts>>);

impl RevocationSlot {
    /// `coordinator` takes the revoked Hosts from now on; filled once.
    pub fn fill(&self, coordinator: Arc<dyn RevokedHosts>) -> Result<(), String> {
        self.0
            .set(coordinator)
            .map_err(|_| "a coordinator takes the revoked Hosts already".to_owned())
    }
}

impl RevokedHosts for RevocationSlot {
    fn revoked(&self, hosts: &std::collections::BTreeSet<HostId>) -> HostsRevoked {
        self.0
            .get()
            .map(|coordinator| coordinator.revoked(hosts))
            .unwrap_or_default()
    }

    fn degraded(&self) -> bool {
        self.0
            .get()
            .is_some_and(|coordinator| coordinator.degraded())
    }
}

/// The registrations a Control Plane's space coordinates, filled once its Plane opened them: what
/// the Host's Peer API serves the Hosts and spaces that register there (`req1-iam-community.md`
/// Key registration). Until it is filled, a call there is refused `unavailable`.
#[derive(Default)]
pub struct RegistrationSlot(
    std::sync::OnceLock<Arc<crate::membership::registrations::ControlRegistrations>>,
);

impl RegistrationSlot {
    /// `registrations` are served from now on; filled once.
    pub fn fill(
        &self,
        registrations: Arc<crate::membership::registrations::ControlRegistrations>,
    ) -> Result<(), String> {
        self.0
            .set(registrations)
            .map_err(|_| "a Plane serves the space's registrations already".to_owned())
    }

    /// The registrations served, once filled.
    pub fn get(&self) -> Option<Arc<crate::membership::registrations::ControlRegistrations>> {
        self.0.get().cloned()
    }
}

/// The keys a coordinating space verifies what a member signs with (`req1-iam-community.md` Key
/// registration, step 3): those the member space's registrations registered here.
pub trait MemberKeys: Send + Sync {
    /// Whether `public`, a key of `purpose`, is one the space `plane_id` registered here and
    /// that its registration still stands for: refused otherwise, with why.
    fn check(&self, plane_id: &[u8; 16], purpose: &str, public: &[u8]) -> Result<(), String>;

    /// The Host identity the Host `host_id` enrolled here with: what its own key sets verify
    /// under. Refused for a Host not enrolled here, or revoked.
    fn identity(
        &self,
        host_id: &HostId,
    ) -> Result<permguard_host_core::published::Verified, String>;

    /// Every public key of `purpose` [`MemberKeys::check`] accepts of the space `plane_id`: what
    /// a coordinator signs into an import checkpoint for the origin it names.
    fn keys(&self, plane_id: &[u8; 16], purpose: &str) -> Result<Vec<Vec<u8>>, String>;
}

impl MemberKeys for RegistrationSlot {
    /// Refused while the space's Plane serves no registrations: no key is accepted unchecked.
    fn check(&self, plane_id: &[u8; 16], purpose: &str, public: &[u8]) -> Result<(), String> {
        let registrations = self
            .get()
            .ok_or("the space serves no registrations yet: no member key is accepted")?;
        registrations
            .registrar()
            .check_key(plane_id, purpose, public)
            .map_err(|refusal| refusal.reason)
    }

    fn identity(
        &self,
        host_id: &HostId,
    ) -> Result<permguard_host_core::published::Verified, String> {
        let registrations = self
            .get()
            .ok_or("the space serves no registrations yet: no member Host is known")?;
        registrations
            .registrar()
            .enrolled_identity(host_id)
            .map_err(|refusal| refusal.reason)
    }

    fn keys(&self, plane_id: &[u8; 16], purpose: &str) -> Result<Vec<Vec<u8>>, String> {
        let registrations = self
            .get()
            .ok_or("the space serves no registrations yet: no member key is known")?;
        registrations
            .registrar()
            .registered_keys(plane_id, purpose)
            .map_err(|refusal| refusal.reason)
    }
}

/// The tenant fences a coordinating Plane keeps (`req1-iam-community.md`, Tenants): what the work
/// of a membership inside a tenant, a task session of `zone.secrets` or `events.import`, and a new
/// grant, request, approval or membership naming the tenant, are held to.
pub trait TenantFences: Send + Sync {
    /// The state of `tenant`'s fence now, `open` for a tenant never fenced; `Err` when the Plane
    /// cannot say now.
    fn state(&self, tenant: permguard_core::identifier::Tenant) -> Result<FenceState, String>;
}

/// The fences the memberships one space coordinates are held to, as the Control Plane of that space
/// keeps them.
///
/// | Gate                                         | A tenant's membership work              |
/// | -------------------------------------------- | --------------------------------------- |
/// | the space's Plane keeps no fences            | served: no fence is kept in the space   |
/// | the Plane declared it keeps them, not filled | refused `unavailable`, never unchecked  |
/// | filled                                       | served only while the fence is `open`   |
#[derive(Default)]
pub struct FenceGate(std::sync::RwLock<Gate>);

#[derive(Default)]
enum Gate {
    #[default]
    Unclaimed,
    Awaiting,
    Held(Arc<dyn TenantFences>),
}

impl FenceGate {
    /// A Plane declared that it keeps the fences: until it fills the gate, nothing is served.
    fn claim(&self) {
        let mut gate = self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*gate, Gate::Unclaimed) {
            *gate = Gate::Awaiting;
        }
    }

    /// Tests only: a Plane declared that it keeps the fences and has not filled the gate yet.
    #[cfg(any(test, feature = "test-support"))]
    pub fn claim_for_tests(&self) {
        self.claim();
    }

    /// `fences` decide from now on; the space's one Plane keeps its fences.
    pub fn fill(&self, fences: Arc<dyn TenantFences>) -> Result<(), String> {
        let mut gate = self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*gate, Gate::Held(_)) {
            return Err("a Plane keeps the tenant fences already".to_owned());
        }
        *gate = Gate::Held(fences);
        Ok(())
    }

    /// `Ok` when the fence of `tenant` serves a membership's work inside it, `call` naming that
    /// work in a refusal: `tenant_fenced` under `suspended` and `deleting`, `unavailable` when the
    /// fences cannot be read.
    pub fn serves(
        &self,
        tenant: permguard_core::identifier::Tenant,
        call: &str,
    ) -> Result<(), crate::refusal::Refusal> {
        let held = match &*self
            .0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            Gate::Unclaimed => return Ok(()),
            Gate::Awaiting => None,
            Gate::Held(fences) => Some(Arc::clone(fences)),
        };
        let unavailable = |reason: String| crate::refusal::Refusal {
            code: permguard_core::codes::common::UNAVAILABLE,
            reason,
        };
        let fences = held.ok_or_else(|| {
            unavailable(
                "the Plane that keeps this Host's tenant fences is not composed yet".to_owned(),
            )
        })?;
        let state = fences
            .state(tenant)
            .map_err(|error| unavailable(format!("the tenant fences did not answer: {error}")))?;
        if state.serves(FencedCall::Other) {
            Ok(())
        } else {
            Err(crate::refusal::Refusal {
                code: permguard_core::codes::iam::TENANT_FENCED,
                reason: format!(
                    "the tenant `{tenant}` is fenced `{state}` on this coordinator: it serves no {call} of it"
                ),
            })
        }
    }
}

/// The receipt check of the Plane that receives this Host's stream runs, filled when that Plane
/// registers: until one does, every run is refused `store_unavailable`, never kept unchecked.
#[derive(Default)]
pub struct RunReceipts(std::sync::RwLock<Option<Arc<dyn RunReceipt>>>);

impl RunReceipts {
    /// `receipt` decides from now on; one Plane decides for the Host.
    pub fn receive(&self, receipt: Arc<dyn RunReceipt>) -> Result<(), String> {
        let mut held = self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if held.is_some() {
            return Err("a Plane decides the receipt of stream runs already".to_owned());
        }
        *held = Some(receipt);
        Ok(())
    }
}

impl RunReceipt for RunReceipts {
    fn receives(&self, resource: &Resource) -> Result<(), crate::refusal::Refusal> {
        let held = self
            .0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        match held {
            Some(receipt) => receipt.receives(resource),
            None => Err(crate::refusal::Refusal {
                code: permguard_core::codes::stream::STORE_UNAVAILABLE,
                reason: "no Plane of this Host decides yet which stream runs it keeps".to_owned(),
            }),
        }
    }
}

/// The streams of a Host as its composition reaches them (WP-5.1): each Plane opens its own on the
/// engine of `permguard-stream`, which depends on this crate, and the Host serves them through this.
pub trait StreamEngine: Send + Sync {
    /// The producer of `stream`, as the Plane declared it.
    fn producer(&self, stream: &str) -> Option<Arc<dyn StreamAppender>>;

    /// The consumer of `stream` (WP-6.1): `None` when the engine consumes no such stream.
    fn consumer(&self, _stream: &str) -> Option<Arc<dyn StreamConsumerReads>> {
        None
    }
}

/// One producer run the Host's consumer holds (WP-6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedRun {
    pub producer: HostId,
    pub run: [u8; 16],
    /// The highest contiguous sequence held.
    pub acked: u64,
    /// The first sequence still held; below it a deleted prefix.
    pub oldest_retained: u64,
}

/// One consumed run's signers (WP-6.2b): from which sequence each key signed, by `kid`, with its
/// public JWK as JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedSigners {
    pub producer: HostId,
    pub run: [u8; 16],
    pub acked: u64,
    /// `(from_seq, kid, jwk)`, in sequence order.
    pub spans: Vec<(u64, String, String)>,
}

/// A page of a run's records, as their bytes: read from a consumer, or from a producer (WP-6.2a).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsumedPage {
    pub records: Vec<(u64, Vec<u8>)>,
    /// When the read started below what the run still holds: where it holds from.
    pub low_watermark: Option<u64>,
}

/// The origin a batch is imported from (WP-6.2c2a): its membership with the coordinator, the
/// manifest epoch it was verified at, its `host_id` and the `data.attest` keys its registration
/// registered at the coordinator, as the coordinator's checkpoint signs them.
#[derive(Debug, Clone, Copy)]
pub struct ImportOrigin<'a> {
    pub membership_id: [u8; 16],
    pub epoch: u64,
    pub host_id: HostId,
    pub keys: &'a [Vec<u8>],
}

/// What importing one batch came to, as the engine's ingest answered it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Imported {
    /// Kept, or already held: the run is acknowledged through `acked`.
    Admitted { acked: u64 },
    /// Not contiguous with what is held: the next sequence wanted is `acked + 1`.
    OutOfOrder { acked: u64 },
    /// Below what the run still holds and not the batch that went.
    Gone { acked: u64 },
    /// The origin's stream differs from what is held, in `run` from `at`: it is closed here,
    /// every later batch of the origin answered so.
    Fork { run: [u8; 16], at: u64 },
    /// It did not verify under the origin's registered keys.
    Unverifiable,
}

/// What the member Host's `events.import` needs of its consumer of the event stream (WP-6.2c2a,
/// owner decisions of 2026-10-19): the runs it holds, the ingest of an origin's batch as the
/// origin shipped it, and the import's state per ledger, kept beside the runs.
pub trait StreamImport: Send + Sync {
    /// The last sequence held of `origin`'s run `run` over `resource`; 0 when none.
    fn held(&self, resource: &Resource, origin: &HostId, run: &[u8; 16]) -> Result<u64, String>;

    /// Ingests `body`, a `ship_message` as `origin` shipped it, into `origin`'s own run.
    fn import(
        &self,
        resource: &Resource,
        origin: &ImportOrigin<'_>,
        body: &[u8],
    ) -> Result<Imported, String>;

    /// The import's state of `resource`, when one was kept.
    fn import_state(
        &self,
        resource: &Resource,
    ) -> Result<Option<crate::membership::import::State>, String>;

    /// Replaces the import's state of `resource`, durably.
    fn keep_import_state(
        &self,
        resource: &Resource,
        state: &crate::membership::import::State,
    ) -> Result<(), String>;

    /// Starts `origin`'s run `run`, of which nothing is held, at `first_seq`, its first batch
    /// chaining from `previous_head`: the coordinator deleted the prefix before, and its signed
    /// checkpoint names where the rest chains from (BUG-0128).
    fn start_run(
        &self,
        resource: &Resource,
        origin: &HostId,
        run: &[u8; 16],
        first_seq: u64,
        previous_head: &str,
    ) -> Result<(), String> {
        let _ = (resource, origin, run, first_seq, previous_head);
        Err("this consumer starts no run past its beginning".to_owned())
    }
}

/// What a Plane reads of a stream the Host consumes (WP-6.1, owner decision of 2026-10-18): the
/// public reads answer from the consumer in-process, one copy.
pub trait StreamConsumerReads: Send + Sync {
    /// Registers `wake`, called once an ingest acknowledged a batch here, or another instance
    /// said it did one (iteration 04, `3-control-plane/3` Reads): a tail waiting for a record reads
    /// again. A consumer that ingests nothing calls it never.
    fn on_ingest(&self, wake: Wake) {
        let _ = wake;
    }

    /// The runs held over `resource`, by producer and then the order they opened.
    fn runs(&self, resource: &Resource) -> Result<Vec<ConsumedRun>, String>;

    /// The resource of `tenant` over which `producer`'s run `run` is held, when it is: read from
    /// that tenant's runs alone, never another tenant's (Tenants on the volume, At rest, by
    /// directory).
    fn locate(
        &self,
        tenant: permguard_core::identifier::Tenant,
        producer: &HostId,
        run: &[u8; 16],
    ) -> Result<Option<Resource>, String>;

    /// Removes every run held of `tenant`'s resources, `tenants/<tenant>/` whole, deleting the
    /// tenant (`req1-iam-community.md`, Tenants on the volume); answers whether any was held. A
    /// consumer that keeps no run by tenant removes none.
    fn remove_tenant(&self, tenant: permguard_core::identifier::Tenant) -> Result<bool, String> {
        let _ = tenant;
        Err("this consumer keeps no run by tenant".to_owned())
    }

    /// At most `limit` records of `producer`'s run `run` over `resource` from `from`.
    fn records(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        from: u64,
        limit: usize,
    ) -> Result<ConsumedPage, String>;

    /// The records at `seqs` of `producer`'s run `run` over `resource`, by sequence: what an
    /// index naming positions in the run reads (`req1-iam-community.md`, Tenants on the volume).
    /// A sequence the run does not hold, below its retained prefix or past what it acknowledged,
    /// has none. By default, [`Self::records`] of each sequence, `seqs` taken in ascending order.
    fn records_at(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        seqs: &[u64],
    ) -> Result<Vec<(u64, Vec<u8>)>, String> {
        let mut found = Vec::new();
        for seq in seqs {
            found.extend(
                self.records(resource, producer, run, *seq, 1)?
                    .records
                    .into_iter()
                    .filter(|(held, _)| held == seq),
            );
        }
        Ok(found)
    }

    /// The batch file, as admitted, covering `seq` of `producer`'s run `run` over `resource`.
    fn batch(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        seq: u64,
    ) -> Result<Option<Vec<u8>>, String>;

    /// The batch files, as admitted, covering `seqs` of `producer`'s run `run` over `resource`,
    /// each once, by first sequence; a sequence no batch held covers has none. What a page's
    /// proof reads: a consumer answers it reading the run's batch names once, not once a batch
    /// (BUG-0413). By default, [`Self::batch`] for each sequence, `seqs` taken in ascending order.
    fn batches(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        seqs: &[u64],
    ) -> Result<Vec<Vec<u8>>, String> {
        let mut found: Vec<Vec<u8>> = Vec::new();
        for seq in seqs {
            if let Some(bytes) = self.batch(resource, producer, run, *seq)?
                && found.last() != Some(&bytes)
            {
                found.push(bytes);
            }
        }
        Ok(found)
    }

    /// The signing-key spans of each run over `resource` the consumer holds, with what it
    /// acknowledged (WP-6.2b): what a verifier checks a run's batches against.
    fn signers(&self, resource: &Resource) -> Result<Vec<ConsumedSigners>, String> {
        let _ = resource;
        Ok(Vec::new())
    }

    /// The ring statement, as its producer shipped it, under which the batches signed by `kid`
    /// of `producer`'s run `run` were verified (WP-6.2c1): what `events.import` forwards.
    fn statement(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        kid: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let _ = (resource, producer, run, kid);
        Ok(None)
    }

    /// The digest the first record still held of `producer`'s run `run` chains from, when a
    /// prefix of it is not held (BUG-0128): what a checkpoint names as the run's anchor.
    fn prefix_head(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
    ) -> Result<Option<String>, String> {
        let _ = (resource, producer, run);
        Ok(None)
    }

    /// The consumer's own time it admitted the last batch of `producer`'s run `run` at, in
    /// seconds (WP-6.2c1): the coordinator's receipt time a checkpoint names.
    fn admitted_at(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
    ) -> Result<Option<u64>, String> {
        let _ = (resource, producer, run);
        Ok(None)
    }

    /// The member Host's import state of `resource` (WP-6.2c2b1): the checkpoint it last verified,
    /// when, and the gaps it keeps; `None` when it imports nothing of it.
    fn import_state(
        &self,
        resource: &Resource,
    ) -> Result<Option<crate::membership::import::State>, String> {
        let _ = resource;
        Ok(None)
    }

    /// Keeps the consumer's `history` runs above `floor` (WP-6.2c2b1): what a loaded window still
    /// reads of the imported origins. A consumer that keeps no floor refuses.
    fn retain_above(&self, floor: Arc<dyn StreamFloor>) -> Result<(), String> {
        let _ = floor;
        Err("this consumer keeps no floor".to_owned())
    }

    /// Every resource the consumer holds a run of (WP-6.2c2b1, after the review): what a floor is
    /// measured over, read or not. A place whose name is no id is answered beside them.
    fn resources(&self) -> Result<crate::listed::Listed<Resource>, String> {
        Ok(crate::listed::Listed::default())
    }
}

/// Reads a stream the Plane declared, as the Host's engine consumes it (WP-6.1).
#[derive(Clone)]
pub struct StreamConsumer {
    reads: Arc<dyn StreamConsumerReads>,
}

impl std::fmt::Debug for StreamConsumer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamConsumer").finish_non_exhaustive()
    }
}

impl StreamConsumer {
    /// A handle over `reads`, for a test composing no Host.
    #[doc(hidden)]
    pub fn over(reads: Arc<dyn StreamConsumerReads>) -> Self {
        Self { reads }
    }

    pub fn runs(&self, resource: &Resource) -> Result<Vec<ConsumedRun>, String> {
        self.reads.runs(resource)
    }

    /// Registers `wake` with the consumer: called once an ingest acknowledged a batch.
    pub fn on_ingest(&self, wake: Wake) {
        self.reads.on_ingest(wake);
    }

    /// The signers of each run over `resource` (WP-6.2b).
    pub fn signers(&self, resource: &Resource) -> Result<Vec<ConsumedSigners>, String> {
        self.reads.signers(resource)
    }

    /// The ring statement the batches `kid` signed of a run were verified under (WP-6.2c1).
    pub fn statement(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        kid: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        self.reads.statement(resource, producer, run, kid)
    }

    /// The member Host's import state of `resource` (WP-6.2c2b1).
    pub fn import_state(
        &self,
        resource: &Resource,
    ) -> Result<Option<crate::membership::import::State>, String> {
        self.reads.import_state(resource)
    }

    /// Keeps the consumer's `history` runs above `floor` (WP-6.2c2b1).
    pub fn retain_above(&self, floor: Arc<dyn StreamFloor>) -> Result<(), String> {
        self.reads.retain_above(floor)
    }

    /// Every resource the consumer holds a run of, and what it could not name.
    pub fn resources(&self) -> Result<crate::listed::Listed<Resource>, String> {
        self.reads.resources()
    }

    /// What the first record still held of a run chains from, below a deleted prefix (BUG-0128).
    pub fn prefix_head(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
    ) -> Result<Option<String>, String> {
        self.reads.prefix_head(resource, producer, run)
    }

    /// When the consumer admitted a run's last batch (WP-6.2c1).
    pub fn admitted_at(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
    ) -> Result<Option<u64>, String> {
        self.reads.admitted_at(resource, producer, run)
    }

    /// [`StreamConsumerReads::locate`].
    pub fn locate(
        &self,
        tenant: permguard_core::identifier::Tenant,
        producer: &HostId,
        run: &[u8; 16],
    ) -> Result<Option<Resource>, String> {
        self.reads.locate(tenant, producer, run)
    }

    /// [`StreamConsumerReads::remove_tenant`].
    pub fn remove_tenant(
        &self,
        tenant: permguard_core::identifier::Tenant,
    ) -> Result<bool, String> {
        self.reads.remove_tenant(tenant)
    }

    pub fn records(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        from: u64,
        limit: usize,
    ) -> Result<ConsumedPage, String> {
        self.reads.records(resource, producer, run, from, limit)
    }

    /// [`StreamConsumerReads::records_at`].
    pub fn records_at(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        seqs: &[u64],
    ) -> Result<Vec<(u64, Vec<u8>)>, String> {
        self.reads.records_at(resource, producer, run, seqs)
    }

    pub fn batch(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        seq: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        self.reads.batch(resource, producer, run, seq)
    }

    pub fn batches(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        seqs: &[u64],
    ) -> Result<Vec<Vec<u8>>, String> {
        self.reads.batches(resource, producer, run, seqs)
    }
}

/// Appends to a stream the Plane declared, through the Host's engine (WP-5.1).
#[derive(Clone)]
pub struct StreamProducer {
    appender: Arc<dyn StreamAppender>,
}

impl std::fmt::Debug for StreamProducer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamProducer").finish_non_exhaustive()
    }
}

impl StreamProducer {
    /// A handle over `appender`, for a test composing no Host.
    #[doc(hidden)]
    pub fn over(appender: Arc<dyn StreamAppender>) -> Self {
        Self { appender }
    }

    /// Appends `record` to the stream of `resource`; answers once it is durable.
    pub fn append(&self, resource: &Resource, record: &[u8]) -> Result<StreamReceipt, String> {
        self.appender.append(resource, record)
    }

    /// [`StreamAppender::holds_tenant`].
    pub fn holds_tenant(&self, tenant: permguard_core::identifier::Tenant) -> Result<bool, String> {
        self.appender.holds_tenant(tenant)
    }

    /// Registers how the Plane rewrites its records for another place (BUG-0115).
    pub fn carry_with(&self, rebase: Rebase) {
        self.appender.carry_with(rebase);
    }

    /// Appends the records `build` makes from the stream's next position; answers once the last
    /// is durable (WP-6.1).
    pub fn append_with(
        &self,
        resource: &Resource,
        build: BuildRecords<'_>,
    ) -> Result<StreamReceipt, String> {
        self.appender.append_with(resource, build)
    }

    /// [`StreamAppender::measure_pressure`] of the stream of `resource` (BUG-0119).
    pub fn measure_pressure(
        &self,
        resource: &Resource,
        max_bytes: u64,
        max_age_secs: u64,
    ) -> Result<PressureMeasure, String> {
        self.appender
            .measure_pressure(resource, max_bytes, max_age_secs)
    }

    /// Whether the stream of `resource` holds more unacknowledged than the bounds allow (WP-6.1).
    pub fn pressure(
        &self,
        resource: &Resource,
        max_bytes: u64,
        max_age_secs: u64,
    ) -> Result<Option<&'static str>, String> {
        self.appender.pressure(resource, max_bytes, max_age_secs)
    }

    /// The runs of `resource`'s stream, oldest first (WP-6.2a).
    pub fn runs(&self, resource: &Resource) -> Result<Vec<ProducedRun>, String> {
        self.appender.runs(resource)
    }

    /// The records of `run` from `from`, at most `limit` (WP-6.2a).
    pub fn records(
        &self,
        resource: &Resource,
        run: &[u8; 16],
        from: u64,
        limit: usize,
    ) -> Result<ConsumedPage, String> {
        self.appender.records(resource, run, from, limit)
    }

    /// Keeps this producer's `history` streams above `floor` (WP-6.2a).
    pub fn retain_above(&self, floor: Arc<dyn StreamFloor>) -> Result<(), String> {
        self.appender.retain_above(floor)
    }
}

/// Calls a task on a peer Host the Plane declared: built by task routing (WP-4.x).
#[derive(Debug)]
pub struct TaskClient {
    _unbuildable: PhantomData<()>,
}

/// Authorizes a request against Host grants: the handle of [`crate::authz::Authorization`], one
/// per Host, handed to every registered Plane (WP-2.4).
pub use crate::authz::Authorization;

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::streams::descriptor::testing::produced;
    use permguard_core::keys::Maintenance;

    /// Iteration 05, decision C9: the kinds a Plane takes part in follow from the contracts it
    /// declares, by side, and a Plane declaring no task none.
    #[test]
    fn the_kinds_a_plane_takes_part_in_follow_from_its_contracts() {
        let coordinator = super::Declaration::new("control")
            .task(
                &crate::membership::contracts::POLICY_MIRROR,
                crate::membership::record::ContractRole::Provider,
            )
            .task(
                &crate::membership::contracts::EVENTS_IMPORT,
                crate::membership::record::ContractRole::Provider,
            )
            .task(
                &crate::membership::contracts::DECISIONS_SHIP,
                crate::membership::record::ContractRole::Consumer,
            )
            .task(
                &crate::membership::contracts::EVENTS_SHIP,
                crate::membership::record::ContractRole::Consumer,
            );
        assert_eq!(
            serde_json::to_value(coordinator.memberships()).expect("serializes"),
            serde_json::json!({ "coordinator": [{
                "kind": "control",
                "tasks": ["policy.mirror", "decisions.ship", "events.ship", "events.import"]
            }] })
        );

        let member = super::Declaration::new("data")
            .task(
                &crate::membership::contracts::POLICY_MIRROR,
                crate::membership::record::ContractRole::Consumer,
            )
            .task(
                &crate::membership::contracts::DECISIONS_SHIP,
                crate::membership::record::ContractRole::Provider,
            );
        assert_eq!(
            serde_json::to_value(member.memberships()).expect("serializes"),
            serde_json::json!({ "member": [{
                "kind": "control",
                "cardinality": "unique",
                "tasks": ["policy.mirror", "decisions.ship"]
            }] })
        );

        assert!(
            super::Declaration::new("authority")
                .memberships()
                .is_empty()
        );
    }

    /// A batch has one framing: the one the Host's typed signer writes is the one an evidence
    /// model signs with, and the other artifacts keep the header their contract fixes.
    #[test]
    fn the_host_frames_a_batch_as_its_model_does() {
        use permguard_objects::jws::{DECISION_BATCH, EVENT_BATCH, Header};

        assert_eq!(framing::<DecisionBatchV1>(), DECISION_BATCH);
        assert_eq!(framing::<EventBatchV1>(), EVENT_BATCH);
        for canonical in [
            framing::<DecisionResponseV1>(),
            framing::<AccessTokenV1>(),
            framing::<StatusListTokenV1>(),
            framing::<IdentitySourcesV1>(),
        ] {
            assert_eq!(canonical.algorithm, "EdDSA");
            assert!(matches!(canonical.header, Header::Canonical(_)));
        }
    }

    /// A ring that signs with a fixed tag, so a test can tell which ring signed.
    struct TaggedRing(&'static str);

    impl KeyManager for TaggedRing {
        fn name(&self) -> &'static str {
            "tagged"
        }
        fn maintain(&self) -> permguard_core::keys::Result<Maintenance> {
            Ok(Maintenance::default())
        }
    }

    impl permguard_core::keys::Sign for TaggedRing {
        fn active_key_id(&self) -> permguard_core::keys::Result<KeyId> {
            Ok(KeyId::new(self.0))
        }

        fn sign(&self, payload: &[u8]) -> permguard_core::keys::Result<Signature> {
            let mut bytes = self.0.as_bytes().to_vec();
            bytes.extend_from_slice(payload);
            Ok(Signature::new(KeyId::new(self.0), "EdDSA", bytes))
        }
    }

    impl permguard_core::keys::PublicSet for TaggedRing {
        fn public_keys(&self) -> permguard_core::keys::Result<Vec<Jwk>> {
            Ok(vec![Jwk::okp(self.0, "Ed25519", "EdDSA", "x")])
        }
    }

    /// WP-6.6b: a signed decision response's header is the closed JCS `{alg, kid, typ}`, while a
    /// batch keeps the header bytes it was always signed with.
    #[test]
    fn a_decision_response_header_is_jcs_and_a_batch_header_keeps_its_bytes() {
        use base64::Engine as _;
        let decode = |part: &str| {
            String::from_utf8(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(part)
                    .expect("base64url"),
            )
            .expect("UTF-8")
        };
        let ring = TaggedRing("k-1");
        let response = sign_jws::<DecisionResponseV1>(b"{}", &ring).expect("signed");
        assert_eq!(
            decode(&response.protected),
            r#"{"alg":"EdDSA","kid":"k-1","typ":"permguard.decision.response.v1"}"#
        );
        assert_eq!(decode(&response.payload), "{}");
        let batch = sign_jws::<EventBatchV1>(b"{}", &ring).expect("signed");
        assert_eq!(
            decode(&batch.protected),
            format!(
                r#"{{"alg":"EdDSA","typ":"{}","kid":"k-1"}}"#,
                permguard_core::domains::protected::EVENT_BATCH
            )
        );
    }
    /// A ring whose key set reads epoch 5, or, `moving`, a later epoch at every read: a rotation
    /// landing while a head statement is signed.
    struct EpochRing {
        moving: bool,
        reads: std::sync::atomic::AtomicU64,
    }

    impl KeyManager for EpochRing {
        fn name(&self) -> &'static str {
            "epoch"
        }
        fn maintain(&self) -> permguard_core::keys::Result<Maintenance> {
            Ok(Maintenance::default())
        }
    }

    impl permguard_core::keys::Sign for EpochRing {
        fn active_key_id(&self) -> permguard_core::keys::Result<KeyId> {
            Ok(KeyId::new("control"))
        }
        fn sign(&self, _payload: &[u8]) -> permguard_core::keys::Result<Signature> {
            Ok(Signature::new(KeyId::new("control"), "EdDSA", vec![0; 64]))
        }
    }

    impl permguard_core::keys::PublicSet for EpochRing {
        fn public_keys(&self) -> permguard_core::keys::Result<Vec<Jwk>> {
            Ok(vec![Jwk::okp("control", "Ed25519", "EdDSA", "x")])
        }
        fn key_set(&self) -> permguard_core::keys::Result<permguard_core::keys::KeySetView> {
            let read = self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(permguard_core::keys::KeySetView {
                epoch: if self.moving { 5 + read } else { 5 },
                digest: [0x5a; 32],
                algorithm: "EdDSA",
            })
        }
    }

    /// WP-7.12: a mutation handle runs and recovers its own domain's operations, never
    /// another's, and refuses before anything is written.
    #[test]
    fn a_mutation_handle_applies_its_own_domain_only() {
        use crate::operations::journal::Initiator;
        use crate::operations::mutation::{Applied, Begin, Domain, Mutations, Observed};

        struct Other;
        impl Domain for Other {
            fn name(&self) -> &'static str {
                "other"
            }
            fn observe(
                &self,
                _: &permguard_host_core::ids::OperationId,
                _: Option<&str>,
            ) -> Result<Option<Observed>, String> {
                Ok(None)
            }
        }

        let root =
            std::env::temp_dir().join(format!("permguard-handle-domain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let engine = Arc::new(Mutations::open_offline(&volume, "test").expect("opens"));
        let handle = MutationHandle::new(Arc::clone(&engine), "mine");
        let applied = std::cell::Cell::new(false);
        let refused = handle.run_checked(
            Begin {
                domain: "other",
                operation: "other.change",
                action: "host.grant.issued",
                initiator: Initiator::System("test".to_owned()),
                request: None,
                target: None,
            },
            || Ok::<(), String>(()),
            |_| {
                applied.set(true);
                Ok(Applied {
                    revision: 1,
                    target: None,
                    value: (),
                })
            },
        );
        assert!(refused.is_err(), "another domain's operation is refused");
        assert!(!applied.get(), "and nothing of it was applied");
        assert!(engine.open_intents().is_empty(), "nor written");
        assert!(
            handle.recover(&Other).is_err(),
            "nor another domain recovered"
        );
    }

    /// A task context of `resource`, for the deferred handler's tests.
    fn task_context(resource: &str) -> crate::membership::task::TaskContext {
        crate::membership::task::TaskContext {
            selector: permguard_core::authz::Selector::under(
                permguard_core::authz::Resource::host(),
            ),
            membership_id: [1; 16],
            task_id: "mirror".to_owned(),
            task_type: permguard_host_core::manifest::TaskType::POLICY_MIRROR,
            version: 1,
            epoch: 1,
            resource: resource.to_owned(),
            member: HostId::from_bytes([2; 16]),
            member_plane_id: [0x5a; 16],
            request_id: "r".to_owned(),
            limits: permguard_host_core::manifest::Limits {
                max_body_bytes: 1024,
                max_concurrency: 1,
                max_rate_per_minute: 60,
                max_batch_records: 10,
                retention_seconds: 60,
            },
            channel_binding: [3; 32],
        }
    }

    struct Echo;

    impl crate::membership::task::TaskHandler for Echo {
        fn handle(
            &self,
            _context: &crate::membership::task::TaskContext,
            body: &[u8],
        ) -> Result<Vec<u8>, crate::refusal::Refusal> {
            Ok(body.to_vec())
        }
    }

    /// WP-7.12: the Host routes a task to a slot before the Plane that provides it is composed;
    /// the slot answers `not_served_yet` until that Plane fills it, once, and only a Plane that
    /// declared the task may.
    #[test]
    fn a_task_slot_is_served_once_by_the_plane_that_declared_it() {
        use crate::membership::task::TaskHandler as _;
        use permguard_host_core::manifest::TaskType;

        let slot = Arc::new(crate::membership::task::Deferred::default());
        let host = Host::builder()
            .task_slot(TaskType::POLICY_MIRROR, 1, Arc::clone(&slot))
            .build();
        let context = task_context("plane/control");
        assert_eq!(
            slot.handle(&context, b"x")
                .expect_err("nothing serves it yet")
                .code,
            permguard_core::codes::host::NOT_SERVED_YET
        );

        let stranger = host
            .register(Declaration::new("data").task(
                &crate::membership::contracts::POLICY_MIRROR,
                crate::membership::record::ContractRole::Consumer,
            ))
            .expect("registers");
        assert!(
            stranger
                .serve_task(TaskType::POLICY_MIRROR, 1, Arc::new(Echo))
                .is_err(),
            "a consumer does not serve the task"
        );
        let provider = host
            .register(Declaration::new("control").task(
                &crate::membership::contracts::POLICY_MIRROR,
                crate::membership::record::ContractRole::Provider,
            ))
            .expect("registers");
        assert_eq!(
            provider.serve_task(TaskType::POLICY_MIRROR, 1, Arc::new(Echo)),
            Ok(true)
        );
        assert_eq!(slot.handle(&context, b"x").expect("served"), b"x");
        assert!(
            provider
                .serve_task(TaskType::POLICY_MIRROR, 1, Arc::new(Echo))
                .is_err(),
            "the slot is filled once"
        );
    }

    /// BUG-0425: a Plane names the member behind a record of a task it declared on either side —
    /// the Control Plane consumes `decisions.ship` — and of no task it did not declare.
    #[test]
    fn a_plane_names_the_members_of_a_task_it_consumes() {
        use permguard_host_core::manifest::TaskType;

        struct Named;

        impl ServingMembers for Named {
            fn serving_members(
                &self,
                _resource: &permguard_core::authz::Resource,
            ) -> Vec<crate::api::members::ServingMemberView> {
                Vec::new()
            }

            fn member_named(&self, host_id: &HostId) -> Option<MemberName> {
                (*host_id == HostId::from_bytes([7; 16])).then(|| MemberName {
                    member_id: *host_id,
                    name: "edge-1".to_owned(),
                })
            }
        }

        let host = Host::builder().memberships(Arc::new(Named)).build();
        let control = host
            .register(
                Declaration::new("control")
                    .task(
                        &crate::membership::contracts::POLICY_MIRROR,
                        crate::membership::record::ContractRole::Provider,
                    )
                    .task(
                        &crate::membership::contracts::DECISIONS_SHIP,
                        crate::membership::record::ContractRole::Consumer,
                    ),
            )
            .expect("registers");
        assert_eq!(
            control
                .member_named(TaskType::DECISIONS_SHIP, &HostId::from_bytes([7; 16]))
                .map(|named| named.name),
            Some("edge-1".to_owned())
        );
        assert!(
            control
                .member_named(TaskType::DECISIONS_SHIP, &HostId::from_bytes([8; 16]))
                .is_none()
        );
        assert!(
            control
                .member_named(TaskType::EVENTS_SHIP, &HostId::from_bytes([7; 16]))
                .is_none(),
            "a task the Plane did not declare names no member"
        );
    }

    /// WP-7.2a: the member side of `policy.mirror` goes to the Plane that consumes it, and to no
    /// other: not the provider, not a Plane that declared neither side.
    #[test]
    fn the_member_side_of_policy_mirror_is_granted_to_its_consumer_only() {
        struct NoTasks;

        impl MirrorTasks for NoTasks {
            fn mirror_tasks(&self) -> Vec<MirrorTask> {
                Vec::new()
            }

            fn open_mirror<'a>(
                &'a self,
                _task: &'a MirrorTask,
            ) -> BoxFuture<'a, Result<Box<dyn MirrorSession>, MirrorRefusal>> {
                Box::pin(std::future::ready(Err(MirrorRefusal {
                    code: "unavailable".to_owned(),
                    reason: "none".to_owned(),
                })))
            }

            fn watch_mirror<'a>(
                &'a self,
                _task: &'a MirrorTask,
                _positions: Vec<(String, u64)>,
            ) -> BoxFuture<'a, Result<Box<dyn MirrorWatch>, MirrorRefusal>> {
                Box::pin(std::future::ready(Err(MirrorRefusal {
                    code: "unavailable".to_owned(),
                    reason: "none".to_owned(),
                })))
            }
        }

        let host = Host::builder().mirror_tasks(Arc::new(NoTasks)).build();
        let consumer = host
            .register(Declaration::new("data").task(
                &crate::membership::contracts::POLICY_MIRROR,
                crate::membership::record::ContractRole::Consumer,
            ))
            .expect("registers");
        assert!(consumer.mirror_tasks().is_some());
        let provider = host
            .register(Declaration::new("control").task(
                &crate::membership::contracts::POLICY_MIRROR,
                crate::membership::record::ContractRole::Provider,
            ))
            .expect("registers");
        assert!(
            provider.mirror_tasks().is_none(),
            "the provider never dials"
        );
        let bystander = host
            .register(Declaration::new("other").task(
                &crate::membership::contracts::DECISIONS_SHIP,
                crate::membership::record::ContractRole::Consumer,
            ))
            .expect("registers");
        assert!(bystander.mirror_tasks().is_none());
        let unconsumed = Host::builder()
            .build()
            .register(Declaration::new("data").task(
                &crate::membership::contracts::POLICY_MIRROR,
                crate::membership::record::ContractRole::Consumer,
            ))
            .expect("registers");
        assert!(
            unconsumed.mirror_tasks().is_none(),
            "a Host holding no memberships hands out none"
        );
    }

    /// WP-7.12: a Plane publishes the hints of the tasks it provides, and of no other; a Host
    /// without watches hands out none.
    #[test]
    fn hints_reach_the_watches_of_a_task_the_plane_provides() {
        use crate::membership::record::{Lease, WatchHint, WatchRequest};
        use permguard_host_core::manifest::{Limits, TaskType};

        let hub = Arc::new(crate::membership::watch::Hub::default());
        let host = Host::builder().watch_hub(Arc::clone(&hub)).build();
        let provider = host
            .register(Declaration::new("control").task(
                &crate::membership::contracts::POLICY_MIRROR,
                crate::membership::record::ContractRole::Provider,
            ))
            .expect("registers");
        let other = host
            .register(Declaration::new("data").task(
                &crate::membership::contracts::EVENTS_SHIP,
                crate::membership::record::ContractRole::Provider,
            ))
            .expect("registers");
        let lease = Lease {
            membership_id: [1; 16],
            task_id: "mirror".to_owned(),
            epoch: 1,
            coordinator: HostId::from_bytes([2; 16]),
            member: HostId::from_bytes([3; 16]),
            coordinator_plane_id: [6; 16],
            member_plane_id: [7; 16],
            coordinator_boot_id: [4; 16],
            member_boot_id: [5; 16],
            selector: permguard_core::authz::Selector::parse("plane/control/*")
                .expect("a selector"),
            resource: "plane/control/tenant/platform/profile/native/zone/z".to_owned(),
            limits: Limits {
                max_body_bytes: 1024,
                max_concurrency: 1,
                max_rate_per_minute: 60,
                max_batch_records: 10,
                retention_seconds: 60,
            },
            issued_at: 0,
            expires_at: 60,
            channel_binding: [6; 32],
            binding_digest: None,
        };
        let queue = hub
            .subscribe(
                TaskType::POLICY_MIRROR,
                &lease,
                &WatchRequest {
                    positions: Vec::new(),
                },
            )
            .expect("subscribes");
        let resource = permguard_core::authz::Resource::parse(
            "plane/control/tenant/platform/profile/native/zone/z/ledger/l",
        )
        .expect("a resource");
        let hint = |counter| WatchHint {
            key: "z/l/main".to_owned(),
            head: "sha256:00".to_owned(),
            counter,
        };
        other
            .hints()
            .expect("hints")
            .publish(TaskType::POLICY_MIRROR, &resource, &hint(1));
        assert_eq!(
            queue.take(),
            Some(Vec::new()),
            "another Plane's task reaches no one"
        );
        let hints = provider.hints().expect("hints");
        hints.publish(TaskType::POLICY_MIRROR, &resource, &hint(1));
        hints.publish(TaskType::POLICY_MIRROR, &resource, &hint(3));
        hints.publish(TaskType::POLICY_MIRROR, &resource, &hint(2));
        assert_eq!(
            queue.take(),
            Some(vec![hint(3)]),
            "coalesced, the newest counter wins"
        );

        assert!(
            Host::builder()
                .build()
                .register(Declaration::new("control").task(
                    &crate::membership::contracts::POLICY_MIRROR,
                    crate::membership::record::ContractRole::Provider
                ))
                .expect("registers")
                .hints()
                .is_none()
        );
    }

    /// WP-7.1: a head statement binds the epoch and set of the ring it is signed under, and a
    /// ring whose set moves while it signs is refused rather than named wrongly.
    #[test]
    fn a_head_statement_binds_the_ring_and_refuses_one_that_moves_while_signing() {
        let statement = permguard_objects::statement::HeadStatement {
            zone: "zone".into(),
            ledger: "ledger".into(),
            r#ref: "main".into(),
            digest: permguard_objects::digest::Digest::compute(b"head"),
            counter: 1,
            signed_at: 1_800_000_000,
            authority_host_id: HostId::from_bytes([1; 16]),
            ref_digest: permguard_objects::digest::Digest::compute(b"state"),
            ring_epoch: 0,
            key_set_digest: permguard_objects::digest::Digest::from_raw([0; 32]),
        };
        let signer = |moving| {
            Host::builder()
                .ring(
                    CONTROL_ATTEST,
                    Arc::new(EpochRing {
                        moving,
                        reads: std::sync::atomic::AtomicU64::new(0),
                    }),
                )
                .build()
                .register(
                    Declaration::new("control")
                        .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
                        .signs::<HeadStatementV1>(),
                )
                .expect("registers")
                .signer::<HeadStatementV1>()
                .expect("declared")
                .expect("composed")
        };

        let signed = signer(false).sign(&statement).expect("a steady ring signs");
        let bound = permguard_objects::statement::SignedHead::decode(&signed)
            .expect("decodes")
            .statement_unverified()
            .expect("a statement");
        assert_eq!(bound.ring_epoch, 5);
        assert_eq!(*bound.key_set_digest.raw(), [0x5a; 32]);

        assert!(
            signer(true).sign(&statement).is_err(),
            "a ring that moved mid-signature is refused"
        );
    }

    /// A payload of `T` whose signed form is the raw signature over its bytes, for the tests.
    struct Probe<T>(&'static [u8], PhantomData<T>);

    impl<T> Probe<T> {
        fn new(bytes: &'static [u8]) -> Self {
            Self(bytes, PhantomData)
        }
    }

    impl<T> sealed::Sealed for Probe<T> {}

    impl<T: Artifact> Payload for Probe<T> {
        type Artifact = T;
        type Signed = Signature;

        fn sign_with(&self, keys: &dyn SigningRing) -> permguard_core::keys::Result<Signature> {
            keys.sign(self.0)
        }
    }

    /// WP-3.2: a Plane's signer signs payloads only. Resolved by autoref: the method of the
    /// `Sign` probe wins only where the type implements `Sign`.
    #[test]
    fn a_plane_signer_has_no_signature_over_bytes() {
        struct Probe<T>(PhantomData<T>);
        trait ViaSign {
            fn signs_bytes(&self) -> bool {
                true
            }
        }
        impl<T: permguard_core::keys::Sign> ViaSign for Probe<T> {}
        trait Otherwise {
            fn signs_bytes(&self) -> bool {
                false
            }
        }
        impl<T> Otherwise for &Probe<T> {}

        assert!(!(&Probe::<Signer<HeadStatementV1>>(PhantomData)).signs_bytes());
        assert!(!(&Probe::<Signer<DecisionBatchV1>>(PhantomData)).signs_bytes());
        assert!(!(&Probe::<Signer<EventBatchV1>>(PhantomData)).signs_bytes());
        // The probe tells: a ring does sign bytes.
        assert!(Probe::<TaggedRing>(PhantomData).signs_bytes());
    }

    struct Discard;

    impl permguard_core::AuditSink for Discard {
        fn name(&self) -> &'static str {
            "discard"
        }
        fn record<'a>(
            &'a self,
            _: &'a permguard_core::AuditEvent<'a>,
            _: Option<&'a dyn permguard_core::pseudonym::Pseudonymizer>,
        ) -> permguard_core::BoxFuture<'a, Result<(), AuditError>> {
            permguard_core::ready(Ok(()))
        }
    }

    struct CatalogActions;
    impl AuditSchema for CatalogActions {
        const NAME: &'static str = "catalog.v1";
        const ACTIONS: &'static [&'static str] = &["zone.created", "zone.deleted"];
    }

    /// A space of the Plane attested as `identifier`, its plane id all `byte`.
    fn space_of(byte: u8, identifier: &str) -> crate::spaces::Space {
        crate::spaces::Space::new(
            permguard_host_core::ids::PlaneId::from_bytes([byte; 16]),
            permguard_core::identifier::PermguardId::parse(identifier).expect("an identifier"),
        )
        .expect("a Plane's space")
    }

    /// `req1-iam-community.md` Host Space Capabilities (Membership sides), Host (one Host may run
    /// Data Planes of different clusters): two Data Planes and two Control Planes of one Host are
    /// each given their own side's handles, a Data Plane the mirror tasks and the zone keys of its
    /// own memberships, a Control Plane the slots its own side's sessions route to, and none the
    /// Host's or another space's.
    #[test]
    fn sec_018_each_space_is_given_its_own_side_of_its_memberships() {
        use permguard_host_core::manifest::TaskType;

        struct Tasks;

        impl MirrorTasks for Tasks {
            fn mirror_tasks(&self) -> Vec<MirrorTask> {
                Vec::new()
            }

            fn open_mirror<'a>(
                &'a self,
                _task: &'a MirrorTask,
            ) -> BoxFuture<'a, Result<Box<dyn MirrorSession>, MirrorRefusal>> {
                Box::pin(std::future::ready(Err(MirrorRefusal {
                    code: "unavailable".to_owned(),
                    reason: "none".to_owned(),
                })))
            }

            fn watch_mirror<'a>(
                &'a self,
                _task: &'a MirrorTask,
                _positions: Vec<(String, u64)>,
            ) -> BoxFuture<'a, Result<Box<dyn MirrorWatch>, MirrorRefusal>> {
                Box::pin(std::future::ready(Err(MirrorRefusal {
                    code: "unavailable".to_owned(),
                    reason: "none".to_owned(),
                })))
            }
        }

        let same = |held: &Arc<dyn MirrorTasks>, own: &Arc<dyn MirrorTasks>| {
            std::ptr::addr_eq(Arc::as_ptr(held), Arc::as_ptr(own))
        };
        let (billing_dp, payments_dp) = (
            space_of(
                1,
                "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
            ),
            space_of(
                2,
                "permguard://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01",
            ),
        );
        let (billing, payments) = (
            space_of(
                3,
                "permguard://acme.com/global/eu-west-1/platform/control-plane/billing",
            ),
            space_of(
                4,
                "permguard://acme.com/global/eu-west-1/platform/control-plane/payments",
            ),
        );
        let key = |kind: &str, space: &crate::spaces::Space| {
            crate::spaces::qualified(kind, space.plane_id())
        };
        let tasks: [Arc<dyn MirrorTasks>; 3] = [Arc::new(Tasks), Arc::new(Tasks), Arc::new(Tasks)];
        let slot = || SpaceMembers {
            task_slots: [(
                (TaskType::POLICY_MIRROR, 1),
                Arc::new(crate::membership::task::Deferred::default()),
            )]
            .into_iter()
            .collect(),
            ..SpaceMembers::default()
        };
        let host = Host::builder()
            // The Host's own handles, which no space of a kind it runs several of is given.
            .mirror_tasks(Arc::clone(&tasks[2]))
            .space(key("data", &billing_dp), billing_dp.clone())
            .space(key("data", &payments_dp), payments_dp.clone())
            .space(key("control", &billing), billing.clone())
            .space(key("control", &payments), payments.clone())
            .space_members(
                billing_dp.plane_id(),
                SpaceMembers {
                    mirror_tasks: Some(Arc::clone(&tasks[0])),
                    ..SpaceMembers::default()
                },
            )
            .space_members(
                payments_dp.plane_id(),
                SpaceMembers {
                    mirror_tasks: Some(Arc::clone(&tasks[1])),
                    ..SpaceMembers::default()
                },
            )
            .space_members(billing.plane_id(), slot())
            .space_members(payments.plane_id(), slot())
            .build();

        let data = || {
            Declaration::new("data").task(
                &crate::membership::contracts::POLICY_MIRROR,
                crate::membership::record::ContractRole::Consumer,
            )
        };
        let first = host
            .register_in(key("data", &billing_dp), data())
            .expect("billing's Data Plane");
        let second = host
            .register_in(key("data", &payments_dp), data())
            .expect("payments' Data Plane");
        let (first, second) = (
            first.mirror_tasks().expect("billing's side"),
            second.mirror_tasks().expect("payments' side"),
        );
        assert!(
            same(&first, &tasks[0]),
            "billing mirrors through its own side"
        );
        assert!(
            same(&second, &tasks[1]),
            "payments mirrors through its own side"
        );
        assert!(!same(&first, &tasks[2]) && !same(&second, &tasks[2]));

        // Each Control Plane fills its own space's slot, once; the other's stays its own.
        let control = || {
            Declaration::new("control").task(
                &crate::membership::contracts::POLICY_MIRROR,
                crate::membership::record::ContractRole::Provider,
            )
        };
        let billing = host
            .register_in(key("control", &billing), control())
            .expect("billing's Control Plane");
        let payments = host
            .register_in(key("control", &payments), control())
            .expect("payments' Control Plane");
        assert_eq!(
            billing.serve_task(TaskType::POLICY_MIRROR, 1, Arc::new(Echo)),
            Ok(true)
        );
        assert!(
            billing
                .serve_task(TaskType::POLICY_MIRROR, 1, Arc::new(Echo))
                .is_err(),
            "billing's slot is filled once"
        );
        assert_eq!(
            payments.serve_task(TaskType::POLICY_MIRROR, 1, Arc::new(Echo)),
            Ok(true),
            "payments' slot is its own"
        );
    }

    /// `req1-iam-community.md` Tenants (a fence checked against the resource each call names) and
    /// Revocation (Host compromised), with Host Space Capabilities (Membership sides): two Control
    /// Planes of one Host each hold the memberships their space coordinates to their own fences and
    /// hand the revoked Hosts to their own coordinator. A gate claimed and not filled serves
    /// nothing; a Data Plane is given neither.
    #[test]
    fn sec_018_each_control_plane_holds_its_side_to_its_own_fences_and_revoked_hosts() {
        use permguard_core::identifier::Tenant;

        struct Fenced(FenceState);

        impl TenantFences for Fenced {
            fn state(&self, _tenant: Tenant) -> Result<FenceState, String> {
                Ok(self.0)
            }
        }

        struct Coordinator(std::sync::atomic::AtomicUsize);

        impl RevokedHosts for Coordinator {
            fn revoked(&self, hosts: &std::collections::BTreeSet<HostId>) -> HostsRevoked {
                self.0
                    .fetch_add(hosts.len(), std::sync::atomic::Ordering::SeqCst);
                HostsRevoked {
                    hosts: hosts.len(),
                    memberships: 0,
                }
            }

            fn degraded(&self) -> bool {
                false
            }
        }

        let (billing, payments, billing_dp) = (
            space_of(
                3,
                "permguard://acme.com/global/eu-west-1/platform/control-plane/billing",
            ),
            space_of(
                4,
                "permguard://acme.com/global/eu-west-1/platform/control-plane/payments",
            ),
            space_of(
                1,
                "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
            ),
        );
        let key = |kind: &str, space: &crate::spaces::Space| {
            crate::spaces::qualified(kind, space.plane_id())
        };
        let side = || SpaceMembers {
            tenant_fences: Some(Arc::new(FenceGate::default())),
            revoked_hosts: Some(Arc::new(RevocationSlot::default())),
            ..SpaceMembers::default()
        };
        let (billing_side, payments_side) = (side(), side());
        let (billing_gate, payments_gate) = (
            billing_side.tenant_fences.clone().expect("a gate"),
            payments_side.tenant_fences.clone().expect("a gate"),
        );
        let billing_slot = billing_side.revoked_hosts.clone().expect("a slot");
        let host = Host::builder()
            .space(key("control", &billing), billing.clone())
            .space(key("control", &payments), payments.clone())
            .space(key("data", &billing_dp), billing_dp.clone())
            .space_members(billing.plane_id(), billing_side)
            .space_members(payments.plane_id(), payments_side)
            .build();

        let control = || {
            Declaration::new("control")
                .fences_tenants()
                .learns_revoked_hosts()
        };
        let billing = host
            .register_in(key("control", &billing), control())
            .expect("billing's Control Plane");
        let payments = host
            .register_in(key("control", &payments), control())
            .expect("payments' Control Plane");
        // Claimed at registration, not filled yet: nothing naming a tenant is served unchecked.
        assert_eq!(
            billing_gate
                .serves(Tenant::Platform, "approval")
                .expect_err("claimed, not filled")
                .code,
            permguard_core::codes::common::UNAVAILABLE
        );
        assert_eq!(
            billing.serve_fences(Arc::new(Fenced(FenceState::Suspended))),
            Ok(true)
        );
        assert_eq!(
            payments.serve_fences(Arc::new(Fenced(FenceState::Open))),
            Ok(true),
            "payments' gate is its own, filled once"
        );
        assert_eq!(
            billing_gate
                .serves(Tenant::Platform, "approval")
                .expect_err("billing's fence")
                .code,
            permguard_core::codes::iam::TENANT_FENCED
        );
        assert!(payments_gate.serves(Tenant::Platform, "approval").is_ok());

        // Each hands the revoked Hosts to its own coordinator.
        let coordinator = Arc::new(Coordinator(std::sync::atomic::AtomicUsize::new(0)));
        billing_slot
            .fill(Arc::clone(&coordinator) as Arc<dyn RevokedHosts>)
            .expect("filled");
        let revoked = std::collections::BTreeSet::from([HostId::from_bytes([9; 16])]);
        assert_eq!(
            billing
                .revoked_hosts()
                .expect("billing's slot")
                .revoked(&revoked)
                .hosts,
            1
        );
        assert_eq!(
            payments
                .revoked_hosts()
                .expect("payments' slot")
                .revoked(&revoked),
            HostsRevoked::default(),
            "payments' coordinator is not billing's"
        );
        assert_eq!(coordinator.0.load(std::sync::atomic::Ordering::SeqCst), 1);

        // A Data Plane keeps no fences and learns no revoked Host.
        let data = host
            .register_in(key("data", &billing_dp), Declaration::new("data"))
            .expect("billing's Data Plane");
        assert!(data.revoked_hosts().is_none());
        assert_eq!(
            data.serve_fences(Arc::new(Fenced(FenceState::Open))),
            Ok(false)
        );
    }

    /// Host Space Capabilities, Today and target (`req1-iam-community.md`): several Planes of one
    /// kind register on one Host, each under its own key and in its own space, told apart by their
    /// plane id; the "registered twice" refusal holds only for one key twice, a kind that runs in
    /// no space, and an identifier another space holds; another kind still never claims what this
    /// one does. Each Plane's handles act in its own space: its mutation domain is journalled
    /// under the domain's name in its space.
    #[test]
    fn sec_018_several_planes_of_one_kind_register_each_in_its_space() {
        const BILLING: &str =
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
        const PAYMENTS: &str =
            "permguard://acme.com/global/eu-west-1/platform/control-plane/payments";
        let (billing, payments) = (space_of(1, BILLING), space_of(2, PAYMENTS));
        let billing_key = crate::spaces::qualified("control", billing.plane_id());
        let payments_key = crate::spaces::qualified("control", payments.plane_id());
        let host = Host::builder()
            .ring(CONTROL_ATTEST, Arc::new(TaggedRing("control")))
            .space(billing_key, billing.clone())
            .space(payments_key, payments.clone())
            .space("again", space_of(3, BILLING))
            .build();
        let declared = || {
            Declaration::new("control")
                .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
                .signs::<HeadStatementV1>()
                .audits::<CatalogActions>()
                .mutates("catalog")
                .owns_scope_schema("zone")
        };

        let first = host
            .register_in(billing_key, declared())
            .expect("the first Control Plane");
        let second = host
            .register_in(payments_key, declared())
            .expect("a second Control Plane, in its own space");
        assert_eq!(first.space(), Some(&billing));
        assert_eq!(second.space(), Some(&payments));
        assert_ne!(
            billing_key, payments_key,
            "each under a key of its own space"
        );
        assert_eq!(
            crate::spaces::qualified_space(billing_key),
            Some(billing.plane_id()),
            "the key names its space"
        );

        let refused = host
            .register_in(billing_key, declared())
            .expect_err("one key twice");
        assert!(matches!(refused, CompositionError::AlreadyRegistered(_)));
        let refused = host
            .register_in("again", declared())
            .expect_err("a second space of one identifier");
        assert!(
            matches!(&refused, CompositionError::SpaceTaken { identifier, .. } if identifier == BILLING),
            "{refused}"
        );
        let refused = host
            .register(declared())
            .expect_err("a Plane of the kind in no space");
        assert!(matches!(refused, CompositionError::AlreadyRegistered(_)));
        let refused = host
            .register(Declaration::new("data").owns_scope_schema("zone"))
            .expect_err("another kind claims what this one does");
        assert!(
            matches!(
                &refused,
                CompositionError::Collision {
                    what: "scope schema",
                    ..
                }
            ),
            "{refused}"
        );

        // A kind that runs in no space takes no second Plane.
        let unspaced = self::host();
        unspaced.register(declared()).expect("one Plane, no space");
        let refused = unspaced
            .register_in("control/other", declared())
            .expect_err("a second Plane of a kind in no space");
        assert!(matches!(refused, CompositionError::AlreadyRegistered(_)));
    }

    /// What an engine was asked to journal and recover, by domain name.
    #[derive(Default)]
    struct Journaled(std::sync::Mutex<Vec<String>>);

    impl crate::operations::mutation::Engine for Journaled {
        fn run_bytes(
            &self,
            begin: crate::operations::mutation::Begin,
            _check: &mut dyn FnMut() -> bool,
            _apply: &mut dyn FnMut(
                &crate::operations::mutation::Applying<'_>,
            ) -> Result<
                crate::operations::mutation::AppliedBytes,
                crate::operations::mutation::Declined,
            >,
        ) -> Result<crate::operations::mutation::Ended, crate::operations::mutation::Stopped>
        {
            self.0.lock().expect("held").push(begin.domain.to_owned());
            Err(crate::operations::mutation::Stopped::Refused)
        }

        fn replayed_bytes(
            &self,
            _begin: &crate::operations::mutation::Begin,
        ) -> Result<Option<crate::operations::mutation::Ended>, crate::operations::mutation::Stopped>
        {
            Ok(None)
        }

        fn recover(
            &self,
            domain: &dyn crate::operations::mutation::Domain,
        ) -> Result<crate::operations::mutation::Recovered, String> {
            self.0.lock().expect("held").push(domain.name().to_owned());
            Ok(crate::operations::mutation::Recovered::default())
        }

        fn subsystem(&self, name: &str) -> crate::operations::mutation::Subsystem {
            let _ = name;
            crate::operations::mutation::Subsystem::default()
        }

        fn project(&self, _event: &permguard_core::AuditEvent<'_>) -> Result<(), String> {
            Ok(())
        }
    }

    /// A domain that shows nothing applied.
    struct Catalog;

    impl crate::operations::mutation::Domain for Catalog {
        fn name(&self) -> &'static str {
            "catalog"
        }

        fn observe(
            &self,
            _operation_id: &permguard_host_core::ids::OperationId,
            _target: Option<&str>,
        ) -> Result<Option<crate::operations::mutation::Observed>, String> {
            Ok(None)
        }
    }

    /// Host Space Capabilities, Mutations and jobs: the Planes of one kind declare one mutation
    /// domain, and each runs and recovers it in its own space, under the domain's name there, so
    /// neither ever recovers an operation the other left open; a Plane in no space keeps the name.
    #[test]
    fn sec_018_each_plane_of_a_kind_journals_its_domain_in_its_space() {
        const BILLING: &str =
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
        const PAYMENTS: &str =
            "permguard://acme.com/global/eu-west-1/platform/control-plane/payments";
        let (billing, payments) = (space_of(1, BILLING), space_of(2, PAYMENTS));
        let engine = Arc::new(Journaled::default());
        let host = Host::builder()
            .mutations(Arc::clone(&engine) as Arc<dyn crate::operations::mutation::Engine>)
            .space("control/billing", billing.clone())
            .space("control/payments", payments.clone())
            .build();
        for key in ["control/billing", "control/payments"] {
            let handle = host
                .register_in(key, Declaration::new("control").mutates("catalog"))
                .expect("registers")
                .mutations("catalog")
                .expect("declared")
                .expect("composed");
            handle.recover(&Catalog).expect("recovers");
            let _ = handle.run_checked::<(), String>(
                crate::operations::mutation::Begin {
                    domain: "catalog",
                    operation: "catalog.zone.create",
                    action: "catalog.zone.created",
                    initiator: crate::operations::journal::Initiator::System("test".to_owned()),
                    request: None,
                    target: None,
                },
                || Ok(()),
                |_| unreachable!("the engine refuses before applying"),
            );
        }
        let in_space = |space: &crate::spaces::Space| {
            crate::spaces::qualified("catalog", space.plane_id()).to_owned()
        };
        assert_eq!(
            *engine.0.lock().expect("held"),
            vec![
                in_space(&billing),
                in_space(&billing),
                in_space(&payments),
                in_space(&payments),
            ]
        );

        let unspaced = Arc::new(Journaled::default());
        Host::builder()
            .mutations(Arc::clone(&unspaced) as Arc<dyn crate::operations::mutation::Engine>)
            .build()
            .register(Declaration::new("control").mutates("catalog"))
            .expect("registers")
            .mutations("catalog")
            .expect("declared")
            .expect("composed")
            .recover(&Catalog)
            .expect("recovers");
        assert_eq!(
            *unspaced.0.lock().expect("held"),
            vec!["catalog".to_owned()]
        );
    }

    fn host() -> Host {
        Host::builder()
            .ring(CONTROL_ATTEST, Arc::new(TaggedRing("control")))
            .ring(DATA_ATTEST, Arc::new(TaggedRing("data")))
            .ring(HOST_OPERATIONS, Arc::new(TaggedRing("operations")))
            .build()
    }

    /// WP-3.2: the Host writes a batch's protected header and signing input; the Plane supplies
    /// the payload only, and a ring signing with another algorithm is refused.
    #[test]
    fn the_host_frames_a_batch_and_the_plane_supplies_its_payload() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

        let registration = host()
            .register(
                Declaration::new("data")
                    .keeps_ring(DATA_ATTEST, RingCustody::Default)
                    .signs::<DecisionBatchV1>()
                    .signs::<EventBatchV1>(),
            )
            .expect("registers");
        let events = registration
            .signer::<EventBatchV1>()
            .expect("declared")
            .expect("composed");
        let decisions = registration
            .signer::<DecisionBatchV1>()
            .expect("declared")
            .expect("composed");

        let event = events
            .sign(&Jws::<EventBatchV1>::new(b"{}"))
            .expect("signs");
        assert_eq!(
            B64.decode(&event.protected).expect("base64url"),
            br#"{"alg":"EdDSA","typ":"permguard.event.batch.v1","kid":"data"}"#
        );
        assert_eq!(event.payload, B64.encode(b"{}"));
        assert_eq!(
            B64.decode(&event.signature).expect("base64url"),
            format!("data{}.{}", event.protected, event.payload).into_bytes()
        );
        let decision = decisions
            .sign(&Jws::<DecisionBatchV1>::new(b"{}"))
            .expect("signs");
        assert_eq!(
            B64.decode(&decision.protected).expect("base64url"),
            br#"{"alg":"EdDSA","kid":"data"}"#
        );

        struct Es256;
        impl permguard_core::keys::Sign for Es256 {
            fn active_key_id(&self) -> permguard_core::keys::Result<KeyId> {
                Ok(KeyId::new("p256"))
            }
            fn sign(&self, payload: &[u8]) -> permguard_core::keys::Result<Signature> {
                Ok(Signature::new(
                    KeyId::new("p256"),
                    "ES256",
                    payload.to_vec(),
                ))
            }
        }
        assert!(matches!(
            sign_jws::<DecisionBatchV1>(b"{}", &Es256),
            Err(JwsError::Algorithm(found)) if found == "ES256"
        ));
    }

    /// WP-7.10: a Plane signs under `host.operations` only the export manifest, whose payload the
    /// Host writes; any other artifact on that ring is refused at registration.
    #[test]
    fn a_plane_signs_under_host_operations_only_an_export_manifest() {
        struct Sealer;
        impl Artifact for Sealer {
            const TYPE: &'static str = "test.operations.sealer";
            const RING: RingId = HOST_OPERATIONS;
            const TIME_SENSITIVE: bool = false;
        }
        let refused = host()
            .register(Declaration::new("control").signs::<Sealer>())
            .expect_err("another artifact on host.operations");
        assert!(
            matches!(&refused, CompositionError::Reserved { artifact, .. } if artifact == Sealer::TYPE),
            "{refused}"
        );

        let registration = host()
            .register(Declaration::new("control").signs::<LedgerExportV1>())
            .expect("registers");
        // The capability, never the ring: what it signs is the Host's payload (signed for real in
        // `api::backups::tests::an_export_manifest_verifies_from_the_sources_bundle_and_pin`).
        assert!(
            registration
                .signer::<LedgerExportV1>()
                .expect("declared")
                .is_some()
        );
    }

    #[test]
    fn a_plane_signs_what_it_declared_with_the_ring_the_artifact_names() {
        let host = host();
        let data = host
            .register(
                Declaration::new("data")
                    .keeps_ring(DATA_ATTEST, RingCustody::Default)
                    .signs::<DecisionBatchV1>()
                    .signs::<EventBatchV1>(),
            )
            .expect("registers");
        let signer = data
            .signer::<DecisionBatchV1>()
            .expect("declared")
            .expect("the ring is composed");
        assert!(
            signer
                .sign(&Probe::<DecisionBatchV1>::new(b"x"))
                .expect("signs")
                .bytes()
                .starts_with(b"data")
        );
        let refused = data.signer::<HeadStatementV1>().expect_err("not declared");
        assert!(
            matches!(refused, CompositionError::Undeclared { .. }),
            "{refused}"
        );
        let refused = data.public_keys(CONTROL_ATTEST).expect_err("not declared");
        assert!(
            matches!(refused, CompositionError::Undeclared { .. }),
            "{refused}"
        );
    }

    /// WP-2.12: a backward jump beyond the bound stops the time-sensitive signatures — a head
    /// statement's `signed_at` — and leaves evidence signing, which orders by sequence.
    #[test]
    fn a_clock_anomaly_stops_time_sensitive_signatures_and_leaves_evidence_signing() {
        use crate::time::{ManualClock, ManualMonotonic, TimeGuard};

        let wall = Arc::new(ManualClock::at(1_800_000_000));
        let time = Arc::new(TimeGuard::new(
            wall.clone(),
            Arc::new(ManualMonotonic::default()),
            std::time::Duration::from_secs(30),
        ));
        let host = Host::builder()
            .ring(CONTROL_ATTEST, Arc::new(TaggedRing("control")))
            .ring(DATA_ATTEST, Arc::new(TaggedRing("data")))
            .time(time)
            .build();
        let control = host
            .register(
                Declaration::new("control")
                    .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
                    .signs::<HeadStatementV1>(),
            )
            .expect("registers");
        let data = host
            .register(
                Declaration::new("data")
                    .keeps_ring(DATA_ATTEST, RingCustody::Default)
                    .signs::<DecisionBatchV1>(),
            )
            .expect("registers");
        let heads = control
            .signer::<HeadStatementV1>()
            .expect("declared")
            .expect("composed");
        let batches = data
            .signer::<DecisionBatchV1>()
            .expect("declared")
            .expect("composed");
        let head = Probe::<HeadStatementV1>::new(b"head");
        let batch = Probe::<DecisionBatchV1>::new(b"batch");
        heads.sign(&head).expect("a sound clock signs");

        wall.jump(-31);
        let refused = heads.sign(&head).expect_err("in anomaly");
        assert!(
            matches!(refused, permguard_core::KeyError::ClockAnomaly { .. }),
            "{refused}"
        );
        assert!(refused.is_retryable());
        batches.sign(&batch).expect("evidence keeps signing");

        wall.jump(31);
        heads.sign(&head).expect("the wall clock caught up");
    }

    /// WP-6.6b: a signed decision response carries the times a verifier judges it by, so a clock
    /// in anomaly stops it, and `ready` says so before anything is signed.
    #[test]
    fn a_clock_anomaly_stops_a_signed_decision_response() {
        use crate::time::{ManualClock, ManualMonotonic, TimeGuard};

        let wall = Arc::new(ManualClock::at(1_800_000_000));
        let time = Arc::new(TimeGuard::new(
            wall.clone(),
            Arc::new(ManualMonotonic::default()),
            std::time::Duration::from_secs(30),
        ));
        let host = Host::builder()
            .ring(DATA_ATTEST, Arc::new(TaggedRing("data")))
            .time(time)
            .build();
        let data = host
            .register(
                Declaration::new("data")
                    .keeps_ring(DATA_ATTEST, RingCustody::Default)
                    .signs::<DecisionResponseV1>(),
            )
            .expect("registers");
        let responses = data
            .signer::<DecisionResponseV1>()
            .expect("declared")
            .expect("composed");
        let payload = Jws::<DecisionResponseV1>::new(b"{}");
        responses.ready().expect("a sound clock");
        responses.sign(&payload).expect("signs");

        wall.jump(-31);
        assert!(matches!(
            responses.ready().expect_err("in anomaly"),
            permguard_core::KeyError::ClockAnomaly { .. }
        ));
        assert!(matches!(
            responses.sign(&payload).expect_err("in anomaly"),
            permguard_core::KeyError::ClockAnomaly { .. }
        ));
    }

    #[test]
    fn colliding_declarations_fail_registration() {
        let host = host();
        // The one ring two Planes may name is the Host's, for the artifact the Host writes.
        host.register(Declaration::new("control").signs::<LedgerExportV1>())
            .expect("first");
        let refused = host
            .register(Declaration::new("other").signs::<LedgerExportV1>())
            .expect_err("collides");
        assert!(
            matches!(
                &refused,
                CompositionError::Collision {
                    what: "artifact type",
                    ..
                }
            ),
            "{refused}"
        );
        let host = self::host();
        host.register(
            Declaration::new("control")
                .stream(produced("permguard.decisions"))
                .task(
                    &crate::membership::contracts::POLICY_MIRROR,
                    crate::membership::record::ContractRole::Provider,
                )
                .owns_scope_schema("zone")
                .audits::<CatalogActions>(),
        )
        .expect("first");
        for (second, what) in [
            (
                Declaration::new("data").stream(produced("permguard.decisions")),
                "stream descriptor",
            ),
            (
                Declaration::new("data").task(
                    &crate::membership::contracts::testing::POLICY_MIRROR_2,
                    crate::membership::record::ContractRole::Provider,
                ),
                "task contract",
            ),
            (
                Declaration::new("data").owns_scope_schema("zone"),
                "scope schema",
            ),
            (
                Declaration::new("data").audits::<CatalogActions>(),
                "audit schema",
            ),
        ] {
            let refused = host.register(second).expect_err("collides");
            assert!(
                matches!(&refused, CompositionError::Collision { what: found, .. } if *found == what),
                "{refused}"
            );
        }
        let refused = host
            .register(Declaration::new("control"))
            .expect_err("twice");
        assert!(matches!(refused, CompositionError::AlreadyRegistered(_)));
        let refused = self::host()
            .register(
                Declaration::new("data")
                    .stream(produced("s"))
                    .stream(produced("s")),
            )
            .expect_err("a Plane colliding with itself");
        assert!(
            matches!(refused, CompositionError::Collision { .. }),
            "{refused}"
        );
    }

    #[tokio::test]
    async fn an_audit_handle_records_only_its_schemas_actions() {
        let recorder = AuditRecorder::new(Arc::new(Discard));
        let host = Host::builder().audit(recorder).build();
        let control = host
            .register(Declaration::new("control").audits::<CatalogActions>())
            .expect("registers");
        let audit = control
            .audit::<CatalogActions>()
            .expect("declared")
            .expect("composed");
        audit
            .record("zone.created", Subject::System("catalog"))
            .await
            .expect("declared action");
        let refused = audit
            .record("key.exported", Subject::System("catalog"))
            .await
            .expect_err("not in the schema");
        assert!(
            matches!(refused, AuditRefusal::Undeclared { .. }),
            "{refused}"
        );
    }

    /// A Plane narrows its records below the root the Host assigns it, through its handle, and the
    /// engine writes them in the narrowed resource's own trail (WP-3.5).
    #[tokio::test]
    async fn a_plane_narrows_its_resource_through_its_handle() {
        use crate::audit::{Class, Engine, HostAuditSink, Stamp, trail};
        use crate::time::{ManualClock, ManualMonotonic, TimeGuard};
        use permguard_core::assurance::AssuranceProfile;

        let root = std::env::temp_dir().join(format!(
            "permguard-host-composition-narrow-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            AssuranceProfile::Development,
        )
        .expect("claimed");
        let time = Arc::new(TimeGuard::new(
            Arc::new(ManualClock::at(1_800_000_000)),
            Arc::new(ManualMonotonic::default()),
            std::time::Duration::from_secs(30),
        ));
        let stamp = Stamp {
            host_id: HostId::from_bytes([1; 16]),
            boot_id: [2; 16],
            build: "9.9.9".to_owned(),
            config_revision: permguard_objects::digest::Digest::compute(b"settings"),
        };
        let engine = Arc::new(Engine::open(&volume, stamp, time, None).expect("opens"));
        let sink = Arc::new(HostAuditSink::new(Arc::clone(&engine), None));
        let host = Host::builder().audit(AuditRecorder::new(sink)).build();
        let audit = host
            .register(Declaration::new("control").audits::<CatalogActions>())
            .expect("registers")
            .audit::<CatalogActions>()
            .expect("declared")
            .expect("composed");
        audit
            .record_event(
                &AuditEvent::new("zone.created", Subject::System("catalog"))
                    .in_resource("plane/control/tenant/platform/profile/native/zone/z1"),
            )
            .await
            .expect("narrowed below the Plane's root");
        let narrowed = engine
            .trail_dir(
                Class::Security,
                "plane/control/tenant/platform/profile/native/zone/z1",
            )
            .expect("its own trail");
        assert_eq!(trail::verify(&narrowed).expect("verifies"), 1);
        let refused = audit
            .record_event(
                &AuditEvent::new("zone.created", Subject::System("catalog")).in_resource("host"),
            )
            .await
            .expect_err("not below the Plane's root");
        assert!(refused.to_string().contains("not below it"), "{refused}");
        let refused = audit
            .record_event(&AuditEvent::new("key.exported", Subject::System("catalog")))
            .await
            .expect_err("not in the schema");
        assert!(
            matches!(refused, AuditRefusal::Undeclared { .. }),
            "{refused}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// Each side of a task type is one Plane's (WP-4.4): the provider of `policy.mirror` and its
    /// consumer may be two Planes, a second provider may not, and a Plane declaring two versions
    /// of its side claims it once.
    #[test]
    fn a_task_contract_is_declared_by_one_plane_alone() {
        use crate::membership::record::ContractRole;
        use permguard_host_core::manifest::TaskType;

        let host = self::host();
        let control = Declaration::new("control")
            .task(
                &crate::membership::contracts::POLICY_MIRROR,
                crate::membership::record::ContractRole::Provider,
            )
            .task(
                &crate::membership::contracts::testing::POLICY_MIRROR_2,
                ContractRole::Provider,
            )
            .task(
                &crate::membership::contracts::DECISIONS_SHIP,
                crate::membership::record::ContractRole::Consumer,
            );
        assert_eq!(
            control.answered_tasks(),
            [
                (TaskType::POLICY_MIRROR, 1),
                (TaskType::POLICY_MIRROR, 2),
                (TaskType::DECISIONS_SHIP, 1),
            ],
            "the coordinator answers what it provides and what its members ship"
        );
        host.register(control)
            .expect("one Plane, two versions of its side");
        host.register(
            Declaration::new("data")
                .task(
                    &crate::membership::contracts::POLICY_MIRROR,
                    crate::membership::record::ContractRole::Consumer,
                )
                .task(
                    &crate::membership::contracts::DECISIONS_SHIP,
                    crate::membership::record::ContractRole::Provider,
                ),
        )
        .expect("the other sides");
        let refused = host
            .register(Declaration::new("audit").task(
                &crate::membership::contracts::testing::POLICY_MIRROR_2,
                ContractRole::Provider,
            ))
            .expect_err("a second provider");
        assert!(
            matches!(&refused, CompositionError::Collision { what: "task contract", name, .. } if name == "policy.mirror provider"),
            "{refused}"
        );
    }

    /// ISO-007: a Plane brings the contracts of Permguard's tasks as the Host states them, and its
    /// own under its name; anything else is refused naming the task, and registers nothing.
    #[test]
    fn a_plane_brings_the_contracts_of_its_own_tasks_alone() {
        use crate::membership::contracts::{Contract, POLICY_MIRROR};
        use crate::membership::record::ContractRole;
        use permguard_host_core::manifest::{Role, TaskType};

        static REPORT: Contract = Contract {
            task_type: TaskType::named("fixture.report"),
            version: 1,
            provider: Role::Member,
            kind: None,
            ring: RingId::new("fixture.attest"),
            messages: "this test",
        };
        static REPORT_TURNED: Contract = Contract {
            version: 2,
            provider: Role::Coordinator,
            ..REPORT
        };
        static UNKNOWN: Contract = Contract {
            task_type: TaskType::named("policy.push"),
            ..REPORT
        };
        static MIRROR_TURNED: Contract = Contract {
            provider: Role::Member,
            ..POLICY_MIRROR
        };
        let host = self::host();
        let foreign = |declaration: Declaration, task: &str| {
            let refused = host.register(declaration).expect_err("not its own");
            assert_eq!(
                refused,
                CompositionError::ForeignTask {
                    plane: "fixture".to_owned(),
                    task: task.to_owned(),
                }
            );
            let said = refused.to_string();
            assert!(
                said.contains(task) && said.contains("`fixture.<verb>`"),
                "{said}"
            );
        };
        let fixture = || Declaration::new("fixture");
        foreign(
            fixture().task(&UNKNOWN, ContractRole::Consumer),
            "policy.push",
        );
        foreign(
            fixture().task(&MIRROR_TURNED, ContractRole::Provider),
            "policy.mirror",
        );
        foreign(
            fixture()
                .task(&REPORT, ContractRole::Consumer)
                .task(&REPORT_TURNED, ContractRole::Consumer),
            "fixture.report",
        );
        let registration = host
            .register(fixture().task(&REPORT, ContractRole::Consumer))
            .expect("a task of its own");
        assert_eq!(registration.answered, [(REPORT.task_type, 1)]);
        assert!(registration.provided.is_empty(), "its members provide it");
    }

    /// WP-5.1: a Plane reaches, through the Host's engine, the producer of a stream it declared,
    /// and of no other; without an engine composed it gets none.
    #[test]
    fn a_plane_receives_the_producer_of_a_stream_it_declared() {
        struct Engine;
        struct Appender;
        impl StreamAppender for Appender {
            fn append(&self, _: &Resource, record: &[u8]) -> Result<StreamReceipt, String> {
                Ok(StreamReceipt {
                    run_id: [1; 16],
                    seq: record.len() as u64,
                })
            }
            fn append_with(
                &self,
                _: &Resource,
                _: BuildRecords<'_>,
            ) -> Result<StreamReceipt, String> {
                Err("not in this test".to_owned())
            }
            fn pressure(
                &self,
                _: &Resource,
                _: u64,
                _: u64,
            ) -> Result<Option<&'static str>, String> {
                Ok(None)
            }
        }
        impl StreamEngine for Engine {
            fn producer(&self, stream: &str) -> Option<Arc<dyn StreamAppender>> {
                (stream == "data/decisions").then(|| Arc::new(Appender) as Arc<dyn StreamAppender>)
            }
        }
        let host = Host::builder()
            .plane_streams("data", Arc::new(Engine))
            .build();
        let registration = host
            .register(Declaration::new("data").stream(produced("data/decisions")))
            .expect("registered");
        let producer = registration
            .stream_producer("data/decisions")
            .expect("declared")
            .expect("served by the engine");
        assert_eq!(
            producer
                .append(&Resource::plane("data"), b"abc")
                .expect("appended"),
            StreamReceipt {
                run_id: [1; 16],
                seq: 3
            }
        );
        assert!(matches!(
            registration.stream_producer("data/events"),
            Err(CompositionError::Undeclared { .. })
        ));
        // Another Plane naming the Data Plane's stream reaches nothing.
        let other = Host::builder()
            .plane_streams("control", Arc::new(Engine))
            .build()
            .register(Declaration::new("control").stream(produced("data/decisions")))
            .expect("registered");
        assert!(
            other
                .stream_producer("data/decisions")
                .expect("declared")
                .is_none()
        );
        let bare = self::host()
            .register(Declaration::new("data").stream(produced("data/decisions")))
            .expect("registered");
        assert!(
            bare.stream_producer("data/decisions")
                .expect("declared")
                .is_none()
        );
    }

    /// WP-6.1: a Plane reads the consumer it keeps of a stream it declared it reads, whichever
    /// Plane produces it, and of no other stream nor another Plane's consumer; without an engine
    /// consuming it, it gets none.
    #[test]
    fn a_plane_reads_only_the_stream_it_declared() {
        struct Engine;
        struct Reads;
        impl StreamConsumerReads for Reads {
            fn runs(&self, _: &Resource) -> Result<Vec<ConsumedRun>, String> {
                Ok(vec![ConsumedRun {
                    producer: HostId::from_bytes([1; 16]),
                    run: [2; 16],
                    acked: 3,
                    oldest_retained: 1,
                }])
            }
            fn locate(
                &self,
                _: permguard_core::identifier::Tenant,
                _: &HostId,
                _: &[u8; 16],
            ) -> Result<Option<Resource>, String> {
                Ok(None)
            }
            fn records(
                &self,
                _: &Resource,
                _: &HostId,
                _: &[u8; 16],
                _: u64,
                _: usize,
            ) -> Result<ConsumedPage, String> {
                Ok(ConsumedPage::default())
            }
            fn batch(
                &self,
                _: &Resource,
                _: &HostId,
                _: &[u8; 16],
                _: u64,
            ) -> Result<Option<Vec<u8>>, String> {
                Ok(None)
            }
        }
        impl StreamEngine for Engine {
            fn producer(&self, _: &str) -> Option<Arc<dyn StreamAppender>> {
                None
            }
            fn consumer(&self, stream: &str) -> Option<Arc<dyn StreamConsumerReads>> {
                (stream == "data/decisions")
                    .then(|| Arc::new(Reads) as Arc<dyn StreamConsumerReads>)
            }
        }
        let registration = Host::builder()
            .plane_streams("control", Arc::new(Engine))
            .build()
            .register(Declaration::new("control").reads_stream("data/decisions"))
            .expect("registered");
        let consumer = registration
            .stream_consumer("data/decisions")
            .expect("declared")
            .expect("composed");
        assert_eq!(
            consumer
                .runs(&Resource::ledger(
                    "data",
                    permguard_core::identifier::Tenant::Platform,
                    permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
                    permguard_core::identifier::LedgerId::from_bytes([0x0b; 16])
                ))
                .expect("runs")[0]
                .acked,
            3
        );
        assert!(matches!(
            registration.stream_consumer("data/events"),
            Err(CompositionError::Undeclared { .. })
        ));
        assert!(matches!(
            Host::builder()
                .plane_streams("control", Arc::new(Engine))
                .build()
                .register(Declaration::new("control"))
                .expect("registered")
                .stream_consumer("data/decisions"),
            Err(CompositionError::Undeclared { .. })
        ));
        // What another Plane that runs in no space keeps is never this one's to read.
        let other = Host::builder()
            .plane_streams("fixture", Arc::new(Engine))
            .build()
            .register(Declaration::new("control").reads_stream("data/decisions"))
            .expect("registered");
        assert!(
            other
                .stream_consumer("data/decisions")
                .expect("declared")
                .is_none()
        );
        let bare = self::host()
            .register(Declaration::new("control").reads_stream("data/decisions"))
            .expect("registered");
        assert!(
            bare.stream_consumer("data/decisions")
                .expect("declared")
                .is_none()
        );
    }

    /// WP-4.7: the Host serves both sides of `zone.secrets`; a Plane claiming either side is
    /// refused, and registers nothing.
    #[test]
    fn no_plane_claims_a_contract_the_host_serves() {
        let host = self::host();
        for declaration in [
            Declaration::new("data").task(
                &crate::membership::contracts::ZONE_SECRETS,
                crate::membership::record::ContractRole::Consumer,
            ),
            Declaration::new("data").task(
                &crate::membership::contracts::ZONE_SECRETS,
                crate::membership::record::ContractRole::Provider,
            ),
            Declaration::new("data")
                .task(
                    &crate::membership::contracts::DECISIONS_SHIP,
                    crate::membership::record::ContractRole::Provider,
                )
                .task(
                    &crate::membership::contracts::ZONE_SECRETS,
                    crate::membership::record::ContractRole::Consumer,
                ),
        ] {
            let refused = host.register(declaration).expect_err("the Host serves it");
            assert!(
                matches!(&refused, CompositionError::Collision { what: "task contract", first, .. } if first == "host"),
                "{refused}"
            );
        }
        // Nothing was claimed: the Plane registers its own sides afterwards.
        host.register(Declaration::new("data").task(
            &crate::membership::contracts::DECISIONS_SHIP,
            crate::membership::record::ContractRole::Provider,
        ))
        .expect("the Plane's own side");
    }

    struct NoJob;

    impl crate::gc::GcJob for NoJob {
        fn plan(
            &self,
            _: &permguard_core::authz::Resource,
        ) -> Result<crate::gc::Report, crate::gc::GcError> {
            Ok(crate::gc::Report::default())
        }

        fn run(
            &self,
            _: &permguard_core::authz::Resource,
            _: &str,
        ) -> Result<crate::gc::Report, crate::gc::GcError> {
            Ok(crate::gc::Report::default())
        }
    }

    /// WP-04: what the Host holds in the space of a Plane is refused to one that runs in none, which
    /// would declare it and never be given it.
    #[test]
    fn a_plane_in_no_space_declares_nothing_the_host_holds_in_one() {
        let host = Host::builder().build();
        let rules = crate::spaces::rules::StorageRules::default();
        for (declaration, what) in [
            (Declaration::new("other").storage(rules), "storage rules"),
            (
                Declaration::new("other").holds_tenants(TenantsHeld::All),
                "the tenants it holds",
            ),
            (Declaration::new("other").fences_tenants(), "tenant fences"),
        ] {
            let refused = host.register(declaration).expect_err("it runs in no space");
            assert_eq!(
                refused,
                CompositionError::NeedsSpace {
                    plane: "other".to_owned(),
                    what
                }
            );
        }
        host.register(
            Declaration::new("audit")
                .storage(rules)
                .holds_tenants(TenantsHeld::All),
        )
        .expect("a Plane this release gives a space");
    }

    /// WP-7.11b: a gc job is one the Host serves, declared and provided by the Plane that sweeps
    /// it, once; two kinds of Plane each provide it for their own Plane's scopes (D-885).
    #[test]
    fn a_gc_job_is_provided_once_by_the_plane_that_declared_it() {
        let jobs = Arc::new(crate::gc::Jobs::default());
        let host = Host::builder().gc_jobs(Arc::clone(&jobs)).build();
        let refused = host
            .register(Declaration::new("other").provides_gc_job("everything"))
            .expect_err("not a job the Host serves");
        assert!(
            matches!(&refused, CompositionError::UnknownGcJob { job, .. } if job == "everything"),
            "{refused:?}"
        );
        let control = host
            .register(Declaration::new("control").provides_gc_job(crate::gc::OBJECTS))
            .expect("registered");
        let data = host
            .register(Declaration::new("data").provides_gc_job(crate::gc::OBJECTS))
            .expect("another kind provides it for its own Plane");
        assert!(
            jobs.get(crate::gc::OBJECTS, None, None).is_err(),
            "not provided yet"
        );
        assert!(
            control
                .provide_gc_job(crate::gc::OBJECTS, Arc::new(NoJob))
                .expect("provided")
        );
        let (plane, _) = jobs.get(crate::gc::OBJECTS, None, None).expect("provided");
        assert_eq!(plane, "control");
        assert!(
            control
                .provide_gc_job(crate::gc::OBJECTS, Arc::new(NoJob))
                .is_err(),
            "provided once"
        );
        assert!(
            data.provide_gc_job(crate::gc::OBJECTS, Arc::new(NoJob))
                .expect("provided")
        );
        assert!(
            jobs.get(crate::gc::OBJECTS, None, None).is_err(),
            "two Planes provide it: a call names its scope's"
        );
        let (plane, _) = jobs
            .get(crate::gc::OBJECTS, None, Some("data"))
            .expect("the scope's Plane");
        assert_eq!(plane, "data");
        // A Plane that did not declare it provides nothing.
        let quiet = host
            .register(Declaration::new("quiet"))
            .expect("registered");
        assert!(matches!(
            quiet.provide_gc_job(crate::gc::OBJECTS, Arc::new(NoJob)),
            Err(CompositionError::Undeclared { .. })
        ));
        // A Host without an Operations API serves no job, and says so.
        let bare = Host::builder().build();
        let control = bare
            .register(Declaration::new("control").provides_gc_job(crate::gc::OBJECTS))
            .expect("registered");
        assert!(
            !control
                .provide_gc_job(crate::gc::OBJECTS, Arc::new(NoJob))
                .expect("answered")
        );
    }

    /// An action the Plane `edge` registers, rooted under it unless told otherwise.
    const fn edge_action(action: &'static str, root: &'static str) -> crate::audit::ActionSchema {
        crate::audit::ActionSchema {
            action,
            class: crate::audit::Class::Security,
            root,
            facts: &[],
            max_bytes: 4096,
            phases: false,
        }
    }

    /// The audit schema of the Plane `edge`, the actions it records registered by itself.
    struct EdgeAudit;

    impl AuditSchema for EdgeAudit {
        const NAME: &'static str = "edge";
        const ACTIONS: &'static [&'static str] = &["edge.receipt.issued"];
        const RECORDS: &'static [crate::audit::ActionSchema] =
            &[edge_action("edge.receipt.issued", "plane/edge")];
    }

    /// An audit schema of the Plane `edge` that registers, or lists, what it may not.
    struct WrongAudit<const N: usize>;

    impl AuditSchema for WrongAudit<0> {
        const NAME: &'static str = "edge-other-domain";
        const ACTIONS: &'static [&'static str] = &["other.receipt.issued"];
        const RECORDS: &'static [crate::audit::ActionSchema] =
            &[edge_action("other.receipt.issued", "plane/edge")];
    }

    impl AuditSchema for WrongAudit<1> {
        const NAME: &'static str = "edge-other-root";
        const ACTIONS: &'static [&'static str] = &["edge.receipt.issued"];
        const RECORDS: &'static [crate::audit::ActionSchema] =
            &[edge_action("edge.receipt.issued", crate::audit::HOST)];
    }

    impl AuditSchema for WrongAudit<2> {
        const NAME: &'static str = "edge-unregistered";
        const ACTIONS: &'static [&'static str] = &["edge.receipt.forgotten"];
    }

    impl AuditSchema for WrongAudit<3> {
        const NAME: &'static str = "edge-prefix";
        const ACTIONS: &'static [&'static str] = &["edgeways.receipt.issued"];
        const RECORDS: &'static [crate::audit::ActionSchema] =
            &[edge_action("edgeways.receipt.issued", "plane/edge")];
    }

    #[test]
    fn a_plane_registers_audit_actions_of_its_own_under_its_domain_and_root() {
        let declaration = Declaration::new("edge").audits::<EdgeAudit>();
        assert_eq!(declaration.own_actions(), EdgeAudit::RECORDS);
        Host::builder()
            .build()
            .register(declaration)
            .expect("its own actions register");

        let registry = crate::audit::registry_with(EdgeAudit::RECORDS.iter().copied());
        assert_eq!(registry.len(), crate::audit::REGISTRY.len() + 1);
        crate::audit::check_registry(&registry).expect("the Host's registry and the Plane's");
    }

    #[test]
    fn a_plane_may_not_register_or_list_an_action_that_is_not_its_own() {
        fn refused(declaration: Declaration) -> String {
            match Host::builder().build().register(declaration) {
                Err(CompositionError::ForeignAction { action, .. }) => action,
                other => panic!("expected a foreign action, got {other:?}"),
            }
        }

        assert_eq!(
            refused(Declaration::new("edge").audits::<WrongAudit<0>>()),
            "other.receipt.issued"
        );
        assert_eq!(
            refused(Declaration::new("edge").audits::<WrongAudit<1>>()),
            "edge.receipt.issued"
        );
        assert_eq!(
            refused(Declaration::new("edge").audits::<WrongAudit<2>>()),
            "edge.receipt.forgotten"
        );
        assert_eq!(
            refused(Declaration::new("edge").audits::<WrongAudit<3>>()),
            "edgeways.receipt.issued"
        );
        // The Host's `host.*` actions stay the Host's whatever a Plane is called.
        struct HostAudit;
        impl AuditSchema for HostAudit {
            const NAME: &'static str = "host-imposter";
            const ACTIONS: &'static [&'static str] = &["host.receipt.issued"];
            const RECORDS: &'static [crate::audit::ActionSchema] =
                &[edge_action("host.receipt.issued", "plane/host")];
        }
        assert_eq!(
            refused(Declaration::new("host").audits::<HostAudit>()),
            "host.receipt.issued"
        );
        // An action the Host registers is never registered again by a Plane.
        struct Taken;
        impl AuditSchema for Taken {
            const NAME: &'static str = "server-imposter";
            const ACTIONS: &'static [&'static str] = &["server.start"];
            const RECORDS: &'static [crate::audit::ActionSchema] =
                &[edge_action("server.start", "plane/server")];
        }
        assert_eq!(
            refused(Declaration::new("server").audits::<Taken>()),
            "server.start"
        );
    }

    /// HX-6: a Plane declares operations named under it, and none named under the Host, a
    /// first-party Plane, another Plane, or a registered operation.
    #[test]
    fn a_plane_declares_operations_of_its_own_and_no_other() {
        use permguard_core::authz::operations::{CATALOG_READ, Class, PlaneOperation};

        const EDGE_WRITE: PlaneOperation = PlaneOperation::new("edge.rules.write", Class::Write);
        let declaration = Declaration::new("edge").authorizes(&[EDGE_WRITE]);
        assert_eq!(declaration.own_operations(), &[EDGE_WRITE]);
        Host::builder()
            .build()
            .register(declaration)
            .expect("its own operations register");

        fn refused(plane: &str, operation: &'static str) -> String {
            let declaration =
                Declaration::new(plane).authorizes(&[PlaneOperation::new(operation, Class::Read)]);
            match Host::builder().build().register(declaration) {
                Err(CompositionError::ForeignOperation { operation, .. }) => operation,
                other => panic!("expected a foreign operation, got {other:?}"),
            }
        }
        assert_eq!(refused("edge", "other.rules.read"), "other.rules.read");
        assert_eq!(
            refused("edge", "edgeways.rules.read"),
            "edgeways.rules.read"
        );
        assert_eq!(refused("edge", "edge"), "edge");
        assert_eq!(refused("host", "host.rules.read"), "host.rules.read");
        assert_eq!(refused("data", "data.rules.read"), "data.rules.read");
        assert_eq!(refused("catalog", CATALOG_READ), CATALOG_READ);
        assert_eq!(refused("catalog", "catalog.purge"), "catalog.purge");
    }

    #[test]
    fn the_audit_registry_roots_a_plane_s_actions_only_under_their_own_domain() {
        assert!(
            crate::audit::check_registry(&[edge_action("edge.receipt.issued", "plane/edge")])
                .is_ok()
        );
        assert!(
            crate::audit::check_registry(&[edge_action("other.receipt.issued", "plane/edge")])
                .is_err()
        );
        assert!(
            crate::audit::check_registry(&[edge_action("edge.receipt.issued", "plane/")]).is_err()
        );
        assert!(
            crate::audit::check_registry(&[edge_action("edge.receipt.issued", "edge")]).is_err()
        );
    }

    /// What the Plane `edge` signs under its own ring.
    struct EdgeReceiptV1;

    impl Artifact for EdgeReceiptV1 {
        const TYPE: &'static str = "edge.receipt.v1";
        const RING: RingId = RingId::new("edge.attest");
        const TIME_SENSITIVE: bool = false;
    }

    impl PlaneJwsArtifact for EdgeReceiptV1 {}

    /// A Plane's artifact on a ring it names wrongly.
    struct Misnamed<const N: usize>;

    impl Artifact for Misnamed<0> {
        const TYPE: &'static str = "edge.misnamed.v0";
        const RING: RingId = RingId::new("other.attest");
        const TIME_SENSITIVE: bool = false;
    }

    impl Artifact for Misnamed<1> {
        const TYPE: &'static str = "edge.misnamed.v1";
        const RING: RingId = RingId::new("edge");
        const TIME_SENSITIVE: bool = false;
    }

    impl Artifact for Misnamed<2> {
        const TYPE: &'static str = "edge.misnamed.v2";
        const RING: RingId = RingId::new("edge.");
        const TIME_SENSITIVE: bool = false;
    }

    impl Artifact for Misnamed<3> {
        const TYPE: &'static str = "edge.misnamed.v3";
        const RING: RingId = RingId::new("edgeway.attest");
        const TIME_SENSITIVE: bool = false;
    }

    /// ISO-007: the rings the Host opens for a Plane are those it declares that it keeps, each with
    /// its rule; one it only signs under is not opened.
    #[test]
    fn iso_007_a_plane_keeps_the_rings_it_declares() {
        let signed = || Declaration::new("edge").signs::<EdgeReceiptV1>();
        let attest = RingId::new("edge.attest");
        let kept = signed()
            .keeps_ring(RingId::new("edge.seal"), RingCustody::Default)
            .keeps_ring(RingId::new("edge.attest"), RingCustody::Credential)
            .kept_rings()
            .expect("its own rings");
        assert_eq!(
            kept,
            vec![
                (RingId::new("edge.attest"), RingCustody::Credential),
                (RingId::new("edge.seal"), RingCustody::Default),
            ]
        );
        // Turned off, it opens none and signs nothing; not stated at all, the Plane is refused,
        // where the runtime opens its rings and where it registers.
        let off = || signed().turns_ring_off(attest);
        assert_eq!(off().kept_rings().expect("none"), Vec::new());
        let registration = Host::builder().build().register(off()).expect("registers");
        assert!(
            registration
                .signer::<EdgeReceiptV1>()
                .expect("declared")
                .is_none()
        );
        for refused in [
            signed().kept_rings().expect_err("forgotten"),
            Host::builder()
                .build()
                .register(signed())
                .expect_err("forgotten"),
        ] {
            assert_eq!(
                refused.to_string(),
                "the plane `edge` signs `edge.receipt.v1` under the ring `edge.attest`, and \
                 declares neither that it keeps the ring nor that its configuration turns it off"
            );
        }

        // One ring is opened under one rule, or is off.
        let kept = || signed().keeps_ring(attest, RingCustody::Default);
        for twice in [
            kept().keeps_ring(attest, RingCustody::Credential),
            kept().turns_ring_off(attest),
        ] {
            let twice = twice.kept_rings().expect_err("stated twice");
            assert!(
                matches!(&twice, CompositionError::Collision { what: "key set", name, .. } if name == "edge.attest"),
                "{twice}"
            );
        }
    }

    /// ISO-007: a Plane keeps no ring but its own, whatever it is called, and is refused at the
    /// declaration, before the ring is opened, and at the registration. The custody of the access
    /// tokens is for the Plane that issues them.
    #[test]
    fn iso_007_a_plane_keeps_no_ring_of_the_host_or_of_another_plane() {
        for (plane, ring) in [
            ("edge", HOST_OPERATIONS),
            ("edge", HOST_IDENTITY),
            ("host", RingId::new("host.attest")),
            ("edge", CONTROL_ATTEST),
            ("edge", AUTHORITY_TOKENS),
            ("control", DATA_ATTEST),
            ("edge", RingId::new("edge")),
            ("edge", RingId::new("edge.")),
            ("edge", RingId::new("edgeway.attest")),
        ] {
            let declaration = || Declaration::new(plane).keeps_ring(ring, RingCustody::Default);
            for refused in [
                declaration().kept_rings().expect_err("not its own"),
                Host::builder()
                    .build()
                    .register(declaration())
                    .expect_err("not its own"),
            ] {
                assert!(
                    matches!(&refused, CompositionError::ForeignRing { ring: named, .. } if named == ring.as_str()),
                    "{plane} {}: {refused}",
                    ring.as_str()
                );
            }
        }
        let tokens =
            |plane: &str, ring| Declaration::new(plane).keeps_ring(ring, RingCustody::Tokens);
        assert!(matches!(
            tokens("edge", RingId::new("edge.attest")).kept_rings(),
            Err(CompositionError::ReservedCustody { .. })
        ));
        assert!(
            tokens(AUTHORITY_PLANE, AUTHORITY_TRUST)
                .feeds_token_trust()
                .kept_rings()
                .is_ok()
        );
    }

    /// HX-3: a Plane's own ring is named under it; any other name is refused before anything is
    /// registered.
    #[test]
    fn a_ring_of_its_own_is_refused_unless_it_is_named_under_the_plane() {
        fn refused<T: Artifact>(plane: &str) -> CompositionError {
            Host::builder()
                .build()
                .register(Declaration::new(plane).signs::<T>())
                .expect_err("a ring not named under the plane")
        }

        for refusal in [
            refused::<Misnamed<0>>("edge"),
            refused::<Misnamed<1>>("edge"),
            refused::<Misnamed<2>>("edge"),
            refused::<Misnamed<3>>("edge"),
        ] {
            assert!(
                matches!(&refusal, CompositionError::ForeignRing { plane, .. } if plane == "edge"),
                "{refusal}"
            );
        }
        // The Host's own names stay the Host's, whatever a Plane is called.
        struct HostNamed;
        impl Artifact for HostNamed {
            const TYPE: &'static str = "host.named.v1";
            const RING: RingId = RingId::new("host.attest");
            const TIME_SENSITIVE: bool = false;
        }
        assert!(matches!(
            refused::<HostNamed>("host"),
            CompositionError::ForeignRing { .. }
        ));
        assert!(
            refused::<Misnamed<0>>("edge")
                .to_string()
                .contains("a Plane's own ring is named `edge.<purpose>`")
        );
    }

    /// HX-3: a Plane signs its own artifact under its own ring, framed by the Host: the closed JCS
    /// header naming the ring's key and the artifact's type.
    #[test]
    fn a_plane_signs_its_own_artifact_under_its_own_ring() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        use permguard_core::keys::PublicSet as _;

        let registration = Host::builder()
            .ring(RingId::new("edge.attest"), Arc::new(TaggedRing("edge-1")))
            .build()
            .register(
                Declaration::new("edge")
                    .keeps_ring(RingId::new("edge.attest"), RingCustody::Default)
                    .signs::<EdgeReceiptV1>()
                    .reads_public_keys(RingId::new("edge.attest")),
            )
            .expect("registers");
        let signed = registration
            .signer::<EdgeReceiptV1>()
            .expect("declared")
            .expect("composed")
            .sign(&Jws::<EdgeReceiptV1>::new(b"{}"))
            .expect("signs");
        assert_eq!(
            B64.decode(&signed.protected).expect("base64url"),
            br#"{"alg":"EdDSA","kid":"edge-1","typ":"edge.receipt.v1"}"#
        );
        assert_eq!(
            registration
                .public_keys(RingId::new("edge.attest"))
                .expect("declared")
                .expect("composed")
                .public_keys()
                .expect("read")
                .len(),
            1
        );
    }

    /// HX-3: two Planes never share a ring of their own.
    #[test]
    fn a_plane_cannot_sign_under_another_plane_s_ring() {
        let host = Host::builder().build();
        host.register(
            Declaration::new("edge")
                .keeps_ring(RingId::new("edge.attest"), RingCustody::Default)
                .signs::<EdgeReceiptV1>(),
        )
        .expect("the first registers");

        struct Borrowed;
        impl Artifact for Borrowed {
            const TYPE: &'static str = "intruder.receipt.v1";
            const RING: RingId = RingId::new("edge.attest");
            const TIME_SENSITIVE: bool = false;
        }
        assert!(matches!(
            host.register(Declaration::new("intruder").signs::<Borrowed>()),
            Err(CompositionError::ForeignRing { .. })
        ));
    }

    struct Fixed;
    impl Presenter for Fixed {
        fn presentation(&self) -> Result<Vec<u8>, String> {
            Ok(b"presentation".to_vec())
        }
        fn ring_statement(&self, ring: &str) -> Result<Vec<u8>, String> {
            Ok(ring.as_bytes().to_vec())
        }
    }

    /// Iteration 06, D9: a Plane presents the ring it signs under, and the handle answers the
    /// statement of that ring beside the Host's presentation.
    #[test]
    fn a_plane_presents_the_ring_it_signs_under() {
        let registration = Host::builder()
            .presenter(Arc::new(Fixed))
            .build()
            .register(
                Declaration::new("control")
                    .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
                    .signs::<HeadStatementV1>()
                    .presents_ring(CONTROL_ATTEST),
            )
            .expect("the declaration registers");
        let presented = registration
            .ring_presentation(CONTROL_ATTEST)
            .expect("declared")
            .expect("a presenter is composed")
            .present()
            .expect("presented");
        assert_eq!(presented.presentation, b"presentation");
        assert_eq!(presented.statement, CONTROL_ATTEST.as_str().as_bytes());

        // Declared, with no presenter composed: nothing to present, not a refusal.
        let registration = Host::builder()
            .build()
            .register(
                Declaration::new("control")
                    .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
                    .signs::<HeadStatementV1>()
                    .presents_ring(CONTROL_ATTEST),
            )
            .expect("the declaration registers");
        assert!(
            registration
                .ring_presentation(CONTROL_ATTEST)
                .expect("declared")
                .is_none()
        );
    }

    /// Iteration 06, D9: a Plane never presents another Plane's ring or the Host identity's, and
    /// never a ring it did not declare.
    #[test]
    fn a_plane_presents_no_ring_it_does_not_sign_under() {
        let host = Host::builder().presenter(Arc::new(Fixed)).build();
        for ring in [DATA_ATTEST, HOST_IDENTITY, HOST_OPERATIONS] {
            assert!(
                matches!(
                    host.register(
                        Declaration::new("control")
                            .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
                            .signs::<HeadStatementV1>()
                            .presents_ring(ring),
                    ),
                    Err(CompositionError::ForeignRing { .. })
                ),
                "{}",
                ring.as_str()
            );
        }
        let registration = host
            .register(
                Declaration::new("control")
                    .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
                    .signs::<HeadStatementV1>(),
            )
            .expect("the declaration registers");
        assert!(matches!(
            registration.ring_presentation(CONTROL_ATTEST),
            Err(CompositionError::Undeclared { .. })
        ));
    }
}
