// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What this plane declares to the Host, and the handles it gets back (WP-2.1, P1).
//!
//! | Declared                          | Handle                          | Used by                          |
//! | --------------------------------- | ------------------------------- | -------------------------------- |
//! | keeps `control.attest`            | none                            | the ring those are signed under  |
//! | signs `HeadStatementV1`           | `Signer<HeadStatementV1>`       | NOTP head statements, the JWKS   |
//! | signs `ImportCheckpointV1`        | `Signer<ImportCheckpointV1>`    | `events.import` checkpoints      |
//! | signs `LedgerExportV1`            | `Signer<LedgerExportV1>`        | ledger and zone export manifests |
//! | reads the public set of `data.attest` | `PublicKeys`                | verifying a local producer       |
//! | audit schema [`ControlPlaneAudit`] | `AuditHandle<ControlPlaneAudit>` | catalog, NOTP, GC                |
//! | task contracts (WP-4.4)           | none                            | approval's task capability       |
//! | none                              | the Control Plane's store pool  | catalog, NOTP, evidence reads    |
//!
//! The plane never sees a key manager, the audit recorder or the secret store: only these.

use permguard_decisions::stream::DECISIONS_SHIP;
use permguard_events::stream::{EVENTS_IMPORT, EVENTS_SHIP};
use permguard_host::tasks::contracts::{Contract, MembershipKind};
use permguard_host_core::manifest::{Role, TaskType};
use std::sync::Arc;

use permguard_core::PlaneContext;
use permguard_core::identifier::HostId;
use permguard_core::keys::PublicSet;
use permguard_host::composition::{
    AuditHandle, AuditSchema, CONTROL_ATTEST, DATA_ATTEST, Declaration, HeadStatementV1,
    ImportCheckpointV1, LedgerExportV1, Registration, RingCustody, Signer, TenantsHeld,
};
use permguard_host::spaces::rules::StorageRules;

use crate::PLANE;

/// The Control Plane's store pool (`req5-startup-and-lab-robustness.md`, P1 and P8): its catalog
/// calls, its policy transfers and its decision and event reads run there, never on an async
/// worker, and a full pool sheds the request `overloaded` (503). One per process, whichever
/// facade or transport asks ([`permguard_host::blocking::store`]).
pub fn store_pool(context: &PlaneContext<'_>) -> permguard_host::blocking::Blocking {
    permguard_host::blocking::store(
        permguard_host::blocking::Store::ControlPlane,
        context.config(),
        context.metrics(),
    )
}

/// Every action this plane records to the audit trail.
pub struct ControlPlaneAudit;

impl AuditSchema for ControlPlaneAudit {
    const NAME: &'static str = "control-plane.v1";
    const ACTIONS: &'static [&'static str] = &[
        "zone.created",
        "zone.renamed",
        "zone.deleted",
        "zone.create.refused",
        "zone.rename.refused",
        "zone.delete.refused",
        "ledger.created",
        "ledger.renamed",
        "ledger.deleted",
        "ledger.create.refused",
        "ledger.rename.refused",
        "ledger.delete.refused",
        "ledger.exported",
        "zone.exported",
        "zone.archive_imported",
        "notp.push.negotiate.refused",
        "notp.upload.refused",
        "notp.push.commit.refused",
        "store.swept",
        crate::fences::UNACKNOWLEDGED,
    ];
}

/// This plane's audit handle.
pub type Audit = AuditHandle<ControlPlaneAudit>;

/// The Control Plane's part in a backup and in a restore: every store of its tenants, its catalog,
/// ledgers and archives, is written inside the mutation transaction, and a restore starts it once
/// `restore reconcile` replayed what it knew after the snapshot. Its Data Planes stay at work while a
/// backup is taken: it keeps their mirror rounds and receives their streams.
pub const STORAGE: StorageRules = StorageRules {
    issued_outside_the_barrier_in_a_tenant: &[],
    signed_again: &[],
    meanwhile: &[
        crate::fences::files::ROUNDS,
        permguard_stream::engine::consumer::meanwhile::RECEIVED,
    ],
    awaits_reconcile: true,
    layouts: &[],
    documents: &[],
};

/// The task that feeds the mirrors of the Data Planes that follow this Plane.
pub static POLICY_MIRROR: Contract = Contract {
    task_type: TaskType::named("policy.mirror"),
    version: 1,
    provider: Role::Coordinator,
    kind: Some(MembershipKind::PERMGUARD),
    messages: "7-contracts/6-contract-ledger-notp.md: the NOTP pull messages and WatchRefs",
};

/// What this plane declares to the Host under `config`: the ring its head statements verify under is
/// kept only when the configuration enables it.
pub fn declaration(config: &permguard_core::Config) -> Declaration {
    use permguard_host::tasks::contracts::ContractRole;

    // The task contracts this plane serves at the Host's listener (WP-4.4, owner decision): their
    // bodies answer `not_served_yet` until their packages bring the semantics.
    let declaration = if config.control_signing_keys_enabled() {
        Declaration::new(PLANE).keeps_ring(CONTROL_ATTEST, RingCustody::Credential)
    } else {
        Declaration::new(PLANE).turns_ring_off(CONTROL_ATTEST)
    };
    // The streams it keeps of what the Data Planes ship, enabled or not: the public reads answer from
    // the Host's consumers (WP-6.1b, WP-6.2b).
    let declaration = crate::plane::streams(config)
        .into_iter()
        .fold(declaration, Declaration::stream);
    // Beside each, on a Host with no Data Plane to write it, the producing side, which nothing
    // appends to: the Operations API lists every stream of a Host by its two sides.
    let declaration = [
        permguard_decisions::stream::STREAM,
        permguard_events::stream::STREAM,
    ]
    .into_iter()
    .fold(declaration, |declaration, stream| {
        declaration.keeps_stream_side(stream, permguard_host::streams::Role::Producer)
    });
    declaration
        .signs::<HeadStatementV1>()
        // The observation checkpoints of `events.import` (WP-6.2c1).
        .signs::<ImportCheckpointV1>()
        // The manifest of an export, signed by the Host under `host.operations` (WP-7.10).
        .signs::<LedgerExportV1>()
        .reads_public_keys(DATA_ATTEST)
        // The Host's presentation and the statement of the ring its heads verify under, which a
        // CLI that pins the Host identity reads before a pull (iteration 06, D9).
        .presents_ring(CONTROL_ATTEST)
        .audits::<ControlPlaneAudit>()
        .mutates(crate::store::REFS_DOMAIN)
        // Every catalog mutation is an operation of the transaction (WP-7.3a).
        .mutates(crate::catalog::CATALOG_DOMAIN)
        // Every fence change is an operation of the transaction (Tenants).
        .mutates(crate::fences::DOMAIN)
        // The garbage collection keeps what a hold names (WP-7.3c).
        .reads_holds()
        // The operator's object sweep on the Operations API (WP-7.11b).
        .provides_gc_job(permguard_host::gc::OBJECTS)
        // The deletion of a tenant's data (Tenants on the volume, step 6).
        .provides_gc_job(permguard_host::gc::TENANT)
        // Which stream runs the Host keeps of what the Data Planes ship (Tenants on the volume).
        .receives_runs()
        // The Host's memberships are held to this plane's fences (Tenants).
        .fences_tenants()
        // The Hosts the Authority Plane revoked, read for the Host's memberships (Revocation).
        .learns_revoked_hosts()
        // Key registration of the Hosts and spaces that follow it, on the Host's Peer API, each
        // change an operation of the transaction (Memberships, step 3).
        .mutates(permguard_host::registration::registrar::DOMAIN)
        .coordinates_registrations()
        .storage(STORAGE)
        .holds_tenants(TenantsHeld::WithZones)
        // In the order its discovery document names them.
        .provides_task(POLICY_MIRROR.signed_under(CONTROL_ATTEST))
        .task(&DECISIONS_SHIP, ContractRole::Consumer)
        .task(&EVENTS_SHIP, ContractRole::Consumer)
        .provides_task(EVENTS_IMPORT.signed_under(CONTROL_ATTEST))
}

pub fn registration(context: &PlaneContext<'_>) -> Option<Arc<Registration>> {
    context.handles::<Registration>()
}

/// The members this Plane names on its reads (owner decision of 2026-11-15): those the Host
/// coordinates under `task`, through its registration; `None` when no Host registered the plane.
pub(crate) fn member_names(
    context: &PlaneContext<'_>,
    task: permguard_host_core::manifest::TaskType,
) -> Option<Arc<dyn crate::members::NamesMembers>> {
    registration(context).map(|registration| {
        Arc::new(crate::members::Registered { registration, task })
            as Arc<dyn crate::members::NamesMembers>
    })
}

/// This Host's `host_id`, the salt of the cursor keys this plane derives from its stores' roots
/// (WP-3.3); `None` when no Host registered the plane.
pub fn host_id(context: &PlaneContext<'_>) -> Option<HostId> {
    registration(context)?.host_id()
}

/// The Host's consumer of the event stream, which the public event reads answer from (WP-6.2b);
/// `None` when the Host composes no stream engine consuming it.
pub fn event_consumer(
    context: &PlaneContext<'_>,
) -> Option<permguard_host::composition::StreamConsumer> {
    match registration(context)?.stream_consumer(permguard_events::stream::STREAM) {
        Ok(consumer) => consumer,
        Err(error) => {
            tracing::error!(
                event.name = "events.consumer_undeclared",
                component = "control-plane",
                error = %error,
                "the event reads cannot reach the Host's consumer"
            );
            None
        }
    }
}

/// The Host's consumer of the decision stream, which the public decision reads answer from
/// (WP-6.1b); `None` when the Host composes no stream engine consuming it.
pub fn decision_consumer(
    context: &PlaneContext<'_>,
) -> Option<permguard_host::composition::StreamConsumer> {
    match registration(context)?.stream_consumer(permguard_decisions::stream::STREAM) {
        Ok(consumer) => consumer,
        Err(error) => {
            // The declaration and this lookup name the same stream: a mismatch turns the Host
            // reads off, and is said rather than swallowed.
            tracing::error!(
                event.name = "decisions.consumer_undeclared",
                component = "control-plane",
                error = %error,
                "the decision reads cannot reach the Host's consumer"
            );
            None
        }
    }
}

/// The Host's authorization, which every route of this plane decides with (WP-2.4). A plane the
/// Host did not register decides with a closed one: nothing is allowed.
pub fn authorization(
    context: &PlaneContext<'_>,
) -> Arc<permguard_host::composition::Authorization> {
    registration(context).map_or_else(
        || Arc::new(permguard_host::composition::Authorization::closed()),
        |registration| registration.authorization(),
    )
}

/// The mutation transaction the ref updates run in (WP-3.6), when the Host composes one.
pub fn ref_mutations(
    context: &PlaneContext<'_>,
) -> Option<permguard_host::composition::MutationHandle> {
    registration(context)?
        .mutations(crate::store::REFS_DOMAIN)
        .ok()
        .flatten()
}

/// The Host's holds (WP-7.3c): `Ok(None)` for a plane no Host registered, which has no holds to
/// keep; an error for a registered plane, which declared it reads them, handed none (after the
/// review).
pub(crate) fn holds(
    context: &PlaneContext<'_>,
) -> Result<Option<std::sync::Arc<dyn permguard_host::holds::HoldStore>>, ()> {
    match registration(context) {
        None => Ok(None),
        Some(registration) => registration.holds().map(Some).ok_or(()),
    }
}

/// The mutation transaction the catalog's mutations run in (WP-7.3a), when the Host composes
/// one.
pub(crate) fn catalog_mutations(
    context: &PlaneContext<'_>,
) -> Option<permguard_host::composition::MutationHandle> {
    registration(context)?
        .mutations(crate::catalog::CATALOG_DOMAIN)
        .ok()
        .flatten()
}

/// The fences' mutation transaction, when the Host composes one.
pub(crate) fn fence_mutations(
    context: &PlaneContext<'_>,
) -> Option<permguard_host::composition::MutationHandle> {
    registration(context)?
        .mutations(crate::fences::DOMAIN)
        .ok()
        .flatten()
}

/// A mutation transaction of the catalog over an offline engine of its own on a fresh volume
/// under `directory`, for a test.
#[cfg(test)]
pub fn catalog_mutations_for_tests(
    directory: &std::path::Path,
) -> permguard_host::composition::MutationHandle {
    let volume = permguard_host_core::storage::volume::Volume::claim(
        directory,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .unwrap_or_else(|error| unreachable!("a test volume is claimed: {error}"));
    let engine = permguard_host::operations::mutation::Mutations::open_offline(
        &volume,
        permguard_host::audit::REGISTRY,
        "test",
    )
    .unwrap_or_else(|error| unreachable!("a test mutation transaction opens: {error}"));
    permguard_host::composition::MutationHandle::new(
        std::sync::Arc::new(engine),
        crate::catalog::CATALOG_DOMAIN,
    )
}

/// A mutation transaction of the catalog over `projection` instead of an audit engine, on the
/// volume under `directory`, fresh or reopened: for a test that sees, or refuses, the phases.
#[cfg(test)]
pub fn catalog_mutations_over(
    directory: &std::path::Path,
    projection: std::sync::Arc<dyn permguard_host::operations::mutation::Projection>,
) -> permguard_host::composition::MutationHandle {
    let volume = permguard_host_core::storage::volume::Volume::claim(
        directory,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .unwrap_or_else(|error| unreachable!("a test volume is claimed: {error}"));
    let engine = permguard_host::operations::mutation::Mutations::open(
        &volume,
        projection,
        std::sync::Arc::new(permguard_host::time::TimeGuard::system(
            std::time::Duration::from_secs(30),
        )),
    )
    .unwrap_or_else(|error| unreachable!("a test mutation transaction opens: {error}"));
    permguard_host::composition::MutationHandle::new(
        std::sync::Arc::new(engine),
        crate::catalog::CATALOG_DOMAIN,
    )
}

/// A mutation transaction of the ref updates over an offline engine of its own on a fresh volume
/// under `directory`, for a test.
#[cfg(test)]
pub fn ref_mutations_for_tests(
    directory: &std::path::Path,
) -> permguard_host::composition::MutationHandle {
    crate::store::testing::offline_ref_mutations(directory)
        .unwrap_or_else(|error| unreachable!("a test mutation transaction opens: {error}"))
}

/// The audit handle, when an audit recorder is composed.
pub fn audit(context: &PlaneContext<'_>) -> Option<Audit> {
    registration(context)?
        .audit::<ControlPlaneAudit>()
        .ok()
        .flatten()
}

/// The head statement signer, when the plane's signing ring is composed: typed, it signs head
/// statements and nothing else (WP-3.2).
pub(crate) fn head_signer(context: &PlaneContext<'_>) -> Option<Signer<HeadStatementV1>> {
    registration(context)?
        .signer::<HeadStatementV1>()
        .ok()
        .flatten()
}

/// The export manifest signer, when the Host composes `host.operations` for this plane (WP-7.10).
pub(crate) fn export_signer(context: &PlaneContext<'_>) -> Option<Signer<LedgerExportV1>> {
    registration(context)?
        .signer::<LedgerExportV1>()
        .ok()
        .flatten()
}

/// The `events.import` checkpoint signer, when the plane's signing ring is composed (WP-6.2c1).
pub(crate) fn import_signer(context: &PlaneContext<'_>) -> Option<Signer<ImportCheckpointV1>> {
    registration(context)?
        .signer::<ImportCheckpointV1>()
        .ok()
        .flatten()
}

/// A ring a test holds itself.
#[cfg(test)]
pub type TestRing = Arc<dyn permguard_core::KeyManager>;

/// A test's ring that keeps no epoch, given one: epoch 1, the set digest over its published
/// keys. A head statement binds a ring's epoch and set (WP-7.1), and a ring that names none
/// cannot sign one.
#[cfg(test)]
struct EpochOne(TestRing);

#[cfg(test)]
impl permguard_core::keys::Sign for EpochOne {
    fn active_key_id(&self) -> permguard_core::keys::Result<permguard_core::KeyId> {
        self.0.active_key_id()
    }
    fn sign(&self, payload: &[u8]) -> permguard_core::keys::Result<permguard_core::Signature> {
        self.0.sign(payload)
    }
}

#[cfg(test)]
impl PublicSet for EpochOne {
    fn public_keys(&self) -> permguard_core::keys::Result<Vec<permguard_core::Jwk>> {
        self.0.public_keys()
    }
    fn key_set(&self) -> permguard_core::keys::Result<permguard_core::keys::KeySetView> {
        let keys = self.0.public_keys()?;
        let published = serde_json::to_vec(&permguard_core::JwkSet::new(keys))
            .map_err(|error| permguard_core::KeyError::backend(error.to_string()))?;
        Ok(permguard_core::keys::KeySetView {
            epoch: 1,
            digest: *permguard_objects::Digest::compute(&published).raw(),
            algorithm: "EdDSA",
        })
    }
}

#[cfg(test)]
impl permguard_core::KeyManager for EpochOne {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn maintain(&self) -> permguard_core::keys::Result<permguard_core::Maintenance> {
        self.0.maintain()
    }
}

/// A head statement signer over `keys`, for a test that holds a ring of its own.
#[cfg(test)]
pub fn head_signer_for_tests(keys: TestRing) -> Signer<HeadStatementV1> {
    let keys: TestRing = Arc::new(EpochOne(keys));
    permguard_host::composition::Host::builder()
        .contracts(permguard_host::membership::contracts::contracts())
        .ring(permguard_host::composition::CONTROL_ATTEST, keys)
        .build()
        .register(
            Declaration::new(PLANE)
                .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
                .signs::<HeadStatementV1>(),
        )
        .ok()
        .and_then(|registration| registration.signer::<HeadStatementV1>().ok().flatten())
        .unwrap_or_else(|| unreachable!("a declared signer over a composed ring"))
}

/// A ring, its key active, for a test that signs with it.
#[cfg(test)]
pub fn ring_for_tests() -> TestRing {
    Arc::new(permguard_std::keys::testing::TestRing::new(
        "control.attest",
    ))
}

/// An export manifest signer over `keys`, composed as the Host's `host.operations`, for a test
/// that holds a ring of its own (WP-7.10).
#[cfg(test)]
pub fn export_signer_for_tests(keys: TestRing) -> Signer<LedgerExportV1> {
    let keys: TestRing = Arc::new(EpochOne(keys));
    permguard_host::composition::Host::builder()
        .contracts(permguard_host::membership::contracts::contracts())
        .ring(permguard_host::composition::HOST_OPERATIONS, keys)
        .build()
        .register(Declaration::new(PLANE).signs::<LedgerExportV1>())
        .ok()
        .and_then(|registration| registration.signer::<LedgerExportV1>().ok().flatten())
        .unwrap_or_else(|| unreachable!("a declared signer over a composed ring"))
}

/// An `events.import` checkpoint signer over `keys`, for a test that holds a ring of its own.
#[cfg(test)]
pub(crate) fn import_signer_for_tests(keys: TestRing) -> Signer<ImportCheckpointV1> {
    let keys: TestRing = Arc::new(EpochOne(keys));
    permguard_host::composition::Host::builder()
        .contracts(permguard_host::membership::contracts::contracts())
        .ring(permguard_host::composition::CONTROL_ATTEST, keys)
        .build()
        .register(
            Declaration::new(PLANE)
                .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
                .signs::<ImportCheckpointV1>(),
        )
        .ok()
        .and_then(|registration| registration.signer::<ImportCheckpointV1>().ok().flatten())
        .unwrap_or_else(|| unreachable!("a declared signer over a composed ring"))
}

/// The Host's presentation and the statement of `control.attest` (iteration 06, D9): `None` when
/// no Host registered the plane or none composes an identity.
pub fn ring_presentation(
    context: &PlaneContext<'_>,
) -> Option<permguard_host::composition::RingPresentation> {
    registration(context)?
        .ring_presentation(permguard_host::composition::CONTROL_ATTEST)
        .ok()
        .flatten()
}

/// This plane's own public set, to publish, when its signing ring is composed.
pub fn own_public_keys(context: &PlaneContext<'_>) -> Option<Arc<dyn PublicSet>> {
    let signer = registration(context)?
        .signer::<HeadStatementV1>()
        .ok()
        .flatten()?;
    Some(Arc::new(signer))
}

/// An audit handle over `recorder`, for a test that needs one without composing a server.
#[cfg(test)]
pub fn audit_for_tests(recorder: permguard_core::AuditRecorder) -> Audit {
    permguard_host::composition::Host::builder()
        .contracts(permguard_host::membership::contracts::contracts())
        .audit(recorder)
        .build()
        .register(Declaration::new(PLANE).audits::<ControlPlaneAudit>())
        .ok()
        .and_then(|registration| registration.audit::<ControlPlaneAudit>().ok().flatten())
        .unwrap_or_else(|| unreachable!("a declared schema with a composed recorder"))
}

#[cfg(test)]
mod tests {
    use permguard_host::audit::{CONTROL, REGISTRY};
    use permguard_host::composition::AuditSchema as _;

    use super::ControlPlaneAudit;

    /// The Host refuses an action its registry does not name, which would fail the Plane's call.
    #[test]
    fn every_action_of_the_schema_is_registered_with_the_host_under_this_plane() {
        for action in ControlPlaneAudit::ACTIONS {
            let schema = REGISTRY
                .iter()
                .find(|schema| schema.action == *action)
                .unwrap_or_else(|| panic!("`{action}` is not registered with the Host"));
            assert_eq!(schema.root, CONTROL, "{action}");
        }
    }
}

#[cfg(test)]
mod task_contract_tests {
    #![allow(clippy::expect_used)]

    use crate::handles::POLICY_MIRROR;
    use permguard_decisions::stream::DECISIONS_SHIP;
    use permguard_events::stream::{EVENTS_IMPORT, EVENTS_SHIP};
    use permguard_host::tasks::contracts::ContractRole;
    use permguard_host_core::manifest::TaskType;

    /// A configuration that states nothing: every setting at its default.
    fn config() -> permguard_core::Config {
        permguard_core::Config::from_layers(
            permguard_core::BuildSettings::new("0.0.0-test", "2026", "Test Holder"),
            [] as [&str; 0],
            permguard_core::config::Layers::new(),
        )
        .expect("the defaults build a configuration")
    }

    /// The task contracts this plane registers, version 1 (WP-4.4, owner decision).
    #[test]
    fn the_plane_declares_its_task_contracts() {
        let declaration = super::declaration(&config());
        let contracts: Vec<(TaskType, ContractRole)> = declaration
            .tasks()
            .iter()
            .map(|(contract, side)| {
                assert_eq!(contract.version, 1);
                (contract.task_type, *side)
            })
            .collect();
        assert_eq!(
            contracts,
            vec![
                (POLICY_MIRROR.task_type, ContractRole::Provider),
                (DECISIONS_SHIP.task_type, ContractRole::Consumer),
                (EVENTS_SHIP.task_type, ContractRole::Consumer),
                (EVENTS_IMPORT.task_type, ContractRole::Provider),
            ]
        );
    }

    struct NoSweep;

    impl permguard_host::gc::GcJob for NoSweep {
        fn plan(
            &self,
            _: &permguard_core::authz::Resource,
        ) -> Result<permguard_host_core::operations::host::Report, permguard_host::gc::GcError>
        {
            Ok(permguard_host_core::operations::host::Report::default())
        }

        fn run(
            &self,
            _: &permguard_core::authz::Resource,
            _: &str,
        ) -> Result<permguard_host_core::operations::host::Report, permguard_host::gc::GcError>
        {
            Ok(permguard_host_core::operations::host::Report::default())
        }
    }

    /// WP-7.11b: the plane declares the object sweep, so its registration provides it to the
    /// Operations API.
    #[test]
    fn the_plane_provides_the_object_sweep() {
        let jobs = std::sync::Arc::new(permguard_host::gc::Jobs::default());
        let host = permguard_host::composition::Host::builder()
            .contracts(permguard_host::membership::contracts::contracts())
            .gc_jobs(std::sync::Arc::clone(&jobs))
            .build();
        let registration = host
            .register(super::declaration(&config()))
            .expect("registered");
        assert!(
            registration
                .provide_gc_job(permguard_host::gc::OBJECTS, std::sync::Arc::new(NoSweep))
                .expect("declared")
        );
        let (plane, _) = jobs
            .get(permguard_host::gc::OBJECTS, None, None)
            .expect("provided");
        assert_eq!(plane, crate::PLANE);
    }
}
