// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What this plane declares to the Host, and the handles it gets back (WP-2.1, P1).
//!
//! | Declared                              | Handle                           | Used by                        |
//! | ------------------------------------- | -------------------------------- | ------------------------------ |
//! | signs `DecisionBatchV1`               | `Signer<DecisionBatchV1>`        | the decision shipper, the JWKS |
//! | signs `EventBatchV1`                  | `Signer<EventBatchV1>`           | the event shipper              |
//! | audit schema [`DataPlaneAudit`]       | `AuditHandle<DataPlaneAudit>`    | decisions, mirrors             |
//! | zone keys `decision.commitment`       | `ZoneHandle`                     | input tags, per ledger         |
//! | zone keys `audit.pseudonym`           | `ZoneHandle`                     | decision subjects, per zone    |
//! | produces `data/decisions` (WP-6.1)    | `StreamProducer`                 | the decision log               |
//! | task contracts (WP-4.4)               | none                             | approval's task capability     |
//!
//! The plane never sees a key manager, the audit recorder, the secret store, a root or a key's
//! bytes: only these (WP-3.3 for the zone keys).

use std::sync::Arc;

#[cfg(any(feature = "decision-evidence", feature = "event-evidence"))]
use permguard_core::identifier::HostId;
use permguard_core::keys::PublicSet;
use permguard_core::{Config, PlaneContext};
use permguard_host::composition::{
    AuditHandle, AuditSchema, DATA_ATTEST, DecisionBatchV1, Declaration, EventBatchV1,
    Registration, RingCustody, TenantsHeld,
};
#[cfg(feature = "decision-evidence")]
use permguard_host::secrets::ZonePurpose;

use permguard_host::spaces::rules::{Meanwhile, StorageRules, Told};

use crate::PLANE;

/// Every action this plane records to the audit trail.
pub struct DataPlaneAudit;

impl AuditSchema for DataPlaneAudit {
    const NAME: &'static str = "data-plane.v1";
    const ACTIONS: &'static [&'static str] = &[
        "authz.decision",
        "authz.quarantine_opened",
        "authz.quarantine_closed",
        "ledger.synchronized",
        "mirror.tombstoned",
        "mirror.restored",
        "mirror.reaped",
    ];
}

/// This plane's audit handle.
pub type Audit = AuditHandle<DataPlaneAudit>;

/// The Data Plane's part in a backup and in a restore. It stays at work while a backup is taken: its
/// rounds confirm the fences it serves under, and it spools the evidence it ships. A mirror it changes
/// then is another state of its ledger, and a restore starts it at once: what it holds, its Control
/// Plane has.
pub const STORAGE: StorageRules = StorageRules {
    issued_outside_the_barrier_in_a_tenant: &[],
    signed_again: &[],
    meanwhile: &[
        FENCES,
        #[cfg(any(feature = "decision-evidence", feature = "event-evidence"))]
        permguard_stream::engine::producer::meanwhile::PRODUCED,
    ],
    awaits_reconcile: false,
    layouts: &[],
    documents: &[],
};

/// The fences a Data Plane holds of its coordinator, replaced at each round. A later one is no other
/// state: those of a process that stopped serve nothing until a round confirms them again.
const FENCES: Meanwhile = Meanwhile {
    below: "data/fences/",
    told: |written| {
        (!written.path.contains('/') && permguard_mirror::fences::reads(written.at))
            .then_some(Told::Refreshed)
    },
};

/// What this plane declares to the Host under `config`: its ring when the configuration enables it,
/// the zone keys of input tags and of the
/// subjects' pseudonyms, and the decision stream it produces, only when the decision log is on, so
/// a plane that keeps no log MACs under nothing (WP-3.3) and appends to no stream (WP-6.1); the
/// event stream only when it serves the temporal interface (WP-6.2a).
pub(crate) fn declaration(config: &Config) -> Declaration {
    // The artifacts of the `data.attest` ring, whatever this build records: the ring's public
    // set is this plane's, and a signed response is the decision path's.
    let declaration = if config.data_signing_keys_enabled() {
        Declaration::new(PLANE).keeps_ring(DATA_ATTEST, RingCustody::Credential)
    } else {
        Declaration::new(PLANE).turns_ring_off(DATA_ATTEST)
    };
    let declaration = declaration
        .signs::<DecisionBatchV1>()
        .signs::<EventBatchV1>()
        .signs::<permguard_host::composition::DecisionResponseV1>()
        .audits::<DataPlaneAudit>()
        // A mirror a hold names is never reaped (WP-7.2 follow-up, WP-7.3c).
        .reads_holds()
        // Which batches of the history its Host imports it keeps (Tenants on the volume).
        .receives_imports()
        .holds_tenants(TenantsHeld::All)
        // Its state is a mirror and the evidence it has not shipped yet, on its own disk.
        .keeps_files_alone()
        .storage(STORAGE);
    // The task contracts this plane takes part in as a member (WP-4.4, owner decision), each only
    // in a build that carries its capability; the member's Host consumes `events.import` itself
    // (WP-6.2c1).
    let declaration = sync_contract(declaration);
    let declaration = decision_contract(declaration);
    let declaration = event_contract(declaration);
    let declaration = event_reads(declaration, config);
    let declaration = decision_keys(declaration, config);
    let declaration = decision_spool(declaration, config);
    // The streams of the evidence this build carries, enabled or not, each with the side that keeps
    // it: a Plane that writes one keeps in its space what is brought to it of the same stream, and
    // the Operations API lists every stream of a Host by its two sides.
    #[cfg(any(feature = "decision-evidence", feature = "event-evidence"))]
    let declaration =
        crate::plane::streams(config)
            .into_iter()
            .fold(declaration, |declaration, stream| {
                let name = stream.stream.clone();
                declaration
                    .stream(stream)
                    .keeps_stream_side(name, permguard_host::streams::Role::Consumer)
            });
    declaration
}

/// The membership kinds this plane takes part in under `config`, from the contracts it
/// declares (iteration 05, decision C9): what its discovery document says.
pub fn memberships(config: &Config) -> permguard_host::composition::PlaneMemberships {
    declaration(config).memberships()
}

/// The spool of the decision log, what `spool_headroom` and the declared outage are judged by, when
/// the configuration keeps the log.
fn decision_spool(declaration: Declaration, config: &Config) -> Declaration {
    #[cfg(feature = "decision-evidence")]
    if config.log_enabled() {
        return declaration.spools(permguard_host::composition::Spool {
            gauge: crate::decisions::measure::SPOOL_BYTES,
            bytes: config.log_spool_bytes(),
            age: config.log_spool_age(),
        });
    }
    #[cfg(not(feature = "decision-evidence"))]
    let _ = config;
    declaration
}

/// The member side of `policy.mirror`, in a build that runs the round.
fn sync_contract(declaration: Declaration) -> Declaration {
    #[cfg(feature = "sync")]
    let declaration = declaration.task(
        &permguard_sync::POLICY_MIRROR,
        permguard_host::tasks::contracts::ContractRole::Consumer,
    );
    declaration
}

/// The provider side of `decisions.ship`, in a build that keeps the decision log.
fn decision_contract(declaration: Declaration) -> Declaration {
    #[cfg(feature = "decision-evidence")]
    let declaration = declaration.provides_task(permguard_decisions::stream::DECISIONS_SHIP_SIGNED);
    declaration
}

/// The provider side of `events.ship`, in a build that serves the temporal interface.
fn event_contract(declaration: Declaration) -> Declaration {
    #[cfg(feature = "event-evidence")]
    let declaration = declaration.provides_task(permguard_events::stream::EVENTS_SHIP_SIGNED);
    declaration
}

/// The event stream this plane reads as its Host consumes it: a shared mode decides on the origins
/// the Host imports (WP-6.2c2b1).
#[cfg(feature = "event-evidence")]
fn event_reads(declaration: Declaration, config: &Config) -> Declaration {
    if crate::temporal::served(config) && config.events_pull_mode().is_shared() {
        declaration.reads_stream(permguard_events::stream::STREAM)
    } else {
        declaration
    }
}

/// A build with no temporal interface reads no event stream.
#[cfg(not(feature = "event-evidence"))]
fn event_reads(declaration: Declaration, _: &Config) -> Declaration {
    declaration
}

/// The zone keys the decision log's records are written under, when the log is on.
#[cfg(feature = "decision-evidence")]
fn decision_keys(declaration: Declaration, config: &Config) -> Declaration {
    if config.log_enabled() {
        declaration
            .uses_zone_key(ZonePurpose::DecisionCommitment)
            .uses_zone_key(ZonePurpose::AuditPseudonym)
    } else {
        declaration
    }
}

/// A build with no decision log declares no zone key.
#[cfg(not(feature = "decision-evidence"))]
fn decision_keys(declaration: Declaration, _: &Config) -> Declaration {
    declaration
}

fn registration(context: &PlaneContext<'_>) -> Option<Arc<Registration>> {
    context.handles::<Registration>()
}

/// Makes `receipt` decide which batches of the history its Host imports over `events.import` are
/// kept (Tenants on the volume, Filed on receipt); said in the log when the Host refuses it, every
/// batch then refused, never kept unchecked.
pub(crate) fn receive_imports(
    context: &PlaneContext<'_>,
    receipt: Arc<dyn permguard_host::composition::RunReceipt>,
) {
    let Some(registration) = registration(context) else {
        return;
    };
    if let Err(error) = registration.receive_imports(receipt) {
        tracing::error!(
            event.name = "stream.import_receipt_unserved",
            component = crate::COMPONENT,
            error = %error,
            "this plane cannot decide which imported history its Host keeps: every batch is \
             refused until it does"
        );
    }
}

/// This Plane's data in its space, `spaces/<plane_id>/data/`, where its mirrors and its zone keys
/// witnesses live by tenant (`req1-iam-community.md` Files on the volume, Tenants on the volume):
/// `None` when the Host gives it no space on a volume, and then it holds no mirror.
pub(crate) fn data_dir(context: &PlaneContext<'_>) -> Option<std::path::PathBuf> {
    let registration = registration(context)?;
    match registration.state_dir() {
        Ok(Some((data, _))) => Some(data.path().to_path_buf()),
        Ok(None) => None,
        Err(error) => {
            tracing::error!(
                event.name = "data_plane.space_unavailable",
                component = crate::COMPONENT,
                error = %error,
                "this Plane's data in its space could not be opened: it holds no mirror"
            );
            None
        }
    }
}

#[cfg(feature = "sync")]
/// The plane id of this Plane's space in the Host's registry: empty when the Host keeps none.
pub(crate) fn plane_id(context: &PlaneContext<'_>) -> String {
    registration(context)
        .and_then(|registration| {
            registration
                .space()
                .map(|space| space.plane_id().to_string())
        })
        .unwrap_or_default()
}

#[cfg(feature = "sync")]
/// This Plane's data by tenant in its space, which a replica's cleanup removes whole: none when
/// the Host composes no volume.
pub(crate) fn tenant_data(
    context: &PlaneContext<'_>,
) -> Option<permguard_host::composition::TenantData> {
    registration(context).and_then(|registration| registration.tenant_data())
}

#[cfg(feature = "sync")]
#[cfg(feature = "local-ledger")]
/// The Host's holds (WP-7.3c), for the mirrors' reap: none for a plane no Host registered, which
/// has no holds to keep; unavailable for a registered plane handed none, which then reaps nothing.
pub(crate) fn holds(context: &PlaneContext<'_>) -> crate::mirrors::round::Holds {
    match registration(context) {
        None => crate::mirrors::round::Holds::None,
        Some(registration) => registration.holds().map_or(
            crate::mirrors::round::Holds::Unavailable,
            crate::mirrors::round::Holds::Store,
        ),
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

#[cfg(feature = "sync")]
/// The member side of `policy.mirror` (WP-7.2a): the tasks this Host holds and a session on
/// each, when the Host holds memberships.
pub(crate) fn mirror_tasks(
    context: &PlaneContext<'_>,
) -> Option<Arc<dyn permguard_host::tasks::member::MemberTasks>> {
    registration(context)?.member_tasks()
}

/// The audit handle, when an audit recorder is composed.
pub(crate) fn audit(context: &PlaneContext<'_>) -> Option<Audit> {
    registration(context)?
        .audit::<DataPlaneAudit>()
        .ok()
        .flatten()
}

#[cfg(feature = "decision-evidence")]
/// The decision batch signer, when the plane's signing ring is composed.
pub(crate) fn decision_signer(
    context: &PlaneContext<'_>,
) -> Option<Arc<dyn permguard_decisions::envelope::BatchSigner>> {
    let signer = registration(context)?
        .signer::<DecisionBatchV1>()
        .ok()
        .flatten()?;
    Some(Arc::new(signer))
}

/// The decision response signer, when the plane's signing ring is composed (WP-6.6b).
pub(crate) fn response_signer(
    context: &PlaneContext<'_>,
) -> Option<permguard_host::composition::Signer<permguard_host::composition::DecisionResponseV1>> {
    registration(context)?
        .signer::<permguard_host::composition::DecisionResponseV1>()
        .ok()
        .flatten()
}

#[cfg(feature = "event-evidence")]
/// The event batch signer, when the plane's signing ring is composed.
pub(crate) fn event_signer(
    context: &PlaneContext<'_>,
) -> Option<Arc<dyn permguard_events::envelope::BatchSigner>> {
    let signer = registration(context)?
        .signer::<EventBatchV1>()
        .ok()
        .flatten()?;
    Some(Arc::new(signer))
}

/// This plane's public set, to publish, when its signing ring is composed.
pub fn public_keys(context: &PlaneContext<'_>) -> Option<Arc<dyn PublicSet>> {
    let signer = registration(context)?
        .signer::<DecisionBatchV1>()
        .ok()
        .flatten()?;
    Some(Arc::new(signer))
}

/// An audit handle over `recorder`, for a test that needs one without composing a server.
#[cfg(test)]
pub(crate) fn audit_for_tests(recorder: permguard_core::AuditRecorder) -> Audit {
    permguard_host::composition::Host::builder()
        .contracts(permguard_host::membership::contracts::contracts())
        .audit(recorder)
        .build()
        .register(Declaration::new(PLANE).audits::<DataPlaneAudit>())
        .ok()
        .and_then(|registration| registration.audit::<DataPlaneAudit>().ok().flatten())
        .unwrap_or_else(|| unreachable!("a declared schema with a composed recorder"))
}

#[cfg(feature = "decision-evidence")]
/// The producer of the decision stream, when the Host composes a stream engine and the log is on
/// (WP-6.1).
pub(crate) fn decision_producer(
    context: &PlaneContext<'_>,
) -> Option<permguard_host::composition::StreamProducer> {
    registration(context)?
        .stream_producer(permguard_decisions::stream::STREAM)
        .ok()
        .flatten()
}

#[cfg(feature = "event-evidence")]
/// The Host's producer of the event stream, when this plane serves the temporal interface and an
/// engine is composed (WP-6.2a).
pub(crate) fn event_producer(
    context: &PlaneContext<'_>,
) -> Option<permguard_host::composition::StreamProducer> {
    registration(context)?
        .stream_producer(permguard_events::stream::STREAM)
        .ok()
        .flatten()
}

#[cfg(feature = "event-evidence")]
/// The Host's consumer of the event stream, when this plane decides on imported history and an
/// engine is composed (WP-6.2c2b1).
pub(crate) fn event_consumer(
    context: &PlaneContext<'_>,
) -> Option<permguard_host::composition::StreamConsumer> {
    registration(context)?
        .stream_consumer(permguard_events::stream::STREAM)
        .ok()
        .flatten()
}

#[cfg(any(feature = "decision-evidence", feature = "event-evidence"))]
/// This Host's `host_id`, when the composition knows it: what the decision stream is named by.
pub(crate) fn host_id(context: &PlaneContext<'_>) -> Option<HostId> {
    registration(context)?.host_id()
}

#[cfg(feature = "decision-evidence")]
/// The space this Plane runs in: what its spool is measured under, apart from another Data Plane's
/// of the same Host. `None` for a plane no Host registered in a space.
pub(crate) fn space_id(context: &PlaneContext<'_>) -> Option<permguard_host_core::ids::PlaneId> {
    Some(registration(context)?.space()?.plane_id())
}

/// Where this Plane counts its decisions and events for its Host's Inventory report: the Host's
/// counters and this Plane's space. `None` for a plane no Host registered in a space, or a Host
/// that counts nothing.
pub(crate) fn usage(
    context: &PlaneContext<'_>,
) -> Option<(std::sync::Arc<permguard_host::inventory::Counted>, [u8; 16])> {
    let plane_id = *registration(context)?.space()?.plane_id().as_bytes();
    let counted = context.extension::<permguard_host::inventory::Counted>()?;
    Some((counted, plane_id))
}

/// Where this Plane publishes what its space holds for its Host's Inventory report: the Host's
/// holdings and this Plane's space. `None` for a plane no Host registered in a space, or a Host
/// that reports nothing.
pub(crate) fn holdings(
    context: &PlaneContext<'_>,
) -> Option<(
    std::sync::Arc<permguard_host::inventory::SpaceHoldings>,
    [u8; 16],
)> {
    let plane_id = *registration(context)?.space()?.plane_id().as_bytes();
    let holdings = context.extension::<permguard_host::inventory::SpaceHoldings>()?;
    Some((holdings, plane_id))
}

#[cfg(feature = "decision-evidence")]
/// The zone keys of every purpose this plane declared, as a reader it keeps: each call answers
/// the handle the Host holds then (iteration 05, decision C11), `None` without one. `None` for a
/// plane no Host registered.
pub(crate) fn zone_keys(context: &PlaneContext<'_>) -> Option<crate::decisions::host::HeldKeys> {
    let registration = registration(context)?;
    Some(Box::new(move |purpose| {
        registration.zone_key(purpose).ok().flatten()
    }))
}

#[cfg(test)]
mod tests {
    use permguard_host::audit::{DATA, REGISTRY};
    use permguard_host::composition::AuditSchema as _;

    use super::DataPlaneAudit;

    /// The Host refuses an action its registry does not name, which would fail the Plane's call.
    #[test]
    fn every_action_of_the_schema_is_registered_with_the_host_under_this_plane() {
        for action in DataPlaneAudit::ACTIONS {
            let schema = REGISTRY
                .iter()
                .find(|schema| schema.action == *action)
                .unwrap_or_else(|| panic!("`{action}` is not registered with the Host"));
            assert_eq!(schema.root, DATA, "{action}");
        }
        // What a round records of a reap candidacy (WP-7.2d) is the schema's.
        for action in ["mirror.tombstoned", "mirror.restored", "mirror.reaped"] {
            assert!(DataPlaneAudit::ACTIONS.contains(&action), "{action}");
        }
    }
}

#[cfg(test)]
mod task_contract_tests {
    #![allow(clippy::expect_used)]

    use permguard_decisions::stream::DECISIONS_SHIP;
    use permguard_events::stream::EVENTS_SHIP;
    use permguard_host::tasks::contracts::ContractRole;
    use permguard_host_core::manifest::TaskType;

    /// The task contracts this plane registers, version 1 (WP-4.4, owner decision).
    #[test]
    fn the_plane_declares_its_task_contracts() {
        let declaration = super::declaration(&permguard_core::Config::default());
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
                (
                    permguard_sync::POLICY_MIRROR.task_type,
                    ContractRole::Consumer
                ),
                (DECISIONS_SHIP.task_type, ContractRole::Provider),
                (EVENTS_SHIP.task_type, ContractRole::Provider),
            ]
        );
    }
}
