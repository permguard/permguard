// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard restore reconcile` (`req1-iam-community.md` Restore and clone): each space a `dr`
//! restore left awaiting it, its security mutations past the snapshot replayed from its trails at
//! the Audit Plane, the server stopped.
//!
//! ```text
//! Audit Plane   the Host's trails (`audit hosts <host_id>`), each of an awaiting space exported,
//!               at the active Audit Plane and at each one of its `history`, through the handovers
//! judged        restore::reconcile: verified by their seals with the Host's keys, S+1 … S+n proved
//! applied       one operation of the mutation transaction per space: every mutation once, the
//!               counter raised to the watermark, the space settled in the marker; of a mutation past
//!               the last number proved, only what it takes away
//! ```
//!
//! | Outcome              | The space                                                              |
//! | -------------------- | ---------------------------------------------------------------------- |
//! | proved               | `reconciled`: its Plane serves at its next start                        |
//! | `not_ready`          | still awaiting: a mutation this build does not decode, or that the restored state refuses |
//! | `recovery_uncertain` | not proved: a missing number, a fork, a trail not shown to be the snapshot's, an Audit Plane that does not answer or shows less of a trail than the Host wrote: still awaiting, unless `--accept-risk` names why and `--operator` who: then `risk_accepted`, a new epoch opened, never shown as reconciled |
//! | `risk_planned`       | under `regulated`, the same recorded as a plan: another operator approves it, and the space is judged again then |
//!
//! Accepting a risk gives up only what is not proved: the numbers proved are applied, the revocations
//! past them too, and every other number held is named as not applied, in the answer and in the
//! record, with what reconcile found beside the operator's reason.
//!
//! The export is read with the configured credential, which holds `audit.read` on
//! `plane/audit/*`: a token of the Audit Plane, never one of the Plane being restored. A restored
//! Authority Plane issues no token until it is reconciled, so its own space is read with the
//! recovery principal's certificate, which the Audit Plane admits for that export alone (D-892).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;

use permguard_client::audit::AuditClient;
use permguard_core::authz::Resource;
use permguard_core::codes;
use permguard_core::identifier::{HostId, Kind, PermguardId, Tenant, Uuid};
use permguard_core::security::{Gap, MutationRegistry, SecuritySeq, Taken};
use permguard_host::audit::checkpoint::Keys;
use permguard_host::membership::security::Recorded;
use permguard_host::membership::store::MemberStore;
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{
    Applied, Applying, Begin, Engine, Failure as Refused, MutationError,
};
use permguard_host::registration::registrar::{Change, RegistrationStore, Unproved};
use permguard_host::restore::reconcile::{
    self, Answers, Exported, Finding, Found, Numbered, Outcome, Segment, Shortfall, Snapshot,
    Standing,
};
use permguard_host::restore::{
    self, Awaiting, RestoreStore, RiskPlan, Settled, Settlement, VolumeRestore,
};
use permguard_host::spaces::{Space, SpaceStore as _, Spaces, VolumeSpaces};
use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::volume::Volume;
use permguard_objects::digest::Digest;

use super::host::{audit_offline, hold, open_identity, render_json, volume_of};
use super::offline_ops::server_config_of;
use crate::args::Globals;
use crate::failure::Failure;
use crate::trace::Trace;

/// What reconcile answers of one space.
#[derive(Debug, Default, Serialize)]
struct SpaceReport {
    plane_id: String,
    identifier: String,
    /// `reconciled`, `risk_accepted`, `risk_planned`, `not_ready` or `recovery_uncertain`.
    state: &'static str,
    /// The last `security_seq` it holds once settled, `<epoch>.<number>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    watermark: Option<String>,
    /// The security mutations replayed: those proved, and the revocations past them.
    replayed: usize,
    /// What reconcile found of a space it could not prove whole: its code, and in words in `why`.
    #[serde(skip_serializing_if = "Option::is_none")]
    finding: Option<&'static str>,
    /// The last number proved of such a space; none when no number is.
    #[serde(skip_serializing_if = "Option::is_none")]
    proved: Option<String>,
    /// Every number past the last proved applied in what it takes away, each with what it recorded:
    /// counted in `replayed` with those proved.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    applied_past: Vec<String>,
    /// Every number held past the last proved and not applied, each with what it recorded.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    not_applied: Vec<String>,
    /// What reconcile could not write back as it was recorded and why, each named: a rotation or a
    /// reset after the snapshot, whose private half no trail holds (the operator rotates again), a
    /// key revoked that the restored Host never held, a deletion applied as a suspension.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unreplayable: Vec<String>,
    /// Of the Authority Plane's space once it is settled, what neither the snapshot nor the trail
    /// holds, and what to do about it: [`CERTIFICATES_NOT_KNOWN_AGAIN`].
    #[serde(skip_serializing_if = "Option::is_none")]
    not_known_again: Option<&'static str>,
    /// Each Audit Plane asked that did not answer, whatever it leaves of the space's state; none is
    /// when which they are could not be read, and `why` says that.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    not_answering: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<String>,
    /// Why the risk is accepted, as the operator said.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    /// Under `regulated`, the plan another operator approves: `restore reconcile approve <plan>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<String>,
    /// Who planned it.
    #[serde(skip_serializing_if = "Option::is_none")]
    planned_by: Option<String>,
}

/// What an Authority Plane restored from a snapshot does not know again, and what to do (D-047).
/// A record of a certificate is written with its first token, in no trail: of one made after the
/// snapshot nothing is left to replay, until the certificate gets another token.
const CERTIFICATES_NOT_KNOWN_AGAIN: &str = "a certificate that got its first token after the \
    snapshot is not known again until it gets another one: a CRL that lists it refuses it as \
    before, but its key is not denied under another certificate; give a new key to whoever had a \
    certificate revoked since the snapshot, and revoke a Host with `permguard authority revocations \
    revoke-host`";

/// What `space`, settled, does not know again: an Authority Plane's alone.
fn not_known_again(space: Option<&Space>) -> Option<&'static str> {
    (space?.kind() == Kind::AuthorityPlane).then_some(CERTIFICATES_NOT_KNOWN_AGAIN)
}

/// What the Audit Planes hold of the Host's trails.
#[derive(Default)]
struct Fetched {
    /// The trails, by the space that wrote them and their name.
    trails: BTreeMap<(String, String), Vec<Segment>>,
    /// What each Audit Plane shows missing of them, by the space that wrote them; `None` for a
    /// trail it names by a digest nothing else it answers has: it may be of any space.
    shortfalls: Vec<(Option<String>, Shortfall)>,
    /// The Audit Planes that answered which trails they hold.
    answered: Vec<String>,
    /// Those that did not.
    not_answering: Vec<String>,
    /// Of them, those the Host no longer shipped to when the snapshot was taken: each bears on a
    /// space only where something else is missing of it.
    before: Vec<Shortfall>,
    /// The spaces whose trails were listed and not asked for: none of those awaiting.
    others: std::collections::BTreeSet<String>,
}

/// What reconcile does with a space whose completeness cannot be proved, besides reporting it
/// `recovery_uncertain` (`req1-iam-community.md` Restore and clone; D-890).
pub enum Settling {
    /// `--accept-risk` and `--operator`: settled `risk_accepted` at once, recorded with who and
    /// why, outside `regulated`.
    Accept { reason: String, operator: String },
    /// The same under `regulated`, whose `operations.dual_control` asks a second operator: a plan
    /// naming the space, what reconcile found, the last number proved, why and who, which another
    /// operator approves.
    Plan { reason: String, operator: String },
    /// `restore reconcile approve <plan> --operator`: the plan's space judged again, and settled as
    /// `risk_accepted` when it is still as planned, by an operator other than the one who planned it.
    Approve { plan: [u8; 16], operator: String },
}

/// `--accept-risk` and `--operator`, both or neither: a plan under `operations.dual_control`,
/// which `regulated` requires, that a second operator approves; accepted at once without it.
pub fn settling(
    config: &permguard_core::Config,
    accept_risk: Option<String>,
    operator: Option<String>,
) -> Result<Option<Settling>, Failure> {
    let (reason, operator) = match (accept_risk, operator) {
        (None, None) => return Ok(None),
        (Some(reason), Some(operator))
            if !reason.trim().is_empty() && !operator.trim().is_empty() =>
        {
            (reason, operator)
        }
        _ => {
            return Err(Failure::usage(
                "--accept-risk names why completeness could not be proved, and --operator who \
                 confirms it: both, or neither",
            ));
        }
    };
    // Each is recorded whole: one no record holds would refuse the settlement it is given for.
    for (flag, text, most) in [
        ("--accept-risk", &reason, restore::MAX_REASON),
        ("--operator", &operator, restore::MAX_OPERATOR),
    ] {
        if text.len() > most {
            return Err(Failure::usage(format!(
                "{flag} is {} bytes long: at most {most}",
                text.len()
            )));
        }
    }
    Ok(Some(
        if config
            .assurance()
            .requires(permguard_core::assurance::Control::OperationsDualControl)
        {
            Settling::Plan { reason, operator }
        } else {
            Settling::Accept { reason, operator }
        },
    ))
}

/// `restore reconcile approve <plan> --operator <name>`: the plan `plan` names, approved.
pub fn approving(plan: &str, operator: String) -> Result<Settling, Failure> {
    let plan = Uuid::parse(plan).ok_or_else(|| {
        Failure::usage(format!(
            "`{plan}` is not a plan: the UUID `restore reconcile --accept-risk` answered"
        ))
    })?;
    if operator.trim().is_empty() {
        return Err(Failure::usage("--operator names who approves the plan"));
    }
    if operator.len() > restore::MAX_OPERATOR {
        return Err(Failure::usage(format!(
            "--operator is {} bytes long: at most {}",
            operator.len(),
            restore::MAX_OPERATOR
        )));
    }
    Ok(Settling::Approve {
        plan: *plan.as_bytes(),
        operator,
    })
}

/// A Host restored as `dr`, opened offline on its backend: what reconcile judges and settles each
/// awaiting space with, the same on a volume and on `postgresql-s3`.
struct Restored<'a> {
    engine: &'a dyn Engine,
    /// The trails restored with it.
    audit: &'a permguard_host::audit::Engine,
    marker_store: &'a dyn RestoreStore,
    marker: restore::Marker,
    spaces: Spaces,
    host_id: HostId,
    keys: Keys,
    /// The stopped Plane's stores of a space, which its mutations are written back into.
    /// The Host's own space is `None`.
    stores: &'a dyn Fn(Option<&Space>) -> Result<Stores, Failure>,
}

/// `restore reconcile` on a volume.
pub fn reconcile_command(
    globals: &Globals,
    server_config: Option<&Path>,
    keys: &[PathBuf],
    settling: Option<Settling>,
    trace: &Trace,
) -> Result<(), Failure> {
    // Reconcile is no operator's plan: under dual control it proves what the Audit Plane holds as
    // anywhere else, and only accepting a risk asks a second operator (D-890).
    let config = server_config_of(server_config)?;
    let volume = volume_of(globals)?;
    let held = hold(&volume, trace)?;
    let store = VolumeRestore(&held);
    restored(&store)?;
    let spaces = VolumeSpaces::new(&held)
        .load()
        .map_err(Failure::unavailable)?
        .unwrap_or_default();

    // The mutation transaction, its records in the Host's trail; the identity opened as a restore
    // run opens it, its `BOOT` put back, since the next start takes a new one.
    let found_boot = restore::previous_boot(&held).map_err(Failure::unavailable)?;
    let opened = Arc::new(open_identity(&held, server_config)?);
    if let Some(found) = &found_boot {
        restore::put_back_boot(&held, found).map_err(Failure::unavailable)?;
    }
    let custodian = super::host::custodian(&held, server_config)?;
    let mut verified = permguard_host::audit::verify::volume_keys(held.host().path())
        .map_err(Failure::unavailable)?;
    kept_apart(&mut verified, &opened, keys)?;
    let time = Arc::new(permguard_host::time::TimeGuard::system(
        config.time_max_clock_skew(),
    ));
    let audit = Arc::new(audit_offline(&held, &opened, Some(&time))?);
    let mutations = permguard_host::operations::mutation::Mutations::open(
        &held,
        Arc::clone(&audit) as Arc<dyn permguard_host::operations::mutation::Projection>,
        Arc::clone(&time),
    )
    .map_err(|error| Failure::unavailable(format!("opening the mutation journal: {error}")))?;
    // A settlement a crash stopped is finished or given up first: until then no mutation of its
    // space takes a number, whether or not the marker shows the space settled.
    mutations
        .recover(&restore::Restores(&store))
        .map_err(|error| Failure::unavailable(format!("recovering the restore: {error}")))?;
    let Some(marker) = awaited(&store, globals, trace)? else {
        return Ok(());
    };
    // The Host's rings, opened as a restore run opens them, a revocation an earlier run stopped
    // inside finished or undone first: the Host's own records revoke keys in them.
    let rings = permguard_offline::volume::rings(
        &config,
        &held,
        opened.host_id(),
        Some(Arc::clone(&opened) as Arc<dyn permguard_host::keys::ring::Binder>),
        &custodian,
        Arc::clone(&time),
    )
    .map_err(|error| Failure::unavailable(format!("the key rings: {error:#}")))?;
    mutations
        .recover(&permguard_host::keys::ring::Rings(&rings))
        .map_err(|error| Failure::unavailable(format!("recovering the key rings: {error}")))?;
    let stores = |space: Option<&Space>| match space {
        Some(space) => volume_stores(&held, space),
        None => Ok(Stores::Host(permguard_host::restore::host::State {
            held: Arc::new(
                permguard_host::authz::held::files::FileHeld::open(&held).map_err(|error| {
                    Failure::unavailable(format!(
                        "what the Host holds of the Authority Plane: {error}"
                    ))
                })?,
            ),
            rings: rings.clone(),
            remove_space: Arc::new({
                let root = held.root().to_path_buf();
                move |plane_id, published| {
                    permguard_host::spaces::remove_on_volume(
                        &root,
                        &super::offline_ops::plane_rules(),
                        plane_id,
                        published,
                    )
                }
            }),
        })),
    };
    let reports = settle_all(
        globals,
        Restored {
            engine: &mutations,
            audit: &audit,
            marker_store: &store,
            marker,
            spaces,
            host_id: opened.host_id(),
            keys: verified,
            stores: &stores,
        },
        settling.as_ref(),
        trace,
    );
    drop(mutations);
    drop(held);
    answer(reports?, globals, trace)
}

/// `restore reconcile` on `postgresql-s3` (`req1-iam-community.md` CL Storage backends,
/// "reconciliation on these backends as on a volume"): the Host's lease taken as the fence under
/// a holder of the command's own, refused while an instance holds it (D-646); the shared Host
/// opened offline; the same judgement and the same settling, the counter continued on the space's
/// `permguard_security_seq` row, every unit of work held to the fence, the marker written under
/// it; the lease released at the end.
#[cfg(feature = "shared-backend")]
pub fn reconcile_shared(
    globals: &Globals,
    server_config: Option<&Path>,
    keys: &[PathBuf],
    settling: Option<Settling>,
    trace: &Trace,
) -> Result<(), Failure> {
    // Before the fence, whose taking raises the lease's generation.
    let backend = super::shared::SharedBackend::connect_to_every_space(server_config, trace)?;
    let holder = format!("reconcile/{}", Uuid::from_bytes(rand16()?));
    let fence = permguard_host_postgres_s3::restore::Fence::take(
        &backend.connected,
        &holder,
        FENCE_LIFETIME,
    )
    .map_err(|error| Failure::unavailable(format!("{error:#}")))?
    .ok_or_else(|| {
        Failure::usage(format!(
            "the Host's lease on the `{}` backend is held: stop every instance of the Host, \
                 or wait for a restore planned under another fence to expire",
            backend.shared.backend
        ))
    })?;
    let guard = fence.guard();
    let reconciled = reconciled_shared(globals, backend, &fence, keys, settling.as_ref(), trace);
    drop(guard);
    let released = fence.release();
    let reports = reconciled?;
    released.map_err(|error| Failure::unavailable(format!("{error:#}")))?;
    match reports {
        Some(reports) => answer(reports, globals, trace),
        None => Ok(()),
    }
}

/// How long the command's fence lasts, renewed by nothing: a reconcile ends well within it.
#[cfg(feature = "shared-backend")]
const FENCE_LIFETIME: std::time::Duration = std::time::Duration::from_secs(600);

#[cfg(feature = "shared-backend")]
fn rand16() -> Result<[u8; 16], Failure> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Failure::internal("no randomness for the fence's holder"))?;
    Ok(bytes)
}

#[cfg(feature = "shared-backend")]
fn reconciled_shared(
    globals: &Globals,
    backend: super::shared::SharedBackend,
    fence: &permguard_host_postgres_s3::restore::Fence,
    keys: &[PathBuf],
    settling: Option<&Settling>,
    trace: &Trace,
) -> Result<Option<Vec<SpaceReport>>, Failure> {
    let marker_store = fence.marker();
    let Some(marker) = awaited(marker_store.as_ref(), globals, trace)? else {
        return Ok(None);
    };
    let host = backend.open()?;
    // Reconcile is not an incarnation of the Host: the start its open recorded is put back.
    host.put_back_start()?;
    let spaces = host.spaces()?;
    let mut verified = Keys::default();
    for ring in host.rings(false)? {
        if ring.id() == permguard_host_core::rings::HOST_OPERATIONS {
            let document = ring
                .export_document()
                .map_err(|error| Failure::unavailable(format!("{}: {error}", ring.id())))?;
            verified.absorb(
                Keys::from_document(&document).map_err(Failure::unavailable)?,
                "this Host's ring",
            );
        }
    }
    kept_apart(&mut verified, &host.identity, keys)?;
    if verified.is_empty() {
        return Err(Failure::unavailable(
            "the backend publishes no `host.operations` keys; pass --keys with the keys kept apart",
        ));
    }
    let rings = host.rings(true)?;
    let stores = |space: Option<&Space>| match space {
        Some(space) => shared_stores(&host, space),
        None => Ok(Stores::Host(permguard_host::restore::host::State {
            held: Arc::clone(&host.shared.held),
            rings: rings.clone(),
            remove_space: Arc::new({
                let (fence, connected) = (fence.clone(), Arc::clone(&host.connected));
                move |plane_id, published| {
                    fence
                        .retire_space(&connected, crate::backend::OWNERS, plane_id, published)
                        .map_err(|error| format!("{error:#}"))
                }
            }),
        })),
    };
    settle_all(
        globals,
        Restored {
            engine: host.mutations.as_ref(),
            audit: &host.audit,
            marker_store: marker_store.as_ref(),
            marker,
            spaces: spaces.clone(),
            host_id: host.identity.host_id(),
            keys: verified,
            stores: &stores,
        },
        settling,
        trace,
    )
    .map(Some)
}

/// The `dr` marker `store` holds: refused on a Host not restored as one.
fn restored(store: &dyn RestoreStore) -> Result<restore::Marker, Failure> {
    store
        .load()
        .map_err(Failure::unavailable)?
        .filter(|marker| marker.mode == restore::Mode::Dr)
        .ok_or_else(|| {
            Failure::usage("the Host was not restored as `dr`: no space awaits reconcile")
        })
}

/// The `dr` marker `store` holds, when some space still awaits reconcile: `None`, answered
/// already, when every space it left awaiting is settled.
fn awaited(
    store: &dyn RestoreStore,
    globals: &Globals,
    trace: &Trace,
) -> Result<Option<restore::Marker>, Failure> {
    let marker = restored(store)?;
    if !marker
        .awaiting
        .iter()
        .any(|space| marker.awaits(space.plane_id))
    {
        trace.say("every space the restore left awaiting is settled");
        render_json(&Vec::<SpaceReport>::new(), globals, trace)?;
        return Ok(None);
    }
    Ok(Some(marker))
}

/// Adds to `verified` the keys of each document kept apart that `documents` names, each counted
/// only as far as the Host's identity attests it: a key no binding of the identity's attests is
/// refused, never trusted for being in a file (audit-g10 G-6).
fn kept_apart(
    verified: &mut Keys,
    identity: &permguard_host::identity::Identity,
    documents: &[PathBuf],
) -> Result<(), Failure> {
    if documents.is_empty() {
        return Ok(());
    }
    let attesting: Vec<(permguard_objects::crypto::suite::Suite, Vec<u8>)> = identity
        .public_keys()
        .map_err(|error| Failure::unavailable(format!("the Host identity's keys: {error}")))?
        .into_iter()
        .map(|key| (key.suite, key.bytes))
        .collect();
    for path in documents {
        let text = std::fs::read_to_string(path)
            .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
        let read = Keys::from_attested_document(&text, &identity.host_id(), &attesting)
            .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
        verified.absorb(read, &path.display().to_string());
    }
    Ok(())
}

const RECOVERY_UNCERTAIN: &str = "recovery_uncertain";
const RISK_PLANNED: &str = "risk_planned";

/// Judges and settles every space `host`'s marker leaves awaiting, each on its own: a space whose
/// records do not prove, or do not replay, is reported and stays awaiting, and the others are
/// still settled. An approval judges its plan's space alone.
fn settle_all(
    globals: &Globals,
    mut host: Restored<'_>,
    settling: Option<&Settling>,
    trace: &Trace,
) -> Result<Vec<SpaceReport>, Failure> {
    let planned = match settling {
        Some(Settling::Approve { plan, operator }) => {
            Some(approvable(&host.marker, plan, operator)?.plane_id)
        }
        _ => None,
    };
    let waiting: Vec<Awaiting> = host
        .marker
        .awaiting
        .iter()
        .filter(|space| host.marker.awaits(space.plane_id))
        .filter(|space| planned.is_none_or(|planned| planned == space.plane_id))
        .cloned()
        .collect();
    // A restored Authority Plane issues no token until it is reconciled: its space is read by the
    // recovery principal's certificate (D-892), every other space with a token.
    let spaces = host.spaces.clone();
    let authority = |plane_id: PlaneId| {
        spaces
            .iter()
            .any(|space| space.plane_id() == plane_id && space.kind() == Kind::AuthorityPlane)
    };
    let (recovering, tokened): (Vec<Awaiting>, Vec<Awaiting>) = waiting
        .iter()
        .cloned()
        .partition(|space| authority(space.plane_id));
    let mut fetched = Fetched::default();
    if !tokened.is_empty() {
        let active = host.marker.audit_plane.as_ref();
        fetched = fetch(globals, &host.host_id, &tokened, active, trace);
    }
    for other in fetched.others.iter().filter(|other| {
        let held = |space: &&Space| space.plane_id().to_string() == **other;
        **other != PlaneId::HOST.to_string() && !spaces.iter().any(|space| held(&space))
    }) {
        crate::trace::warn(format!(
            "the Audit Plane keeps trails of the space {other}, which the restored Host does not \
             hold: made after the snapshot, or removed since; nothing of it is reconciled"
        ));
    }
    let mut recovered = Fetched::default();
    if !recovering.is_empty() {
        let active = host.marker.audit_plane.as_ref();
        recovered = recover(globals, &host.host_id, active, trace);
    }
    let mut reports = Vec::new();
    for awaiting in waiting {
        let read = if authority(awaiting.plane_id) {
            &recovered
        } else {
            &fetched
        };
        let outcome = host.judge(&awaiting, read);
        // The Host's own space is in no registry: it is the Host.
        let space = match awaiting.plane_id == PlaneId::HOST {
            true => None,
            false => Some(
                spaces
                    .iter()
                    .find(|space| space.plane_id() == awaiting.plane_id)
                    .ok_or_else(|| {
                        Failure::unavailable(format!(
                            "the space {} awaits reconcile and the registry does not hold it",
                            awaiting.plane_id
                        ))
                    })?,
            ),
        };
        reports.push(host.settle_space(&awaiting, space, outcome, read, settling, trace)?);
    }
    Ok(reports)
}

/// The plan `plan_id` of `marker`, when `operator` may approve it: not who planned it
/// (`operations.dual_control`, D-890).
fn approvable<'a>(
    marker: &'a restore::Marker,
    plan_id: &[u8; 16],
    operator: &str,
) -> Result<&'a RiskPlan, Failure> {
    let plan = marker.risk_plan(plan_id).ok_or_else(|| {
        Failure::usage(format!(
            "no plan `{}` awaits approval: `restore reconcile --accept-risk` under `regulated` \
             records one",
            Uuid::from_bytes(*plan_id)
        ))
    })?;
    if plan.operator == operator {
        return Err(Failure::usage(format!(
            "under `regulated` accepting the risk of a restore takes `operations.dual_control`: \
             `{operator}` planned it, and another operator approves it"
        ))
        .named("authorization", codes::common::FORBIDDEN));
    }
    Ok(plan)
}

/// Refuses `plan` when the space is no longer as it says: another finding, or another last number
/// proved, than those now, `found` and `proved`. The words may differ: they name what was read.
fn still_planned(
    plan: &RiskPlan,
    found: &Found,
    proved: Option<SecuritySeq>,
) -> Result<(), Failure> {
    let said = |seq: Option<SecuritySeq>| seq.map_or_else(|| "none".to_owned(), |s| s.to_string());
    let stale = match &plan.found {
        None => "it does not say what reconcile found, as a plan of an earlier version".to_owned(),
        Some(planned) if planned.finding != found.finding => format!(
            "it was made for `{}`, and reconcile finds `{}` now: {}",
            planned.finding.as_str(),
            found.finding.as_str(),
            found.why
        ),
        Some(_) if plan.last != proved => format!(
            "it was made with {} the last number proved, and it is {} now",
            said(plan.last),
            said(proved)
        ),
        Some(_) => return Ok(()),
    };
    Err(Failure::usage(format!(
        "the plan `{}` is not approved: {stale}; plan it again with `restore reconcile \
         --accept-risk`",
        Uuid::from_bytes(plan.plan_id)
    ))
    .named("conflict", codes::client::RISK_PLAN_STALE))
}

/// An operator's acceptance of a space not proved.
struct Accepted<'a> {
    found: &'a Found,
    reason: String,
    operator: &'a str,
}

impl Restored<'_> {
    /// What the trails `fetched` hold of the space `awaiting` prove of it.
    fn judge(&self, awaiting: &Awaiting, fetched: &Fetched) -> Outcome {
        let exported = fetched.of(awaiting.plane_id);
        let mut shortfalls = fetched.lacking(awaiting.plane_id);
        let judged = |shortfalls: &[Shortfall]| {
            self.of_snapshot(awaiting, |snapshot| {
                let answers = Answers {
                    audit_planes: &fetched.answered,
                    exported: &exported,
                    shortfalls,
                };
                let (space, keys) = (awaiting.plane_id, &self.keys);
                reconcile::reconcile(space, self.host_id, snapshot, &answers, keys)
            })
        };
        let outcome = judged(&shortfalls);
        if fetched.before.is_empty() || matches!(outcome, Outcome::Proved { .. }) {
            return outcome;
        }
        shortfalls.extend(fetched.before.iter().cloned());
        judged(&shortfalls)
    }

    /// What `ask` answers of the space `awaiting` as the snapshot held it.
    fn of_snapshot<T>(&self, awaiting: &Awaiting, ask: impl FnOnce(&Snapshot<'_>) -> T) -> T {
        ask(&Snapshot {
            last: awaiting.last,
            known: awaiting.trails.as_deref(),
            record: &|known, seq| {
                reconcile::snapshot_record(self.audit, awaiting.plane_id, known, seq)
            },
        })
    }

    /// Settles the space `awaiting` by `outcome`, judged of what `fetched` holds, and what `settling`
    /// asks, or reports it as it stands: the marker keeps what was done.
    fn settle_space(
        &mut self,
        awaiting: &Awaiting,
        space: Option<&Space>,
        outcome: Outcome,
        fetched: &Fetched,
        settling: Option<&Settling>,
        trace: &Trace,
    ) -> Result<SpaceReport, Failure> {
        let (found, proved, mutations) = match outcome {
            Outcome::Proved {
                mutations,
                watermark,
            } => (None, watermark, mutations),
            Outcome::Uncertain {
                found,
                proved,
                mutations,
            } => (Some(found), proved, mutations),
        };
        let mut report = SpaceReport {
            plane_id: awaiting.plane_id.to_string(),
            identifier: space.map_or_else(
                || format!("host/{}", self.host_id.hyphenated()),
                |space| space.identifier().to_string(),
            ),
            state: RECOVERY_UNCERTAIN,
            watermark: awaiting.last.map(|seq| seq.to_string()),
            not_answering: fetched.not_answering.clone(),
            ..SpaceReport::default()
        };
        if let Some(found) = &found {
            report.finding = Some(found.finding.as_str());
            report.why = Some(found.why.clone());
            report.proved = proved.map(|seq| seq.to_string());
        }
        let now = permguard_core::time::unix_now();
        let accepted = match (&found, settling) {
            (None, _) => None,
            (Some(found), Some(Settling::Accept { reason, operator })) => Some(Accepted {
                found,
                reason: reason.clone(),
                operator,
            }),
            (Some(found), Some(Settling::Approve { plan, operator })) => {
                let plan = approvable(&self.marker, plan, operator)?;
                still_planned(plan, found, proved)?;
                report.plan = Some(Uuid::from_bytes(plan.plan_id).to_string());
                report.planned_by = Some(plan.operator.clone());
                Some(Accepted {
                    found,
                    reason: format!("{} (planned by {})", plan.reason, plan.operator),
                    operator,
                })
            }
            // A plan awaiting approval is shown to who may approve it.
            (Some(_), None) => {
                let of = |plan: &&RiskPlan| plan.plane_id == awaiting.plane_id;
                if let Some(plan) = self.marker.plans.iter().find(of) {
                    report.plan = Some(Uuid::from_bytes(plan.plan_id).to_string());
                    report.planned_by = Some(plan.operator.clone());
                    report.reason = Some(plan.reason.clone());
                }
                return Ok(report);
            }
            (Some(_), Some(Settling::Plan { .. })) => None,
        };
        // A record no registered type decodes is a gap of this space alone: it stays awaiting,
        // reported, whatever an operator confirms.
        let decoded = match decode(space, &mutations) {
            Ok(decoded) => decoded,
            Err(gap) => {
                report.state = codes::client::NOT_READY;
                report.why = Some(gap.to_string());
                return Ok(report);
            }
        };
        if let (Some(found), Some(Settling::Plan { reason, operator })) = (&found, settling) {
            let plan = RiskPlan {
                plan_id: random_id()?,
                plane_id: awaiting.plane_id,
                last: proved,
                found: Some(found.clone()),
                reason: reason.clone(),
                operator: operator.clone(),
                at: now,
            };
            self.marker = plan_risk(self.engine, self.marker_store, &self.marker, &plan)?;
            let plan_id = Uuid::from_bytes(plan.plan_id).to_string();
            trace.say(format!(
                "{}: under `regulated` another operator approves: permguard restore reconcile \
                 approve {plan_id} --operator <name>",
                report.identifier
            ));
            report.state = RISK_PLANNED;
            report.reason = Some(plan.reason);
            report.plan = Some(plan_id);
            report.planned_by = Some(plan.operator);
            return Ok(report);
        }
        // An epoch a stopped settlement opened stays in the trail: the space goes on past it, whether
        // or not everything is proved now.
        // Its trail not reading leaves this space alone awaiting: an epoch opened there and not seen
        // would be opened twice.
        let known = awaiting.trails.as_deref();
        let opened = match reconcile::last_opened(self.audit, awaiting.plane_id, known) {
            Ok(opened) => opened,
            Err(unread) => {
                report.state = codes::client::NOT_READY;
                report.why = Some(format!(
                    "whether an earlier settlement opened an epoch is not known, {unread}; put \
                     that trail's files back as they stood before the damage, not as the snapshot \
                     holds them, or restore the snapshot again, and run it again"
                ));
                return Ok(report);
            }
        };
        let watermark = match &accepted {
            None if opened <= proved => proved,
            _ => Some(next_epoch(proved, opened, &mutations)?),
        };
        let into = match (self.stores)(space) {
            Ok(into) => into,
            Err(refused) => {
                report.state = codes::client::NOT_READY;
                report.why = Some(refused.message);
                return Ok(report);
            }
        };
        // Written by the operation, each time it is run.
        let written = std::cell::RefCell::new(Written::default());
        let settled = Settled {
            plane_id: awaiting.plane_id,
            settlement: match &accepted {
                None => Settlement::Reconciled,
                Some(accepted) => Settlement::RiskAccepted {
                    reason: accepted.reason.clone(),
                    found: Some(accepted.found.clone()),
                },
            },
            watermark,
            at: now,
            by: match &accepted {
                None => super::host::INITIATOR.to_owned(),
                Some(accepted) => accepted.operator.to_owned(),
            },
            judged: self.of_snapshot(awaiting, |snapshot| {
                let answers = Answers {
                    audit_planes: &fetched.answered,
                    exported: &fetched.of(awaiting.plane_id),
                    shortfalls: &fetched.lacking(awaiting.plane_id),
                };
                reconcile::judged(self.host_id, snapshot, &answers, &self.keys)
            }),
        };
        let initiator = match &accepted {
            None => Initiator::System(super::host::INITIATOR.to_owned()),
            Some(accepted) => Initiator::Principal {
                name: accepted.operator.to_owned(),
                issuer: None,
            },
        };
        let engine = into.ordered().unwrap_or(self.engine);
        let settling = settle(
            engine,
            self.marker_store,
            &self.marker,
            settled,
            initiator,
            |applying| {
                written.replace(decoded.apply(&into, applying, now)?);
                Ok(())
            },
            || match watermark {
                Some(opened) if watermark != proved => open_epoch(
                    engine,
                    awaiting.plane_id,
                    opened,
                    proved,
                    accepted.as_ref(),
                    &written.borrow().not_applied(),
                ),
                _ => Ok(()),
            },
        );
        match settling {
            Ok(next) => self.marker = next,
            // A volume may keep part of what was written; the marker leaves the space awaiting, and
            // each change states a result, so the next run writes them again to the same end.
            Err(refused) => {
                report.state = codes::client::NOT_READY;
                report.why = Some(format!(
                    "{}; the space still awaits reconcile, and part of it may be written: run it \
                     again, each change is applied once",
                    refused.message
                ));
                return Ok(report);
            }
        }
        let written = written.into_inner();
        report.state = match accepted {
            None => "reconciled",
            Some(_) => "risk_accepted",
        };
        report.reason = accepted.map(|accepted| accepted.reason);
        report.watermark = watermark.map(|seq| seq.to_string());
        report.replayed = written.applied;
        let named = |numbers: &std::collections::BTreeSet<(SecuritySeq, String)>| {
            let numbers = numbers.iter();
            numbers
                .map(|(seq, action)| format!("{seq} {action}"))
                .collect()
        };
        report.applied_past = named(&written.past);
        report.not_applied = named(&written.left);
        for applied in &report.applied_past {
            trace.say(format!(
                "{}: applied past the last number proved: {applied}",
                report.identifier
            ));
        }
        for left in &report.not_applied {
            trace.say(format!("{}: not applied: {left}", report.identifier));
        }
        for note in &written.notes {
            trace.say(format!("{}: not replayed: {note}", report.identifier));
        }
        report.unreplayable = written.notes;
        report.not_known_again = not_known_again(space);
        if let Some(told) = report.not_known_again {
            trace.say(format!("{}: {told}", report.identifier));
        }
        trace.say(format!(
            "{}: {} security mutations replayed, {} to {}",
            report.identifier,
            report.replayed,
            report.state,
            report.watermark.as_deref().unwrap_or("none")
        ));
        Ok(report)
    }
}

/// The epoch a space opens at 1 after `proved`: past every number of `mutations` a seal of the
/// Host's covers and past `opened`, the last a settlement a crash stopped opened, so none is taken
/// twice. What no seal covers nobody verified, and it moves nothing.
fn next_epoch(
    proved: Option<SecuritySeq>,
    opened: Option<SecuritySeq>,
    mutations: &[Numbered],
) -> Result<SecuritySeq, Failure> {
    mutations
        .iter()
        .filter(|held| matches!(held.standing, Standing::Proved | Standing::Past))
        .map(|held| held.seq)
        .chain(proved)
        .chain(opened)
        .max()
        .unwrap_or(SecuritySeq::FIRST)
        .next_epoch()
        .ok_or_else(|| Failure::unavailable("the space's epochs are spent"))
}

/// Why an operation of the restore did not end, in an operator's words.
fn in_words(error: MutationError<String>) -> String {
    match error {
        MutationError::Refused(why) | MutationError::Indeterminate(why) => why,
        MutationError::AuditUnavailable(why) => {
            format!("its audit record cannot be written: {why}")
        }
        MutationError::Unrecorded(why) => format!("its end cannot be recorded: {why}"),
        MutationError::Unavailable(why) => format!("the mutation journal cannot be written: {why}"),
        MutationError::Quiesced(why) => format!("every change is held: {why}"),
        MutationError::IdempotencyConflict(_) | MutationError::InFlight(_) => {
            "another run of it is under way".to_owned()
        }
    }
}

/// A fresh id for a plan.
fn random_id() -> Result<[u8; 16], Failure> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Failure::internal("no randomness for the plan's id"))?;
    Ok(bytes)
}

/// Records `plan` in the marker, one operation of the mutation transaction, audited
/// `host.restore.risk_planned` with who planned it, what reconcile found and the last number proved:
/// the space stays awaiting until another operator approves it (D-890).
fn plan_risk(
    engine: &dyn Engine,
    store: &dyn RestoreStore,
    marker: &restore::Marker,
    plan: &RiskPlan,
) -> Result<restore::Marker, Failure> {
    use permguard_core::audit::{AuditEvent, AuditOutcome, AuditPhase, Fact, Subject};

    let next = marker.plan(plan.clone()).map_err(Failure::internal)?;
    let target = restore::risk_plan_target(&plan.plan_id);
    let (plan_id, space) = (
        Uuid::from_bytes(plan.plan_id).to_string(),
        plan.plane_id.to_string(),
    );
    let mut facts = vec![
        ("plan_id", Fact::Text(&plan_id)),
        ("plane_id", Fact::Text(&space)),
        ("reason", Fact::Text(&plan.reason)),
    ];
    if let Some(proved) = plan.last {
        facts.push(("proved_epoch", Fact::Uint(proved.epoch())));
        facts.push(("proved_number", Fact::Uint(proved.number())));
    }
    if let Some(found) = &plan.found {
        facts.push(("finding", Fact::Text(found.finding.as_str())));
        facts.push(("found", Fact::Text(&found.why)));
    }
    engine
        .run(
            Begin {
                domain: restore::DOMAIN,
                operation: restore::RISK_PLAN,
                action: restore::AUDIT_RISK_PLANNED,
                initiator: Initiator::Principal {
                    name: plan.operator.clone(),
                    issuer: None,
                },
                request: None,
                target: Some(target.clone()),
            },
            |applying: &Applying<'_>| {
                engine
                    .project(
                        &AuditEvent::new(
                            restore::AUDIT_RISK_PLANNED,
                            Subject::Principal(&plan.operator),
                        )
                        .in_operation(applying.operation_id().as_bytes(), AuditPhase::Intent)
                        .with_outcome(AuditOutcome::Ok)
                        .on(&target)
                        .with_facts(&facts),
                    )
                    .map_err(Refused::Refused)?;
                store.store(&next).map_err(Refused::Indeterminate)?;
                Ok(Applied {
                    revision: plan.at,
                    target: Some(target.clone()),
                    value: (),
                })
            },
        )
        .map_err(|error| {
            Failure::unavailable(format!("recording the plan: {}", in_words(error)))
        })?;
    Ok(next)
}

/// Renders `reports`, and refuses `restore_not_reconciled` when a space is left awaiting.
fn answer(reports: Vec<SpaceReport>, globals: &Globals, trace: &Trace) -> Result<(), Failure> {
    let unsettled: Vec<String> = reports
        .iter()
        .filter(|report| {
            report.state == codes::client::NOT_READY
                || report.state == RECOVERY_UNCERTAIN
                || report.state == RISK_PLANNED
        })
        .map(|report| {
            format!(
                "{} {}: {}",
                report.identifier,
                report.state,
                report.why.as_deref().unwrap_or_default()
            )
        })
        .collect();
    render_json(&reports, globals, trace)?;
    if !unsettled.is_empty() {
        return Err(Failure::unavailable(format!(
            "{}: {}",
            restore::RESTORE_NOT_RECONCILED,
            unsettled.join("; ")
        )));
    }
    Ok(())
}

/// How many times in a row an Audit Plane may fail to answer before it is asked no more: what it
/// lists past there is said not to be read.
const UNANSWERED: usize = 3;

impl Fetched {
    /// The trails read of the space `plane_id`.
    fn of(&self, plane_id: PlaneId) -> Vec<Exported> {
        let of = plane_id.to_string();
        let trails = self
            .trails
            .iter()
            .filter(|((plane_id, _), _)| *plane_id == of);
        trails
            .map(|((_, name), segments)| Exported {
                name: name.clone(),
                segments: segments.clone(),
            })
            .collect()
    }

    /// What is shown missing, or was not read, of the space `plane_id`.
    fn lacking(&self, plane_id: PlaneId) -> Vec<Shortfall> {
        let of = plane_id.to_string();
        let shown = self.shortfalls.iter();
        shown
            .filter(|(plane_id, _)| plane_id.as_ref().is_none_or(|held| *held == of))
            .map(|(_, shortfall)| shortfall.clone())
            .collect()
    }

    /// Keeps the `segment` read of `trail`, its space and its name, at the Audit Plane
    /// `identifier`, or says why it was not.
    fn keep(
        &mut self,
        trail: (String, String),
        identifier: &str,
        segment: Result<Segment, String>,
        trace: &Trace,
    ) {
        match segment {
            Ok(segment) => self.trails.entry(trail).or_default().push(segment),
            Err(why) => {
                let why = format!(
                    "the Audit Plane {identifier} did not answer its trail `{}`: {why}",
                    trail.1
                );
                self.unread(Some(trail), &why, trace);
            }
        }
    }

    /// Says that the Audit Plane `identifier`, the one at `index`, did not answer, `why`. One the
    /// Host may have shipped to since the snapshot, at `since` or after it, may alone hold what is
    /// missing. One before that bears on a space only where something else is missing of it: a
    /// handover names it, and the active one says what it does not hold itself.
    fn not_answering(
        &mut self,
        (index, identifier): (usize, &str),
        since: Option<usize>,
        why: &str,
        trace: &Trace,
    ) {
        self.not_answering.push(identifier.to_owned());
        if index == 0 {
            let why = format!("the Audit Plane {identifier} did not answer: {why}");
            return self.unread(None, &why, trace);
        }
        let shown =
            format!("the Audit Plane {identifier}, before the active one, did not answer: {why}");
        if since.is_none_or(|since| index <= since) {
            let shown =
                format!("{shown}; the Host may have shipped to it alone since the snapshot");
            crate::trace::warn(&shown);
            self.unread(None, &shown, trace);
        } else {
            let shown = format!("{shown}: what it holds is not known");
            crate::trace::warn(&shown);
            self.before.push(unread(None, shown));
        }
    }

    /// Says that an Audit Plane could not be read of `trail`, or of whatever it holds of any when
    /// that is not known, `why`: the numbers past what was read of it are not known.
    fn unread(&mut self, trail: Option<(String, String)>, why: &str, trace: &Trace) {
        let shown = format!("{why}: what is past what was read of it is not known");
        trace.say(&shown);
        let (space, trail) = trail.unzip();
        self.shortfalls.push((space, unread(trail, shown)));
    }
}

fn unread(trail: Option<String>, shown: String) -> Shortfall {
    Shortfall {
        trail,
        through: None,
        record: None,
        finding: Finding::AuditPlaneUnavailable,
        shown,
    }
}

/// Every trail of the awaiting spaces the Audit Planes hold, exported whole, and what each shows
/// missing of the Host's trails: at the active one, then at each of its `history`. What could not
/// be read is said, and what was read is judged. `active` is the one the snapshot names as active.
fn fetch(
    globals: &Globals,
    host_id: &HostId,
    waiting: &[Awaiting],
    active: Option<&PermguardId>,
    trace: &Trace,
) -> Fetched {
    match super::audit::audit_planes(globals, trace) {
        Ok(planes) => fetched_at(&planes, host_id, waiting, active, trace),
        Err(failure) => {
            let mut fetched = Fetched::default();
            let why = format!("the Audit Plane cannot be reached: {}", failure.message);
            fetched.unread(None, &why, trace);
            fetched
        }
    }
}

/// Where in `planes`, the newest first, the one the snapshot names as `active` is: the Host shipped
/// to it, and to each before it in `planes`, since the snapshot. `None` when nothing says it.
fn shipped_since(planes: &[(String, AuditClient)], active: Option<&PermguardId>) -> Option<usize> {
    let active = active?.to_string();
    planes
        .iter()
        .position(|(identifier, _)| *identifier == active)
}

/// [`fetch`] at `planes`, the active one first.
fn fetched_at(
    planes: &[(String, AuditClient)],
    host_id: &HostId,
    waiting: &[Awaiting],
    active: Option<&PermguardId>,
    trace: &Trace,
) -> Fetched {
    let since = shipped_since(planes, active);
    let host = host_id.hyphenated();
    let spaces: Vec<String> = waiting
        .iter()
        .map(|space| space.plane_id.to_string())
        .collect();
    let mut fetched = Fetched::default();
    for (index, (identifier, client)) in planes.iter().enumerate() {
        let view = match client.hosts(Some(&host), None) {
            Ok(view) => view,
            Err(failure) => {
                fetched.not_answering((index, identifier), since, &failure.detail, trace);
                continue;
            }
        };
        fetched.answered.push(identifier.clone());
        let listed = view["trails"].as_array().map_or(&[][..], Vec::as_slice);
        let mut unanswered = 0;
        for trail in listed {
            let of = (space_of(trail), name_of(trail));
            if !spaces.contains(&of.0) {
                fetched.others.insert(of.0);
                continue;
            }
            if unanswered == UNANSWERED {
                let why = format!(
                    "the Audit Plane {identifier} stopped answering before its trail `{}`",
                    of.1
                );
                fetched.unread(Some(of), &why, trace);
                continue;
            }
            // Filed as the Audit Plane files it: the tenant the resource names, `platform`
            // for the Host's and a Plane's own (`Resource::filed_under`).
            let tenant = Resource::parse(trail["resource"].as_str().unwrap_or_default())
                .map(|parsed| parsed.filed_under())
                .unwrap_or(Tenant::Platform);
            let digest = trail["digest"].as_str().unwrap_or_default();
            let export = client.export(&tenant.to_string(), digest);
            unanswered = if export.is_ok() { 0 } else { unanswered + 1 };
            let export = export.map_err(|failure| failure.detail);
            let segment = export.and_then(|export| segment_of(identifier, &export));
            fetched.keep(of, identifier, segment, trace);
        }
        if index == 0 {
            fetched.shortfalls.extend(never_stated(
                identifier,
                &spaces,
                view["stated"].as_array().map_or(&[][..], Vec::as_slice),
            ));
        }
        fetched
            .shortfalls
            .extend(shortfalls_of(identifier, &view, listed).unwrap_or_else(unsaid));
    }
    fetched
}

/// The space that wrote `trail`, as an Audit Plane names it: the Host's own names none.
fn space_of(trail: &serde_json::Value) -> String {
    trail["plane_id"]
        .as_str()
        .map_or_else(|| PlaneId::HOST.to_string(), ToOwned::to_owned)
}

/// The name of `trail`, `<class>:<resource>`.
fn name_of(trail: &serde_json::Value) -> String {
    format!(
        "{}:{}",
        trail["class"].as_str().unwrap_or_default(),
        trail["resource"].as_str().unwrap_or_default()
    )
}

/// What the Audit Plane `audit_plane` shows missing of the Host's trails, by space: the `gaps`,
/// `forks`, `behind` and `audit_rollback` of `shown`, its view of the Host or the `completeness` of a
/// recovery export; `listed` are the trails it keeps. One that does not say them, as an Audit Plane
/// of before, proves nothing complete.
fn shortfalls_of(
    audit_plane: &str,
    shown: &serde_json::Value,
    listed: &[serde_json::Value],
) -> Result<Vec<(Option<String>, Shortfall)>, String> {
    let says = |member: &str| {
        shown[member].as_array().ok_or_else(|| {
            format!(
                "the Audit Plane {audit_plane} does not say whether it misses anything of the \
                 Host's trails (`{member}`)"
            )
        })
    };
    let (gaps, forks) = (says("gaps")?, says("forks")?);
    let (behind, rolled_back) = (says("behind")?, says("audit_rollback")?);
    let said = |value: &serde_json::Value| match value {
        serde_json::Value::Null => "none".to_owned(),
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    // A digest that does not read is none: nothing covers what it would have named.
    let record_of =
        |value: &serde_json::Value| value.as_str().and_then(|text| Digest::parse(text).ok());
    // A gap and a fork name their trail by a digest alone.
    let trail_of = |named: &serde_json::Value| {
        listed
            .iter()
            .chain(behind)
            .chain(rolled_back)
            .find(|trail| [&trail["digest"], &trail["trail"]].contains(&&named["trail"]))
    };
    let mut shortfalls = Vec::new();
    for fork in forks {
        let trail = trail_of(fork);
        let name = trail.map(name_of);
        let shortfall = Shortfall {
            through: fork["at_seq"].as_u64(),
            record: None,
            finding: Finding::TrailForked,
            shown: format!(
                "the Audit Plane {audit_plane} refused records of the trail `{}` from {} on, for \
                 another stands there: a fork kept in its quarantine, and what the Host wrote from \
                 there on is not held",
                name.as_deref()
                    .unwrap_or(fork["trail"].as_str().unwrap_or_default()),
                fork["at_seq"],
            ),
            trail: name,
        };
        shortfalls.push((trail.map(space_of), shortfall));
    }
    for gap in gaps {
        let digest = gap["trail"].as_str().unwrap_or_default();
        let trail = trail_of(gap);
        let name = trail.map(name_of);
        let shortfall = Shortfall {
            through: gap["through_seq"].as_u64(),
            record: record_of(&gap["through_record"]),
            finding: Finding::TrailGap,
            shown: format!(
                "the Audit Plane {audit_plane} refused records of the trail `{}` that follow its \
                 records {} to {}, which it does not hold: a gap kept in its quarantine",
                name.as_deref().unwrap_or(digest),
                gap["from_seq"],
                gap["to_seq"],
            ),
            trail: name,
        };
        // Of a trail neither kept nor stated, it may be any space's.
        shortfalls.push((trail.map(space_of), shortfall));
    }
    for trail in behind {
        let name = name_of(trail);
        if trail["unreadable"].as_bool() == Some(true) {
            shortfalls.push((
                Some(space_of(trail)),
                Shortfall {
                    through: None,
                    record: None,
                    finding: Finding::TrailBehind,
                    shown: format!(
                        "the Host stated to the Audit Plane {audit_plane} that it could not read \
                         its trail `{name}`, which may go on past what is kept of it"
                    ),
                    trail: Some(name),
                },
            ));
            continue;
        }
        shortfalls.push((
            Some(space_of(trail)),
            Shortfall {
                through: trail["host_last_seq"].as_u64(),
                record: record_of(&trail["host_last_record"]),
                finding: Finding::TrailBehind,
                shown: format!(
                    "the trail `{name}` stands behind at the Audit Plane {audit_plane}: the Host \
                     stated it through {} ({}), sealed by {}, and it is kept through {}",
                    said(&trail["host_last_seq"]),
                    said(&trail["host_last_record"]),
                    said(&trail["host_checkpoint"]),
                    said(&trail["kept_last_seq"]),
                ),
                trail: Some(name),
            },
        ));
    }
    for trail in rolled_back {
        let name = name_of(trail);
        shortfalls.push((
            Some(space_of(trail)),
            Shortfall {
                // It names no record: only a heartbeat that no longer reports it takes it back.
                through: None,
                record: None,
                finding: Finding::AuditRollback,
                shown: format!(
                    "audit_rollback: the Host reported that the Audit Plane {audit_plane} keeps \
                     less of the trail `{name}` than it acknowledged, or refuses what follows"
                ),
                trail: Some(name),
            },
        ));
    }
    Ok(shortfalls)
}

/// What stands in the way of every space when an Audit Plane does not say what it misses, `why`:
/// what it keeps still says what was revoked.
fn unsaid(why: String) -> Vec<(Option<String>, Shortfall)> {
    let shortfall = Shortfall {
        trail: None,
        through: None,
        record: None,
        finding: Finding::TrailBehind,
        shown: why,
    };
    vec![(None, shortfall)]
}

/// What stands in the way of each of `spaces` whose trails the Audit Plane `audit_plane` does not
/// say, in `stated`, that the Host ever stated: nothing says that what it keeps of them is all
/// there was.
fn never_stated(
    audit_plane: &str,
    spaces: &[String],
    stated: &[serde_json::Value],
) -> Vec<(Option<String>, Shortfall)> {
    let said = |space: &String| {
        stated
            .iter()
            .any(|stated| space_of(stated) == *space && stated["stated_at"].is_string())
    };
    spaces
        .iter()
        .filter(|space| !said(space))
        .map(|space| {
            let shown = format!(
                "the Audit Plane {audit_plane} does not say that the Host ever stated the space's \
                 trails"
            );
            let shortfall = Shortfall {
                trail: None,
                through: None,
                record: None,
                finding: Finding::TrailBehind,
                shown,
            };
            (Some(space.clone()), shortfall)
        })
        .collect()
}

/// The segment of a trail the Audit Plane `audit_plane` holds, exported as `export`.
fn segment_of(audit_plane: &str, export: &serde_json::Value) -> Result<Segment, String> {
    let decode = |items: &serde_json::Value, field: &str| -> Result<Vec<Vec<u8>>, String> {
        items
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|item| {
                URL_SAFE_NO_PAD
                    .decode(item[field].as_str().unwrap_or_default())
                    .map_err(|error| format!("its export does not read: {error}"))
            })
            .collect()
    };
    Ok(Segment {
        audit_plane: audit_plane.to_owned(),
        records: decode(&export["records"], "record")?,
        seals: decode(&export["checkpoints"], "envelope")?,
    })
}

/// The trails of the Host's Authority Plane space, read whole by the recovery principal's
/// certificate this command line presents, with no token (D-892): at the active Audit Plane, then
/// at each of its `history`, as [`fetch`] reads the other spaces.
fn recover(
    globals: &Globals,
    host_id: &HostId,
    active: Option<&PermguardId>,
    trace: &Trace,
) -> Fetched {
    match recovery_planes(globals, trace) {
        Ok(planes) => recovered_at(&planes, host_id, active, trace),
        Err(failure) => {
            let mut fetched = Fetched::default();
            let why = format!(
                "the Audit Plane cannot be read by the recovery principal: {}",
                failure.message
            );
            fetched.unread(None, &why, trace);
            fetched
        }
    }
}

/// [`recover`] at `planes`, the active one first.
fn recovered_at(
    planes: &[(String, AuditClient)],
    host_id: &HostId,
    active: Option<&PermguardId>,
    trace: &Trace,
) -> Fetched {
    let since = shipped_since(planes, active);
    let host = host_id.hyphenated();
    let mut fetched = Fetched::default();
    for (index, (identifier, client)) in planes.iter().enumerate() {
        let export = match client.recovery_export(&host) {
            Ok(export) => export,
            Err(failure) => {
                let why = format!("{}, asked by the recovery principal", failure.detail);
                fetched.not_answering((index, identifier), since, &why, trace);
                continue;
            }
        };
        fetched.answered.push(identifier.clone());
        let plane_id = export["plane_id"].as_str().unwrap_or_default().to_owned();
        if index == 0 {
            let stated = serde_json::json!({
                "plane_id": plane_id, "stated_at": export["completeness"]["stated_at"],
            });
            fetched.shortfalls.extend(never_stated(
                identifier,
                std::slice::from_ref(&plane_id),
                &[stated],
            ));
        }
        let mut listed = Vec::new();
        for exported in export["trails"].as_array().map_or(&[][..], Vec::as_slice) {
            let trail = &exported["trail"];
            let segment = segment_of(identifier, exported);
            fetched.keep(
                (plane_id.clone(), name_of(trail)),
                identifier,
                segment,
                trace,
            );
            listed.push(trail.clone());
        }
        let said = shortfalls_of(identifier, &export["completeness"], &listed);
        fetched.shortfalls.extend(said.unwrap_or_else(unsaid));
    }
    fetched
}

/// Every Audit Plane the platform record names, the active one then each of its `history`, each
/// proved under the platform anchor and asked with the certificate this command line presents,
/// the recovery principal's, and no token.
fn recovery_planes(
    globals: &Globals,
    trace: &Trace,
) -> Result<Vec<(String, AuditClient)>, Failure> {
    use permguard_peer_client::tls::ServerTrusted;
    let store = crate::session::open_store(globals, trace)?;
    let (record, anchor) = crate::platform::read(globals, &store, trace)?.ok_or_else(|| {
        Failure::usage(
            "the Audit Plane is the one the Platform Plane names: reach the Platform Plane at \
             --platform-endpoint or auth.client.platform_endpoint",
        )
    })?;
    let files = crate::target::credential_files(globals, &store, trace)?.ok_or_else(|| {
        Failure::usage(
            "a restored Authority Plane is reconciled with the recovery principal's \
                 certificate: --credential-cert and --credential-key",
        )
    })?;
    let audit = record.audit();
    let mut planes = vec![(audit.identifier.clone(), audit.url.clone())];
    for before in &audit.history {
        planes.push((before.identifier.clone(), before.url.clone()));
    }
    let mut clients = Vec::with_capacity(planes.len());
    for (identifier, url) in planes {
        crate::target::proved_transport(globals, &store, &identifier, &url)?;
        let mut tls = crate::target::base_tls(globals, &store, trace)?;
        if let Some(anchor) = &anchor {
            tls.server_trust = Some(ServerTrusted(Arc::new(
                permguard_host::authz::server::UnderAnchor::new(
                    Arc::clone(&anchor.anchor),
                    identifier.clone(),
                ),
            )));
        }
        files.shown_on(&mut tls);
        trace.say(format!(
            "the Audit Plane {identifier} at {url}, read by the recovery principal's certificate"
        ));
        let client = AuditClient::new(&url, &tls, crate::narrator::for_run(globals.verbose))
            .map_err(Failure::usage)?;
        clients.push((identifier.to_string(), client));
    }
    Ok(clients)
}

/// Writes the first record of the epoch `opened`, of the space `plane_id`, in that space's own
/// trail: it names `proved`, the last number applied in order. Of a space settled as
/// `risk_accepted`, what reconcile found beside the operator's reason and the numbers held past
/// it that were not applied too; of one `reconciled`, nothing more, for no risk is accepted.
fn open_epoch(
    engine: &dyn Engine,
    plane_id: PlaneId,
    opened: SecuritySeq,
    proved: Option<SecuritySeq>,
    accepted: Option<&Accepted<'_>>,
    not_applied: &str,
) -> Result<(), String> {
    use permguard_core::audit::{AuditEvent, Fact, Subject};

    let space = plane_id.to_string();
    let mut facts = vec![
        ("plane_id", Fact::Text(&space)),
        ("security_epoch", Fact::Uint(opened.epoch())),
        ("security_number", Fact::Uint(opened.number())),
        (
            reconcile::CROSSED_EPOCH,
            Fact::Uint(proved.map_or(0, SecuritySeq::epoch)),
        ),
        (
            reconcile::CROSSED_NUMBER,
            Fact::Uint(proved.map_or(0, SecuritySeq::number)),
        ),
    ];
    let mut action = restore::AUDIT_EPOCH_OPENED;
    if let Some(accepted) = accepted {
        action = restore::AUDIT_RISK_ACCEPTED;
        facts.push(("finding", Fact::Text(accepted.found.finding.as_str())));
        facts.push(("found", Fact::Text(&accepted.found.why)));
        facts.push(("reason", Fact::Text(&accepted.reason)));
        if !not_applied.is_empty() {
            facts.push(("not_applied", Fact::Text(not_applied)));
        }
    }
    let event = AuditEvent::new(action, Subject::System("restore"));
    // The Host's own space is none its trails run: its records name no space.
    let event = match plane_id == PlaneId::HOST {
        true => event,
        false => event.in_space(*plane_id.as_bytes()),
    };
    engine.project(&event.with_facts(&facts))
}

/// Settles `settled` in one operation of the mutation transaction: `apply` replays the space's
/// mutations, the space's counter is raised to the watermark, `record` writes what the settlement
/// records of its own, and the marker records it, last.
fn settle(
    engine: &dyn Engine,
    store: &dyn RestoreStore,
    marker: &restore::Marker,
    settled: Settled,
    initiator: Initiator,
    apply: impl Fn(&Applying<'_>) -> Result<(), String>,
    record: impl Fn() -> Result<(), String>,
) -> Result<restore::Marker, Failure> {
    let next = marker.settle(settled.clone()).map_err(Failure::internal)?;
    let target = Some(restore::reconcile_target(settled.plane_id));
    engine
        .run(
            Begin {
                domain: restore::DOMAIN,
                operation: restore::RECONCILE,
                action: restore::AUDIT_RECONCILED,
                initiator,
                request: None,
                target: target.clone(),
            },
            |applying: &Applying<'_>| {
                apply(applying).map_err(Refused::Refused)?;
                if let Some(watermark) = settled.watermark {
                    engine
                        .continue_security_seq(applying, &settled.plane_id, watermark)
                        .map_err(Refused::Refused)?;
                }
                record().map_err(Refused::Refused)?;
                store.store(&next).map_err(Refused::Indeterminate)?;
                Ok(Applied {
                    revision: settled.watermark.map_or(0, SecuritySeq::number),
                    target: target.clone(),
                    value: (),
                })
            },
        )
        .map_err(|error| {
            Failure::unavailable(format!("settling the space: {}", in_words(error)))
        })?;
    Ok(next)
}

/// The stopped Plane's stores of one space, which its mutations are written back into.
enum Stores {
    /// An Authority Plane's, and the engine each of whose operations is made in the turn of a change
    /// among the tokens, as its stores on a database ask; none on a volume.
    Authority(
        permguard_authority_plane::replay::State,
        Option<Arc<dyn Engine>>,
    ),
    /// A Control Plane's catalog and fences, its registrations' registry and the journal of the
    /// memberships it coordinates.
    Control {
        state: permguard_control_plane::security::State,
        registrations: Arc<dyn RegistrationStore>,
        members: Arc<dyn MemberStore>,
    },
    /// The Host's own: what it holds of the Authority Plane, and its rings.
    Host(permguard_host::restore::host::State),
}

impl Stores {
    /// The engine these stores are written back with, when they ask for one of their own.
    fn ordered(&self) -> Option<&dyn Engine> {
        match self {
            Self::Authority(_, engine) => engine.as_deref(),
            Self::Control { .. } | Self::Host(_) => None,
        }
    }
}

/// The mutations of one space, decoded, and the numbers no store is asked for.
struct Decoded {
    mutations: Mutations,
    /// How many numbers are proved.
    proved: usize,
    written: Written,
}

/// The mutations of one space, by the types its Plane registers.
enum Mutations {
    Authority(Vec<Placed<permguard_authority_plane::security::Mutation>>),
    /// A Control Plane's space holds three kinds of record: its catalog's and fences', its
    /// registrations' (`host.registration.recorded`) and its memberships'
    /// (`host.membership.recorded`), each decoded by its action.
    Control(Vec<Placed<Control>>),
    Host(Vec<Placed<permguard_host::restore::host::Mutation>>),
}

/// A mutation with its number, what recorded it, and whether it is proved: of one that is not, only
/// what it takes away is applied.
struct Placed<M> {
    seq: SecuritySeq,
    action: String,
    proved: bool,
    mutation: M,
}

/// What a settlement wrote back.
#[derive(Clone, Default)]
struct Written {
    /// The numbers applied.
    applied: usize,
    /// Of them, those past the last number proved, each with what recorded it.
    past: std::collections::BTreeSet<(SecuritySeq, String)>,
    /// The numbers held and not applied, each with what recorded it.
    left: std::collections::BTreeSet<(SecuritySeq, String)>,
    /// What was not written back as it was recorded, and why.
    notes: Vec<String>,
}

impl Written {
    /// Counts `placed`, past the last number proved, as its Plane took it.
    fn count<M>(&mut self, placed: &Placed<M>, taken: Taken) {
        let note = match taken {
            Taken::Applied(note) => {
                self.applied += 1;
                self.past.insert((placed.seq, placed.action.clone()));
                note
            }
            Taken::Left(note) => {
                self.left.insert((placed.seq, placed.action.clone()));
                note
            }
        };
        self.notes.extend(note);
    }

    /// The numbers not applied, as the record names them.
    fn not_applied(&self) -> String {
        let numbers: std::collections::BTreeSet<SecuritySeq> =
            self.left.iter().map(|(seq, _)| *seq).collect();
        reconcile::in_ranges(&numbers.into_iter().collect::<Vec<_>>())
    }
}

/// One security mutation of a Control Plane's space.
enum Control {
    Catalog(permguard_control_plane::security::Mutation),
    Registration(Change),
    Membership(Recorded),
}

/// Decodes `held` for `space`, every record by the type its action names: the first record of an
/// epoch a settlement opened carries no mutation, the counter crosses it; one no seal covers, or
/// that may be the snapshot's own, is not read; any other record no type registered for the space
/// decodes is the gap answered.
fn decode(space: Option<&Space>, held: &[Numbered]) -> Result<Decoded, Gap> {
    let mut written = Written::default();
    let mut placed: Vec<Placed<&permguard_host::audit::record::AuditRecord>> = Vec::new();
    for number in held {
        for record in &number.records {
            let proved = number.standing == Standing::Proved;
            let opening = restore::opens_epoch(&record.action);
            let read = matches!(number.standing, Standing::Proved | Standing::Past);
            let unreplayable = space.is_none()
                && permguard_host::restore::host::UNREPLAYABLE.contains(&record.action.as_str());
            if unreplayable && read {
                written.notes.push(format!(
                    "`{}` numbered {}: its private half is in no trail; rotate again",
                    record.action, number.seq
                ));
            }
            if !read || (!proved && (opening || unreplayable)) {
                written.left.insert((number.seq, record.action.clone()));
            } else if !opening && !unreplayable {
                placed.push(Placed {
                    seq: number.seq,
                    action: record.action.clone(),
                    proved,
                    mutation: record,
                });
            }
        }
    }
    let mutations = match space.map(Space::kind) {
        None => {
            let mut registry = MutationRegistry::default();
            permguard_host::restore::host::register(&mut registry).map_err(registration_failed)?;
            Mutations::Host(each(placed, |action, bytes| {
                registry.decode(action, 1, bytes)
            })?)
        }
        Some(Kind::AuthorityPlane) => {
            let mut registry = MutationRegistry::default();
            permguard_authority_plane::security::register(&mut registry)
                .map_err(registration_failed)?;
            Mutations::Authority(each(placed, |action, bytes| {
                registry.decode(action, 1, bytes)
            })?)
        }
        Some(Kind::ControlPlane) => {
            let mut catalog = MutationRegistry::default();
            permguard_control_plane::security::register(&mut catalog)
                .map_err(registration_failed)?;
            let mut registrations = MutationRegistry::default();
            permguard_host::registration::registrar::register(&mut registrations)
                .map_err(registration_failed)?;
            let mut memberships = MutationRegistry::default();
            permguard_host::membership::security::register(&mut memberships)
                .map_err(registration_failed)?;
            Mutations::Control(each(placed, |action, bytes| {
                match catalog.decode(action, 1, bytes) {
                    Err(Gap::Unregistered { .. }) => match registrations.decode(action, 1, bytes) {
                        Err(Gap::Unregistered { .. }) => memberships
                            .decode(action, 1, bytes)
                            .map(Control::Membership),
                        decoded => decoded.map(Control::Registration),
                    },
                    decoded => decoded.map(Control::Catalog),
                }
            })?)
        }
        // No other kind awaits reconcile (`restore::awaiting`): its records are a gap.
        Some(_) => match placed.first() {
            None => Mutations::Control(Vec::new()),
            Some(placed) => {
                return Err(Gap::Unregistered {
                    name: placed.action.clone(),
                    version: 1,
                });
            }
        },
    };
    Ok(Decoded {
        mutations,
        proved: held
            .iter()
            .filter(|number| number.standing == Standing::Proved)
            .count(),
        written,
    })
}

/// Each record of `placed` as `decode` reads it, by its action and the bytes it replays.
fn each<M>(
    placed: Vec<Placed<&permguard_host::audit::record::AuditRecord>>,
    decode: impl Fn(&str, &[u8]) -> Result<M, Gap>,
) -> Result<Vec<Placed<M>>, Gap> {
    placed
        .into_iter()
        .map(|placed| {
            let mutation = decode(&placed.action, &reconcile::replay_bytes(placed.mutation))?;
            Ok(Placed {
                seq: placed.seq,
                action: placed.action,
                proved: placed.proved,
                mutation,
            })
        })
        .collect()
}

/// A registry that refused a type of its own Plane: no record of the space decodes.
fn registration_failed(error: permguard_core::security::RegistryError) -> Gap {
    Gap::Undecodable {
        name: "the registry".to_owned(),
        version: 1,
        why: error.to_string(),
    }
}

impl Decoded {
    /// Writes every mutation back into `stores`, in order, inside the operation `applying` names:
    /// one proved whole, one past the last proved only in what it takes away.
    fn apply(&self, stores: &Stores, applying: &Applying<'_>, now: u64) -> Result<Written, String> {
        let mut written = self.written.clone();
        written.applied = self.proved;
        match (&self.mutations, stores) {
            (Mutations::Host(mutations), Stores::Host(state)) => {
                use permguard_host::restore::host;
                for placed in mutations {
                    if placed.proved {
                        let note = host::apply(state, applying, &placed.mutation)?;
                        written.notes.extend(note);
                    } else {
                        let taken = host::take(state, applying, &placed.mutation)?;
                        written.count(placed, taken);
                    }
                }
            }
            (Mutations::Authority(mutations), Stores::Authority(state, _)) => {
                use permguard_authority_plane::replay;
                for placed in mutations {
                    let mutation = placed.mutation.clone();
                    if placed.proved {
                        replay::apply(state, mutation, now)?;
                    } else {
                        let taken = replay::take(state, mutation, now)?;
                        written.count(placed, taken);
                    }
                }
            }
            (
                Mutations::Control(mutations),
                Stores::Control {
                    state,
                    registrations,
                    members,
                },
            ) => {
                use permguard_control_plane::security;
                use permguard_host::membership::security::reconcile_recorded;

                let operation = applying.operation_id().to_string();
                let mut changes = Vec::new();
                let mut memberships = Vec::new();
                for placed in mutations {
                    match &placed.mutation {
                        Control::Catalog(mutation) if placed.proved => {
                            security::apply(state, mutation, &operation)?;
                        }
                        Control::Catalog(mutation) => {
                            written.count(placed, security::take(state, mutation)?);
                        }
                        Control::Registration(change) => changes.push((placed, change)),
                        Control::Membership(recorded) => memberships.push((placed, recorded)),
                    }
                }
                // The memberships it coordinates written back into their journal, each entry
                // once, in the order the space numbered them.
                let recorded: Vec<(&Recorded, bool)> = memberships
                    .iter()
                    .map(|(placed, recorded)| (*recorded, placed.proved))
                    .collect();
                let taken = reconcile_recorded(members.as_ref(), &recorded)?;
                let unproved = memberships.iter().filter(|(placed, _)| !placed.proved);
                for ((placed, _), taken) in unproved.zip(taken) {
                    written.count(placed, taken);
                }
                // Registrations are written back in one write of the space's registry, its
                // revision raised once.
                if changes.is_empty() {
                    return Ok(written);
                }
                let mut registry = registrations.load()?;
                let held = registry.clone();
                let mut unproved = Unproved::default();
                for (placed, change) in changes {
                    if placed.proved {
                        change.apply(&mut registry)?;
                    } else {
                        written.count(placed, unproved.take(change, &mut registry)?);
                    }
                }
                if registry != held {
                    registry.revision = held.revision + 1;
                    registrations.store(held.revision, &registry)?;
                }
            }
            _ => return Err("the space's mutations are not its stores'".to_owned()),
        }
        Ok(written)
    }
}

/// The stores of `space` on the volume `held`.
fn volume_stores(held: &Volume, space: &Space) -> Result<Stores, Failure> {
    match space.kind() {
        Kind::AuthorityPlane => Ok(Stores::Authority(authority_state(held, space)?, None)),
        _ => {
            let data = held
                .root()
                .join(space.directory())
                .join(permguard_host::spaces::DATA);
            Ok(Stores::Control {
                state: permguard_control_plane::security::State {
                    catalog: permguard_control_plane::open::catalog_in(&data),
                    fences: Arc::new(permguard_control_plane::fences::FileFences::new(
                        permguard_control_plane::plane::fences_directory(&data),
                    )),
                },
                registrations: Arc::new(
                    permguard_host::registration::store::VolumeRegistrations::new(
                        held.root(),
                        space.plane_id(),
                    ),
                ),
                members: Arc::new(
                    permguard_host::membership::files::FileMembers::open(held, space.plane_id())
                        .map_err(|error| {
                            Failure::unavailable(format!("the memberships: {error}"))
                        })?,
                ),
            })
        }
    }
}

/// The stores of `space` on the shared backend `host` keeps: the Authority Plane's tables of its
/// space, a Control Plane's catalog, fences and registrations, each keyed by its plane id.
#[cfg(feature = "shared-backend")]
fn shared_stores(host: &super::shared::OfflineHost, space: &Space) -> Result<Stores, Failure> {
    let plane = space.plane_id();
    match space.kind() {
        Kind::AuthorityPlane => {
            let opened = host
                .shared
                .handle::<permguard_authority_plane::plane::AuthorityStores>()
                .ok_or_else(|| Failure::internal("the shared backend keeps no Authority Plane"))?;
            let stores = (opened.space)(plane).map_err(Failure::unavailable)?;
            Ok(Stores::Authority(
                permguard_authority_plane::replay::State {
                    identities: Arc::new(
                        permguard_authority_plane::identities::local::LocalDirectory::new(
                            stores.identities,
                        ),
                    ),
                    moves: stores.moves,
                    identity_sources: std::sync::Arc::new(
                        permguard_authority_plane::identity_sources::local::LocalSources::new(
                            stores.identity_sources,
                        ),
                    ),
                    revocations: stores.revocations,
                    successions: stores.successions,
                },
                Some(
                    host.mutations
                        .in_turn(permguard_authority_plane::issuing::TABLE)
                        .map_err(Failure::internal)?,
                ),
            ))
        }
        _ => {
            let registrations = host
                .shared
                .handle::<permguard_host::registration::store::SharedRegistrations>()
                .ok_or_else(|| Failure::internal("the shared backend keeps no registrations"))?;
            let members = host
                .shared
                .host_handle::<permguard_host::membership::store::SharedMembers>()
                .ok_or_else(|| Failure::internal("the shared backend keeps no memberships"))?;
            Ok(Stores::Control {
                state: permguard_control_plane::security::State {
                    catalog: permguard_control_plane::open::shared_catalog(&host.shared, plane)
                        .map_err(Failure::internal)?,
                    fences: Arc::new(permguard_control_plane_postgres_s3::PostgresFences::new(
                        host.connected.database.clone(),
                        plane,
                    )),
                },
                registrations: (registrations.space)(plane).map_err(Failure::unavailable)?,
                members: (members.space)(plane),
            })
        }
    }
}

/// The Authority Plane's state in its space on the volume, opened as `authority bootstrap` opens
/// it.
fn authority_state(
    held: &Volume,
    space: &Space,
) -> Result<permguard_authority_plane::replay::State, Failure> {
    use permguard_host_core::storage::Dir;

    // A store of another layout is never read, offline as at a start (SEC-055).
    let manifest = permguard_host_core::storage::layout::Layout::open(
        held,
        permguard_authority_plane::layout::SUBSYSTEM,
    )
    .and_then(|layout| layout.manifest())
    .map_err(|error| Failure::unavailable(format!("{}: {error}", held.root().display())))?;
    permguard_authority_plane::layout::judge(manifest.map(|manifest| manifest.version), true)
        .map_err(|refused| Failure::usage(refused.to_string()))?;
    let dir = held
        .root()
        .join(space.directory())
        .join(permguard_host::spaces::DATA);
    let dir = Dir::open(&dir)
        .map_err(|error| Failure::unavailable(format!("{}: {error}", dir.display())))?;
    let options = held.journal_options(permguard_host_core::storage::journal::Options::default());
    let stores = permguard_authority_plane::plane::open_on_volume(&dir, options)
        .map_err(|error| Failure::unavailable(format!("the Authority Plane: {error}")))?;
    Ok(permguard_authority_plane::replay::State {
        identities: Arc::new(
            permguard_authority_plane::identities::local::LocalDirectory::new(stores.identities),
        ),
        moves: stores.moves,
        identity_sources: Arc::new(
            permguard_authority_plane::identity_sources::local::LocalSources::new(
                stores.identity_sources,
            ),
        ),
        revocations: stores.revocations,
        successions: stores.successions,
    })
}

#[cfg(test)]
mod settling_tests;

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::collections::BTreeMap;

    use permguard_core::identifier::PermguardId;
    use permguard_host::audit::record::{AuditRecord, FactValue};
    use permguard_objects::digest::Digest;

    use super::*;

    pub(super) fn record(action: &str, facts: &[(&str, FactValue)]) -> AuditRecord {
        AuditRecord {
            trail: "security:plane/control/tenant/platform".to_owned(),
            seq: 1,
            operation_id: None,
            phase: None,
            host_id: HostId::from_bytes([1; 16]),
            boot_id: [2; 16],
            plane_id: Some([7; 16]),
            component: "control-plane".to_owned(),
            action: action.to_owned(),
            principal: "mario".to_owned(),
            issuer: None,
            resource: "plane/control/tenant/platform".to_owned(),
            target: None,
            outcome: "ok".to_owned(),
            facts: facts
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone()))
                .collect::<BTreeMap<_, _>>(),
            build: "test".to_owned(),
            config_revision: Digest::compute(b"config"),
            at: 1,
            monotonic_offset: 0,
            previous: Digest::compute(b"previous"),
            audit_plane: None,
            key: None,
        }
    }

    fn control_plane() -> Space {
        Space::new(
            PlaneId::from_bytes([7; 16]),
            PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/control-plane/billing",
            )
            .expect("an identifier"),
        )
        .expect("a space")
    }

    /// What holds every change is said as its engine says it: a backup, a backend that does not
    /// answer, or a turn that did not come. None is called a backup that is not one.
    #[test]
    fn a_change_held_says_what_holds_it() {
        let backup = "a backup is being prepared: mutations resume when it is finalized or aborted";
        for holds in [
            backup,
            "the database or the bucket does not answer, and no change is made until both do",
            "the work that holds `permguard_authority_issuing` did not end within 60s",
        ] {
            let said = in_words(MutationError::Quiesced(holds.to_owned()));
            assert_eq!(said.contains("backup"), holds == backup, "{said}");
            assert!(said.ends_with(holds), "{said}");
        }
    }

    /// D-047: the Authority Plane's space says what it does not know again and what to do; no other
    /// space does, the Host's own among them.
    #[test]
    fn an_authority_plane_says_which_certificates_it_does_not_know_again() {
        let authority_plane = Space::new(
            PlaneId::from_bytes([8; 16]),
            PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/authority-plane",
            )
            .expect("an identifier"),
        )
        .expect("a space");
        let told = not_known_again(Some(&authority_plane)).expect("said");
        for said in [
            "its first token after the snapshot",
            "a CRL that lists it refuses it as before",
            "its key is not denied under another certificate",
            "give a new key to whoever had a certificate revoked since the snapshot",
            "`permguard authority revocations revoke-host`",
        ] {
            assert!(told.contains(said), "{said}: {told}");
        }
        assert_eq!(not_known_again(Some(&control_plane())), None);
        assert_eq!(not_known_again(None), None);
    }

    fn numbered(records: Vec<AuditRecord>) -> Vec<Numbered> {
        records
            .into_iter()
            .enumerate()
            .map(|(index, record)| Numbered {
                seq: SecuritySeq::new(0, index as u64 + 1).expect("a number"),
                standing: Standing::Proved,
                records: vec![record],
            })
            .collect()
    }

    /// D-WP85-22: a Control Plane's space decodes its catalog's records and its registrations',
    /// each by its action; a record no registered type decodes, a numbered phase record written
    /// before the record of its own, is the gap of that space, answered, never a failure of the
    /// command.
    #[test]
    fn sec_027_a_record_no_registered_type_decodes_is_the_gap_of_its_space_alone() {
        let zone = serde_json::json!({
            "id": "0198f2aa-0000-7000-8000-0000000000c1",
            "name": "payroll",
            "tenant": "platform",
            "created_at": 1,
            "updated_at": 1,
            "revision": 1,
        })
        .to_string();
        let recorded = record(
            permguard_control_plane::security::ZONES,
            &[
                ("change", FactValue::Text("created".to_owned())),
                ("after", FactValue::Text(zone)),
                ("security_epoch", FactValue::Uint(0)),
                ("security_number", FactValue::Uint(1)),
            ],
        );
        let decoded = decode(Some(&control_plane()), &numbered(vec![recorded.clone()]))
            .expect("a registered type decodes it");
        assert!(matches!(decoded.mutations, Mutations::Control(ref held) if held.len() == 1));

        let phase = record(
            "catalog.zone.created",
            &[
                ("security_epoch", FactValue::Uint(0)),
                ("security_number", FactValue::Uint(2)),
            ],
        );
        let gap = decode(Some(&control_plane()), &numbered(vec![recorded, phase]))
            .err()
            .expect("a gap");
        assert!(
            matches!(&gap, Gap::Unregistered { name, .. } if name == "catalog.zone.created"),
            "{gap}"
        );
    }

    /// Restore and clone, `recovery_uncertain`: each gap, fork, trail behind and rollback an
    /// Audit Plane shows becomes what is missing of the space that wrote the trail, with the digest of
    /// the record it goes to when the Audit Plane says it. A gap whose trail no list shows counts for
    /// every space, whatever another trail of its name is; an Audit Plane that leaves one of the four
    /// out proves nothing.
    #[test]
    fn what_an_audit_plane_shows_missing_counts_for_the_space_that_wrote_it() {
        const ONE: &str = "0198f2aa-0000-7000-8000-000000000001";
        const TWO: &str = "0198f2aa-0000-7000-8000-000000000002";
        let trail = |plane_id: Option<&str>, resource: &str, digest: &str, more| {
            let mut trail = serde_json::json!({
                "plane_id": plane_id, "class": "security", "resource": resource,
                "digest": digest, "trail": digest,
            });
            let serde_json::Value::Object(more) = more else {
                unreachable!("an object")
            };
            trail.as_object_mut().expect("an object").extend(more);
            trail
        };
        let none = || serde_json::json!({});
        let listed = [
            trail(Some(ONE), "plane/control", "sha256:one", none()),
            trail(Some(TWO), "plane/control", "sha256:two", none()),
            trail(None, "host", "sha256:host", none()),
        ];
        let record = Digest::compute(b"a record");
        let gap = |digest: &str, through: u64, record| {
            serde_json::json!({
                "trail": digest, "from_seq": 1, "to_seq": 1, "to_record": "sha256:missing",
                "through_seq": through, "through_record": record,
            })
        };
        let shown = serde_json::json!({
            "forks": [{"trail": "sha256:two", "at_seq": 2, "batch": "sha256:batch"}],
            "gaps": [
                gap("sha256:one", 3, serde_json::json!(record.to_string())),
                gap("sha256:host", 4, serde_json::json!(null)),
                gap("sha256:gone", 5, serde_json::json!("no digest")),
            ],
            "behind": [
                trail(Some(TWO), "zone/z", "sha256:zone", serde_json::json!({
                    "host_last_seq": 6, "host_last_record": record.to_string(),
                    "host_checkpoint": "sha256:seal", "kept_last_seq": null,
                    "unreadable": false,
                })),
                trail(Some(ONE), "zone/y", "sha256:zone-y", serde_json::json!({
                    "host_last_seq": 6, "host_checkpoint": null, "kept_last_seq": 6,
                    "unreadable": true,
                })),
            ],
            "audit_rollback": [
                trail(None, "host", "sha256:host", serde_json::json!({"acknowledged": 7})),
                trail(None, "host", "sha256:host", serde_json::json!({"acknowledged": null})),
            ],
        });
        let host = PlaneId::HOST.to_string();
        let found: Vec<_> = shortfalls_of("audit", &shown, &listed)
            .expect("all four shown")
            .into_iter()
            .map(|(space, short)| {
                let named = short.record.is_some_and(|named| named == record);
                (space, short.trail, short.through, named, short.finding)
            })
            .collect();
        let of = |space: &str, name: &str, through, named, finding| {
            let (space, name) = (Some(space.to_owned()), Some(name.to_owned()));
            (space, name, through, named, finding)
        };
        use Finding::{AuditRollback, TrailBehind, TrailForked, TrailGap};
        assert_eq!(
            found,
            [
                of(TWO, "security:plane/control", Some(2), false, TrailForked),
                of(ONE, "security:plane/control", Some(3), true, TrailGap),
                of(&host, "security:host", Some(4), false, TrailGap),
                (None, None, Some(5), false, TrailGap),
                of(TWO, "security:zone/z", Some(6), true, TrailBehind),
                of(ONE, "security:zone/y", None, false, TrailBehind),
                of(&host, "security:host", None, false, AuditRollback),
                of(&host, "security:host", None, false, AuditRollback),
            ]
        );

        for member in ["gaps", "forks", "behind", "audit_rollback"] {
            let mut older = shown.clone();
            older.as_object_mut().expect("an object").remove(member);
            let why = shortfalls_of("audit", &older, &listed).expect_err("not said");
            assert!(why.contains(member), "{why}");
        }
        assert!(
            shortfalls_of("audit", &serde_json::json!({})["completeness"], &listed).is_err(),
            "an export without its `completeness`"
        );
    }

    /// Restore and clone, `recovery_uncertain`: a space the Audit Plane does not say the Host ever
    /// stated is not proved by what it keeps of it, and an older one that says it of none proves
    /// none.
    #[test]
    fn a_space_the_host_never_stated_is_uncertain() {
        let one = "0198f2aa-0000-7000-8000-000000000001".to_owned();
        let two = "0198f2aa-0000-7000-8000-000000000002".to_owned();
        let host = PlaneId::HOST.to_string();
        let spaces = [host.clone(), one.clone(), two.clone()];
        let silent = |stated: &[serde_json::Value]| -> Vec<String> {
            never_stated("audit", &spaces, stated)
                .into_iter()
                .filter_map(|(space, short)| short.through.is_none().then_some(space).flatten())
                .collect()
        };
        let at = "2026-12-30T00:00:00Z";
        assert_eq!(
            silent(&[
                serde_json::json!({"plane_id": null, "stated_at": at}),
                serde_json::json!({"plane_id": one, "stated_at": at}),
                serde_json::json!({"plane_id": two, "stated_at": null}),
            ]),
            std::slice::from_ref(&two)
        );
        assert_eq!(silent(&[]), spaces);
    }
}
