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
//!               counter raised to the watermark, the space settled in the marker
//! ```
//!
//! | Outcome              | The space                                                              |
//! | -------------------- | ---------------------------------------------------------------------- |
//! | proved               | `reconciled`: its Plane serves at its next start                        |
//! | `not_ready`          | still awaiting: a mutation this build does not decode, or that the restored state refuses |
//! | `recovery_uncertain` | not proved: a missing number, a fork, a trail not shown to be the snapshot's, an Audit Plane that does not answer or shows less of a trail than the Host wrote: still awaiting, unless `--accept-risk` names why and `--operator` who: then `risk_accepted`, a new epoch opened, never shown as reconciled |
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

use permguard_core::authz::Resource;
use permguard_core::codes;
use permguard_core::identifier::{HostId, Kind, Tenant, Uuid};
use permguard_core::security::{Gap, MutationRegistry, SecuritySeq};
use permguard_host::audit::checkpoint::Keys;
use permguard_host::membership::registration::registrar::{Change, RegistrationStore};
use permguard_host::membership::security::Recorded;
use permguard_host::membership::store::MemberStore;
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{Applied, Applying, Begin, Engine, Failure as Refused};
use permguard_host::restore::reconcile::{
    self, Exported, Numbered, Outcome, Segment, Shortfall, Snapshot,
};
use permguard_host::restore::{
    self, Awaiting, RestoreStore, RiskPlan, Settled, Settlement, VolumeRestore,
};
use permguard_host::spaces::{PlaneId, Space, SpaceStore as _, Spaces, VolumeSpaces};
use permguard_host::storage::volume::Volume;
use permguard_objects::digest::Digest;

use super::host::{audit_offline, hold, open_identity, render_json, volume_of};
use super::offline_ops::server_config_of;
use crate::args::Globals;
use crate::failure::Failure;
use crate::trace::Trace;

/// What reconcile answers of one space.
#[derive(Debug, Serialize)]
struct SpaceReport {
    plane_id: String,
    identifier: String,
    /// `reconciled`, `risk_accepted`, `not_ready` or `recovery_uncertain`.
    state: &'static str,
    /// The last `security_seq` it holds once settled, `<epoch>.<number>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    watermark: Option<String>,
    /// The security mutations replayed.
    replayed: usize,
    /// What reconcile could not replay and why, each named: a rotation or a reset after the
    /// snapshot, whose private half no trail holds (the operator rotates again), a key revoked
    /// that the restored Host never held.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unreplayable: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<String>,
    /// Under `regulated`, the plan another operator approves: `restore reconcile approve <plan>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<String>,
}

/// What the Audit Planes hold of the Host's trails.
#[derive(Default)]
struct Fetched {
    /// The trails, by the space that wrote them and their name.
    trails: BTreeMap<(String, String), Vec<Segment>>,
    /// What each Audit Plane shows missing of them, by the space that wrote them; `None` for a
    /// trail it names by a digest nothing else it answers has: it may be of any space.
    shortfalls: Vec<(Option<String>, Shortfall)>,
}

/// What reconcile does with a space whose completeness cannot be proved, besides reporting it
/// `recovery_uncertain` (`req1-iam-community.md` Restore and clone; D-890).
pub enum Settling {
    /// `--accept-risk` and `--operator`: settled `risk_accepted` at once, recorded with who and
    /// why, outside `regulated`.
    Accept { reason: String, operator: String },
    /// The same under `regulated`, whose `operations.dual_control` asks a second operator: a plan
    /// naming the space, the last number it holds, why and who, which another operator approves.
    Plan { reason: String, operator: String },
    /// `restore reconcile approve <plan> --operator`: the plan settled as `risk_accepted`, by an
    /// operator other than the one who planned it.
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
    let Some(marker) = awaited(&store, globals, trace)? else {
        return Ok(());
    };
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
        Some(space) => volume_stores(&held, &config, space),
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
                move |plane_id| permguard_host::spaces::remove_on_volume(&root, plane_id)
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
    let backend = super::shared::SharedBackend::connect(server_config, trace)?;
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
        if ring.id() == permguard_host::keys::ring::HOST_OPERATIONS {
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
                move |plane_id| {
                    fence
                        .retire_space(&connected, plane_id)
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

/// The `dr` marker `store` holds, when some space still awaits reconcile: `None`, answered
/// already, when every space it left awaiting is settled.
fn awaited(
    store: &dyn RestoreStore,
    globals: &Globals,
    trace: &Trace,
) -> Result<Option<restore::Marker>, Failure> {
    let marker = store
        .load()
        .map_err(Failure::unavailable)?
        .filter(|marker| marker.mode == restore::Mode::Dr)
        .ok_or_else(|| {
            Failure::usage("the Host was not restored as `dr`: no space awaits reconcile")
        })?;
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

/// Judges and settles every space `host`'s marker leaves awaiting, each on its own: a space whose
/// records do not prove, or do not replay, is reported and stays awaiting, and the others are
/// still settled.
fn settle_all(
    globals: &Globals,
    host: Restored<'_>,
    settling: Option<&Settling>,
    trace: &Trace,
) -> Result<Vec<SpaceReport>, Failure> {
    let Restored {
        engine,
        audit,
        marker_store,
        mut marker,
        spaces,
        host_id,
        keys,
        stores,
    } = host;
    if let Some(Settling::Approve { plan, operator }) = settling {
        return approve(engine, marker_store, &marker, plan, operator).map(|report| vec![report]);
    }
    let waiting: Vec<Awaiting> = marker
        .awaiting
        .iter()
        .filter(|space| marker.awaits(space.plane_id))
        .cloned()
        .collect();
    // A restored Authority Plane issues no token until it is reconciled: its space is read by the
    // recovery principal's certificate (D-892), every other space with a token.
    let authority = |plane_id: PlaneId| {
        spaces
            .iter()
            .any(|space| space.plane_id() == plane_id && space.kind() == Kind::AuthorityPlane)
    };
    let (recovering, tokened): (Vec<Awaiting>, Vec<Awaiting>) = waiting
        .iter()
        .cloned()
        .partition(|space| authority(space.plane_id));
    let fetched = fetch(globals, &host_id, &tokened, trace);
    let recovered = (!recovering.is_empty()).then(|| recover(globals, &host_id, trace));
    let mut reports = Vec::new();
    for awaiting in waiting {
        // The Host's own space is in no registry: it is the Host.
        let space = match awaiting.plane_id == PlaneId::HOST {
            true => None,
            false => Some(
                spaces
                    .iter()
                    .find(|space| space.plane_id() == awaiting.plane_id)
                    .cloned()
                    .ok_or_else(|| {
                        Failure::unavailable(format!(
                            "the space {} awaits reconcile and the registry does not hold it",
                            awaiting.plane_id
                        ))
                    })?,
            ),
        };
        let identifier = space.as_ref().map_or_else(
            || format!("host/{}", host_id.hyphenated()),
            |space| space.identifier().to_string(),
        );
        let read = match &recovered {
            Some(recovered) if authority(awaiting.plane_id) => recovered,
            _ => &fetched,
        };
        let outcome = match (read, &awaiting.trails) {
            (Err(why), _) => Outcome::Uncertain(why.clone()),
            (Ok(_), None) => Outcome::Uncertain(
                "the restore did not record what the snapshot knew of the space's trails, for \
                 they did not read or an earlier version ran it: nothing tells the snapshot's \
                 records from those written since"
                    .to_owned(),
            ),
            (Ok(fetched), Some(known)) => {
                let of = awaiting.plane_id.to_string();
                let exported: Vec<Exported> = fetched
                    .trails
                    .iter()
                    .filter(|((plane_id, _), _)| *plane_id == of)
                    .map(|((_, name), segments)| Exported {
                        name: name.clone(),
                        segments: segments.clone(),
                    })
                    .collect();
                let shortfalls: Vec<Shortfall> = fetched
                    .shortfalls
                    .iter()
                    .filter(|(plane_id, _)| plane_id.as_ref().is_none_or(|held| *held == of))
                    .map(|(_, shortfall)| shortfall.clone())
                    .collect();
                reconcile::reconcile(
                    awaiting.plane_id,
                    host_id,
                    &Snapshot {
                        last: awaiting.last,
                        known,
                        record: &|known, seq| {
                            reconcile::snapshot_record(audit, awaiting.plane_id, known, seq)
                        },
                    },
                    &exported,
                    &shortfalls,
                    &keys,
                )
            }
        };
        let report =
            |state: &'static str, watermark: Option<SecuritySeq>, replayed, why| SpaceReport {
                plane_id: awaiting.plane_id.to_string(),
                identifier: identifier.clone(),
                state,
                watermark: watermark.map(|seq| seq.to_string()),
                replayed,
                unreplayable: Vec::new(),
                why,
                plan: None,
            };
        let now = permguard_core::time::unix_now();
        match outcome {
            Outcome::Proved {
                mutations: proved,
                watermark,
            } => {
                // A record no registered type decodes is a gap of this space alone: it stays
                // awaiting, reported, as a missing number does.
                let decoded = match decode(space.as_ref(), &proved) {
                    Ok(decoded) => decoded,
                    Err(gap) => {
                        reports.push(report(
                            codes::client::NOT_READY,
                            awaiting.last,
                            0,
                            Some(gap.to_string()),
                        ));
                        continue;
                    }
                };
                let into = stores(space.as_ref())?;
                let notes = std::cell::RefCell::new(decoded.unreplayable());
                let settled = Settled {
                    plane_id: awaiting.plane_id,
                    settlement: Settlement::Reconciled,
                    watermark,
                    at: now,
                    by: super::host::INITIATOR.to_owned(),
                };
                match settle(
                    engine,
                    marker_store,
                    &marker,
                    settled,
                    Initiator::System(super::host::INITIATOR.to_owned()),
                    |applying| {
                        let noted = decoded.apply(&into, applying, now)?;
                        notes.borrow_mut().extend(noted);
                        Ok(())
                    },
                    None,
                ) {
                    Ok(next) => {
                        marker = next;
                        let unreplayable = notes.into_inner();
                        for note in &unreplayable {
                            trace.say(format!("{identifier}: not replayed: {note}"));
                        }
                        trace.say(format!(
                            "{identifier}: {} security mutations replayed, reconciled to {}",
                            proved.len() - unreplayable.len(),
                            watermark.map_or_else(|| "none".to_owned(), |seq| seq.to_string())
                        ));
                        reports.push(SpaceReport {
                            unreplayable,
                            ..report("reconciled", watermark, proved.len(), None)
                        });
                    }
                    // A mutation the stopped state refuses: nothing of it was kept.
                    Err(refused) => reports.push(report(
                        codes::client::NOT_READY,
                        awaiting.last,
                        0,
                        Some(refused.message),
                    )),
                }
            }
            Outcome::Uncertain(why) => match settling {
                None | Some(Settling::Approve { .. }) => {
                    reports.push(report("recovery_uncertain", awaiting.last, 0, Some(why)));
                }
                Some(Settling::Accept { reason, operator }) => {
                    let (next, opened) = accept_risk(
                        engine,
                        marker_store,
                        &marker,
                        &awaiting,
                        reason,
                        operator,
                        now,
                    )?;
                    marker = next;
                    reports.push(report("risk_accepted", Some(opened), 0, Some(why)));
                }
                Some(Settling::Plan { reason, operator }) => {
                    let plan = RiskPlan {
                        plan_id: random_id()?,
                        plane_id: awaiting.plane_id,
                        last: awaiting.last,
                        reason: reason.clone(),
                        operator: operator.clone(),
                        at: now,
                    };
                    marker = plan_risk(engine, marker_store, &marker, plan.clone())?;
                    trace.say(format!(
                        "{identifier}: under `regulated` another operator approves: permguard \
                         restore reconcile approve {} --operator <name>",
                        Uuid::from_bytes(plan.plan_id)
                    ));
                    reports.push(SpaceReport {
                        plan: Some(Uuid::from_bytes(plan.plan_id).to_string()),
                        ..report("risk_planned", awaiting.last, 0, Some(why))
                    });
                }
            },
        }
    }
    Ok(reports)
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

/// Settles `awaiting` as `risk_accepted`, on `operator`'s word for `reason`: the next epoch opens
/// at 1, its first record naming the last number the space holds. Answers the marker and the
/// epoch opened.
fn accept_risk(
    engine: &dyn Engine,
    store: &dyn RestoreStore,
    marker: &restore::Marker,
    awaiting: &Awaiting,
    reason: &str,
    operator: &str,
    now: u64,
) -> Result<(restore::Marker, SecuritySeq), Failure> {
    let opened = awaiting
        .last
        .unwrap_or(SecuritySeq::FIRST)
        .next_epoch()
        .ok_or_else(|| Failure::unavailable("the space's epochs are spent"))?;
    let crossed = awaiting.last.map_or(0, SecuritySeq::number);
    let settled = Settled {
        plane_id: awaiting.plane_id,
        settlement: Settlement::RiskAccepted {
            reason: reason.to_owned(),
        },
        watermark: Some(opened),
        at: now,
        by: operator.to_owned(),
    };
    let next = settle(
        engine,
        store,
        marker,
        settled,
        Initiator::Principal {
            name: operator.to_owned(),
            issuer: None,
        },
        |_| Ok(()),
        Some((opened, crossed, reason)),
    )?;
    Ok((next, opened))
}

/// Records `plan` in the marker, one operation of the mutation transaction, audited
/// `host.restore.risk_planned` with who planned it: the space stays awaiting until another
/// operator approves it (D-890).
fn plan_risk(
    engine: &dyn Engine,
    store: &dyn RestoreStore,
    marker: &restore::Marker,
    plan: RiskPlan,
) -> Result<restore::Marker, Failure> {
    let next = marker.plan(plan.clone()).map_err(Failure::internal)?;
    let target = Some(restore::risk_plan_target(&plan.plan_id));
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
                target: target.clone(),
            },
            |_: &Applying<'_>| {
                store.store(&next).map_err(Refused::Indeterminate)?;
                Ok(Applied {
                    revision: plan.at,
                    target: target.clone(),
                    value: (),
                })
            },
        )
        .map_err(|error| Failure::unavailable(format!("recording the plan: {error:?}")))?;
    Ok(next)
}

/// `restore reconcile approve`: the plan `plan_id` settled as `risk_accepted` by `operator`, who
/// is not the operator who planned it (`operations.dual_control`, D-890); both are recorded.
fn approve(
    engine: &dyn Engine,
    store: &dyn RestoreStore,
    marker: &restore::Marker,
    plan_id: &[u8; 16],
    operator: &str,
) -> Result<SpaceReport, Failure> {
    let plan = marker.risk_plan(plan_id).cloned().ok_or_else(|| {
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
    let awaiting = Awaiting {
        plane_id: plan.plane_id,
        last: plan.last,
        trails: None,
    };
    let reason = format!("{} (planned by {})", plan.reason, plan.operator);
    let (_, opened) = accept_risk(
        engine,
        store,
        marker,
        &awaiting,
        &reason,
        operator,
        permguard_core::time::unix_now(),
    )?;
    Ok(SpaceReport {
        plane_id: plan.plane_id.to_string(),
        identifier: plan.plane_id.to_string(),
        state: "risk_accepted",
        watermark: Some(opened.to_string()),
        replayed: 0,
        unreplayable: Vec::new(),
        why: Some(reason),
        plan: Some(Uuid::from_bytes(*plan_id).to_string()),
    })
}

/// Renders `reports`, and refuses `restore_not_reconciled` when a space is left awaiting.
fn answer(reports: Vec<SpaceReport>, globals: &Globals, trace: &Trace) -> Result<(), Failure> {
    let unsettled: Vec<String> = reports
        .iter()
        .filter(|report| {
            report.state == codes::client::NOT_READY
                || report.state == "recovery_uncertain"
                || report.state == "risk_planned"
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

/// Every trail of the awaiting spaces the Audit Planes hold, exported whole, and what each shows
/// missing of the Host's trails: at the active one, then at each of its `history`. The active one
/// not answering leaves every space uncertain; one of the `history` not answering is judged where a
/// handover names it.
fn fetch(
    globals: &Globals,
    host_id: &HostId,
    waiting: &[Awaiting],
    trace: &Trace,
) -> Result<Fetched, String> {
    let planes = super::audit::audit_planes(globals, trace)
        .map_err(|failure| format!("the Audit Plane cannot be reached: {}", failure.message))?;
    let host = host_id.hyphenated();
    let spaces: Vec<String> = waiting
        .iter()
        .map(|space| space.plane_id.to_string())
        .collect();
    let mut fetched = Fetched::default();
    for (index, (identifier, client)) in planes.iter().enumerate() {
        let answered = client.hosts(Some(&host), None).and_then(|view| {
            let mut trails = Vec::new();
            for trail in view["trails"].as_array().cloned().unwrap_or_default() {
                let plane_id = space_of(&trail);
                if !spaces.contains(&plane_id) {
                    continue;
                }
                let resource = trail["resource"].as_str().unwrap_or_default().to_owned();
                // Filed as the Audit Plane files it: the tenant the resource names, `platform`
                // for the Host's and a Plane's own (`Resource::filed_under`).
                let tenant = Resource::parse(&resource)
                    .map(|parsed| parsed.filed_under())
                    .unwrap_or(Tenant::Platform);
                let digest = trail["digest"].as_str().unwrap_or_default().to_owned();
                let export = client.export(&tenant.to_string(), &digest)?;
                trails.push((plane_id, trail, export));
            }
            Ok((view, trails))
        });
        let (view, trails) = match answered {
            Ok(answered) => answered,
            Err(failure) if index == 0 => {
                return Err(format!(
                    "the Audit Plane {identifier} did not answer: {}",
                    failure.detail
                ));
            }
            Err(failure) => {
                trace.say(format!(
                    "the Audit Plane {identifier}, before the active one, did not answer: {}",
                    failure.detail
                ));
                continue;
            }
        };
        for (plane_id, trail, export) in trails {
            let (name, segment) = segment_of(identifier, &trail, &export)?;
            fetched
                .trails
                .entry((plane_id, name))
                .or_default()
                .push(segment);
        }
        if index == 0 {
            fetched.shortfalls.extend(never_stated(
                identifier,
                &spaces,
                view["stated"].as_array().map_or(&[][..], Vec::as_slice),
            ));
        }
        let listed = view["trails"].as_array().map_or(&[][..], Vec::as_slice);
        fetched
            .shortfalls
            .extend(shortfalls_of(identifier, &view, listed)?);
    }
    Ok(fetched)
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
            forked: true,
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
            forked: false,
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
                    forked: false,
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
                forked: false,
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
                forked: false,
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
                forked: false,
                shown,
            };
            (Some(space.clone()), shortfall)
        })
        .collect()
}

/// The trail `trail` exported as `export` at the Audit Plane `audit_plane`: its name, and the
/// segment of it that Audit Plane holds.
fn segment_of(
    audit_plane: &str,
    trail: &serde_json::Value,
    export: &serde_json::Value,
) -> Result<(String, Segment), String> {
    let name = name_of(trail);
    let decode = |items: &serde_json::Value, field: &str| -> Result<Vec<Vec<u8>>, String> {
        items
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|item| {
                URL_SAFE_NO_PAD
                    .decode(item[field].as_str().unwrap_or_default())
                    .map_err(|error| format!("an export of `{name}`: {error}"))
            })
            .collect()
    };
    let segment = Segment {
        audit_plane: audit_plane.to_owned(),
        records: decode(&export["records"], "record")?,
        seals: decode(&export["checkpoints"], "envelope")?,
    };
    Ok((name, segment))
}

/// The trails of the Host's Authority Plane space, read whole by the recovery principal's
/// certificate this command line presents, with no token (D-892): at the active Audit Plane, then
/// at each of its `history`, as [`fetch`] reads the other spaces. The active one not answering
/// leaves the space uncertain.
fn recover(globals: &Globals, host_id: &HostId, trace: &Trace) -> Result<Fetched, String> {
    let planes = recovery_planes(globals, trace).map_err(|failure| {
        format!(
            "the Audit Plane cannot be read by the recovery principal: {}",
            failure.message
        )
    })?;
    let host = host_id.hyphenated();
    let mut fetched = Fetched::default();
    for (index, (identifier, client)) in planes.iter().enumerate() {
        let export = match client.recovery_export(&host) {
            Ok(export) => export,
            Err(failure) if index == 0 => {
                return Err(format!(
                    "the Audit Plane {identifier} did not answer the recovery principal: {}",
                    failure.detail
                ));
            }
            Err(failure) => {
                trace.say(format!(
                    "the Audit Plane {identifier}, before the active one, did not answer the \
                     recovery principal: {}",
                    failure.detail
                ));
                continue;
            }
        };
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
        for exported in export["trails"].as_array().cloned().unwrap_or_default() {
            let (name, segment) = segment_of(identifier, &exported["trail"], &exported)?;
            listed.push(exported["trail"].clone());
            fetched
                .trails
                .entry((plane_id.clone(), name))
                .or_default()
                .push(segment);
        }
        fetched
            .shortfalls
            .extend(shortfalls_of(identifier, &export["completeness"], &listed)?);
    }
    Ok(fetched)
}

/// Every Audit Plane the platform record names, the active one then each of its `history`, each
/// proved under the platform anchor and asked with the certificate this command line presents,
/// the recovery principal's, and no token.
fn recovery_planes(
    globals: &Globals,
    trace: &Trace,
) -> Result<Vec<(String, permguard_client::audit::AuditClient)>, Failure> {
    use permguard_client::tls::ServerTrusted;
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
        let client = permguard_client::audit::AuditClient::new(
            &url,
            &tls,
            crate::narrator::for_run(globals.verbose),
        )
        .map_err(Failure::usage)?;
        clients.push((identifier.to_string(), client));
    }
    Ok(clients)
}

/// Settles `settled` in one operation of the mutation transaction: `apply` replays the space's
/// mutations, the space's counter is raised to the watermark, a space settled as `risk_accepted`
/// writes the first record of the epoch it opens, and the marker records it, last.
fn settle(
    engine: &dyn Engine,
    store: &dyn RestoreStore,
    marker: &restore::Marker,
    settled: Settled,
    initiator: Initiator,
    apply: impl Fn(&Applying<'_>) -> Result<(), String>,
    opening: Option<(SecuritySeq, u64, &str)>,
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
                if let Some((opened, crossed, reason)) = opening {
                    let space = settled.plane_id.to_string();
                    let facts = [
                        ("plane_id", permguard_core::audit::Fact::Text(&space)),
                        (
                            "security_epoch",
                            permguard_core::audit::Fact::Uint(opened.epoch()),
                        ),
                        (
                            "security_number",
                            permguard_core::audit::Fact::Uint(opened.number()),
                        ),
                        (
                            reconcile::CROSSED_EPOCH,
                            permguard_core::audit::Fact::Uint(opened.epoch() - 1),
                        ),
                        (
                            reconcile::CROSSED_NUMBER,
                            permguard_core::audit::Fact::Uint(crossed),
                        ),
                        ("reason", permguard_core::audit::Fact::Text(reason)),
                    ];
                    engine
                        .project(
                            &permguard_core::audit::AuditEvent::new(
                                restore::AUDIT_RISK_ACCEPTED,
                                permguard_core::audit::Subject::System("restore"),
                            )
                            .in_space(*settled.plane_id.as_bytes())
                            .with_facts(&facts),
                        )
                        .map_err(Refused::Refused)?;
                }
                store.store(&next).map_err(Refused::Indeterminate)?;
                Ok(Applied {
                    revision: settled.watermark.map_or(0, SecuritySeq::number),
                    target: target.clone(),
                    value: (),
                })
            },
        )
        .map_err(|error| Failure::unavailable(format!("settling the space: {error:?}")))?;
    Ok(next)
}

/// The stopped Plane's stores of one space, which its mutations are written back into.
enum Stores {
    Authority(permguard_authority_plane::replay::State),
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

/// The mutations of one space, decoded by the types its Plane registers.
enum Decoded {
    Authority(Vec<permguard_authority_plane::security::Mutation>),
    /// A Control Plane's space holds three kinds of record: its catalog's and fences', its
    /// registrations' (`host.registration.recorded`) and its memberships'
    /// (`host.membership.recorded`), each decoded by its action.
    Control(Vec<Control>),
    Host(Vec<Hosted>),
}

/// One security mutation of the Host's own space: replayed, or named as what no trail can
/// replay.
enum Hosted {
    Replay(permguard_host::restore::host::Mutation),
    /// A rotation or a reset after the snapshot: its private half is in no trail.
    Unreplayable(String),
}

/// One security mutation of a Control Plane's space.
enum Control {
    Catalog(permguard_control_plane::security::Mutation),
    Registration(Change),
    Membership(Recorded),
}

/// Decodes `proved` for `space`, every record by the type its action names: the first record of
/// an epoch a `risk_accepted` opened carries no mutation, the counter crosses it; any other
/// record no type registered for the space decodes is the gap answered.
fn decode(space: Option<&Space>, proved: &[Numbered]) -> Result<Decoded, Gap> {
    let records = proved
        .iter()
        .flat_map(|mutation| &mutation.records)
        .filter(|record| record.action != restore::AUDIT_RISK_ACCEPTED);
    let Some(space) = space else {
        let mut registry = MutationRegistry::default();
        permguard_host::restore::host::register(&mut registry).map_err(registration_failed)?;
        return records
            .map(|record| {
                if permguard_host::restore::host::UNREPLAYABLE.contains(&record.action.as_str()) {
                    return Ok(Hosted::Unreplayable(format!(
                        "`{}` numbered {}: its private half is in no trail; rotate again",
                        record.action,
                        reconcile::security_seq_of(record)
                            .map_or_else(|| "?".to_owned(), |seq| seq.to_string())
                    )));
                }
                registry
                    .decode(&record.action, 1, &reconcile::replay_bytes(record))
                    .map(Hosted::Replay)
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Decoded::Host);
    };
    match space.kind() {
        Kind::AuthorityPlane => {
            let mut registry = MutationRegistry::default();
            permguard_authority_plane::security::register(&mut registry)
                .map_err(registration_failed)?;
            records
                .map(|record| registry.decode(&record.action, 1, &reconcile::replay_bytes(record)))
                .collect::<Result<Vec<_>, _>>()
                .map(Decoded::Authority)
        }
        Kind::ControlPlane => {
            let mut catalog = MutationRegistry::default();
            permguard_control_plane::security::register(&mut catalog)
                .map_err(registration_failed)?;
            let mut registrations = MutationRegistry::default();
            permguard_host::membership::registration::registrar::register(&mut registrations)
                .map_err(registration_failed)?;
            let mut memberships = MutationRegistry::default();
            permguard_host::membership::security::register(&mut memberships)
                .map_err(registration_failed)?;
            records
                .map(|record| {
                    let bytes = reconcile::replay_bytes(record);
                    match catalog.decode(&record.action, 1, &bytes) {
                        Err(Gap::Unregistered { .. }) => {
                            match registrations.decode(&record.action, 1, &bytes) {
                                Err(Gap::Unregistered { .. }) => memberships
                                    .decode(&record.action, 1, &bytes)
                                    .map(Control::Membership),
                                decoded => decoded.map(Control::Registration),
                            }
                        }
                        decoded => decoded.map(Control::Catalog),
                    }
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Decoded::Control)
        }
        // No other kind awaits reconcile (`restore::awaiting`): its records are a gap.
        _ => match records.into_iter().next() {
            None => Ok(Decoded::Control(Vec::new())),
            Some(record) => Err(Gap::Unregistered {
                name: record.action.clone(),
                version: 1,
            }),
        },
    }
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
    /// What of it no trail can replay, named.
    fn unreplayable(&self) -> Vec<String> {
        match self {
            Self::Host(mutations) => mutations
                .iter()
                .filter_map(|mutation| match mutation {
                    Hosted::Unreplayable(note) => Some(note.clone()),
                    Hosted::Replay(_) => None,
                })
                .collect(),
            Self::Authority(_) | Self::Control(_) => Vec::new(),
        }
    }

    /// Writes every mutation back into `stores`, in order, inside the operation `applying` names;
    /// answers what it found nothing to write back for.
    fn apply(
        &self,
        stores: &Stores,
        applying: &Applying<'_>,
        now: u64,
    ) -> Result<Vec<String>, String> {
        match (self, stores) {
            (Self::Host(mutations), Stores::Host(state)) => {
                let mut notes = Vec::new();
                for mutation in mutations {
                    if let Hosted::Replay(mutation) = mutation
                        && let Some(note) =
                            permguard_host::restore::host::apply(state, applying, mutation)?
                    {
                        notes.push(note);
                    }
                }
                Ok(notes)
            }
            (Self::Authority(mutations), Stores::Authority(state)) => {
                for mutation in mutations {
                    permguard_authority_plane::replay::apply(
                        state,
                        Some(applying),
                        mutation.clone(),
                        now,
                    )?;
                }
                Ok(Vec::new())
            }
            (
                Self::Control(mutations),
                Stores::Control {
                    state,
                    registrations,
                    members,
                },
            ) => {
                let operation = applying.operation_id().to_string();
                let mut changes = Vec::new();
                let mut memberships = Vec::new();
                for mutation in mutations {
                    match mutation {
                        Control::Catalog(mutation) => {
                            permguard_control_plane::security::apply(state, mutation, &operation)?;
                        }
                        Control::Registration(change) => changes.push(change),
                        Control::Membership(recorded) => memberships.push(recorded.clone()),
                    }
                }
                // The memberships it coordinates written back into their journal, each entry
                // once, in the order the space numbered them.
                permguard_host::membership::security::replay_recorded(
                    members.as_ref(),
                    &memberships,
                )?;
                // Registrations are written back in one write of the space's registry, its
                // revision raised once.
                if changes.is_empty() {
                    return Ok(Vec::new());
                }
                let mut registry = registrations.load()?;
                let expected = registry.revision;
                for change in changes {
                    change.apply(&mut registry)?;
                }
                registry.revision = expected + 1;
                registrations.store(expected, &registry)?;
                Ok(Vec::new())
            }
            _ => Err("the space's mutations are not its stores'".to_owned()),
        }
    }
}

/// The stores of `space` on the volume `held`.
fn volume_stores(
    held: &Volume,
    config: &permguard_core::Config,
    space: &Space,
) -> Result<Stores, Failure> {
    match space.kind() {
        Kind::AuthorityPlane => Ok(Stores::Authority(authority_state(held, space)?)),
        _ => {
            let data = held
                .root()
                .join(space.directory())
                .join(permguard_host::spaces::DATA);
            let catalog = permguard_offline::factories::catalog_for(config, &data)
                .map_err(|error| Failure::unavailable(format!("the catalog: {error}")))?
                .ok_or_else(|| Failure::unavailable("this build composes no catalog"))?;
            Ok(Stores::Control {
                state: permguard_control_plane::security::State {
                    catalog,
                    fences: Arc::new(permguard_control_plane::fences::FileFences::new(
                        permguard_control_plane::plane::fences_directory(&data),
                    )),
                },
                registrations: Arc::new(
                    permguard_host::membership::registration::store::VolumeRegistrations::new(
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
            ))
        }
        _ => {
            let registrations = host
                .shared
                .handle::<permguard_host::membership::registration::store::SharedRegistrations>()
                .ok_or_else(|| Failure::internal("the shared backend keeps no registrations"))?;
            Ok(Stores::Control {
                state: permguard_control_plane::security::State {
                    catalog: host.shared.catalog(plane).map_err(Failure::internal)?,
                    fences: Arc::new(permguard_control_plane_postgres_s3::PostgresFences::new(
                        host.connected.database.clone(),
                        plane,
                    )),
                },
                registrations: (registrations.space)(plane).map_err(Failure::unavailable)?,
                members: (host.shared.members)(plane),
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
    use permguard_host::storage::Dir;

    // A store of another layout is never read, offline as at a start (SEC-055).
    let manifest = permguard_host::storage::layout::Layout::open(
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
    let options = held.journal_options(permguard_host::storage::journal::Options::default());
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
mod tests {
    #![allow(clippy::expect_used)]

    use std::collections::BTreeMap;

    use permguard_core::identifier::PermguardId;
    use permguard_host::audit::record::{AuditRecord, FactValue};
    use permguard_objects::digest::Digest;

    use super::*;

    fn record(action: &str, facts: &[(&str, FactValue)]) -> AuditRecord {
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

    fn numbered(records: Vec<AuditRecord>) -> Vec<Numbered> {
        records
            .into_iter()
            .enumerate()
            .map(|(index, record)| Numbered {
                seq: SecuritySeq::new(0, index as u64 + 1).expect("a number"),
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
        assert!(matches!(decoded, Decoded::Control(ref held) if held.len() == 1));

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
                (space, short.trail, short.through, named, short.forked)
            })
            .collect();
        let of = |space: &str, name: &str, through, named| {
            let (space, name) = (Some(space.to_owned()), Some(name.to_owned()));
            (space, name, through, named, false)
        };
        let fork = (
            Some(TWO.to_owned()),
            Some("security:plane/control".to_owned()),
            Some(2),
            false,
            true,
        );
        assert_eq!(
            found,
            [
                fork,
                of(ONE, "security:plane/control", Some(3), true),
                of(&host, "security:host", Some(4), false),
                (None, None, Some(5), false, false),
                of(TWO, "security:zone/z", Some(6), true),
                of(ONE, "security:zone/y", None, false),
                of(&host, "security:host", None, false),
                of(&host, "security:host", None, false),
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
