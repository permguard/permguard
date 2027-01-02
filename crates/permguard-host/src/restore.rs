// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Restore modes (WP-7.9; `req1-iam-community.md` Restore and clone, Files on the volume).
//!
//! A restore runs offline: the server stopped, `LOCK` held, the storage fence proven by a claim
//! generation above the one the snapshot's `BOOT` recorded, the volume scanned, then the mode's
//! identity transition, applied to every space of the Host. On `postgresql-s3` the fence is the
//! Host's lease and its generation, and the marker a row of the Host's shared state: the same
//! transition, through the same [`record`] and [`RestoreStore`].
//!
//! | Mode       | Identity       | Transition                                                                 |
//! | ---------- | -------------- | -------------------------------------------------------------------------- |
//! | `dr`       | same `host_id` | the spaces keep their identifiers; the next start mints a new boot id, and every lease is fresh; the Authority and Control Planes await `restore reconcile` |
//! | `forensic` | no serving     | the server refuses to start, so no space serves; the offline tools read the volume |
//! | `clone`    | new `host_id`  | the copied spaces retired, then an emergency reset: no copied membership, lease, producer run or space starts |
//!
//! ```text
//! host/RESTORE         view {1 v: 1, 2 mode, 3 at, 4 generation, 5 previous_boot_id, 6 plan_id,
//!                            7? awaiting: [{1 plane_id, 2 epoch, 3 number,
//!                                           4? trails: [{1 trail, 2? checkpoint, 3? acknowledged,
//!                                                        4? last_seq, 5? last_record,
//!                                                        6? judged_seq, 7? judged_record,
//!                                                        8? judged_audit_plane}]}],
//!                            8? settled: [{1 plane_id, 2 state, 3 epoch, 4 number, 5 at, 6 by,
//!                                          7? reason, 8? finding, 9? found,
//!                                          10? judged: [{1 trail, 2 seq, 3 record,
//!                                                        4 audit_plane}]}],
//!                            9? plans: [{1 plan_id, 2 plane_id, 3 epoch, 4 number, 5 reason,
//!                                        6 operator, 7 at, 8? finding, 9? found}],
//!                            10? audit_plane}
//! host/RESTORE-SPENT   view {1 v: 1, 2 plan_id, 3 receipt digest, 4 generation, 5 host_id,
//!                            6 previous_boot_id, 7 step, 8 resumed, 9 at}
//! ```
//!
//! A `clone` run is one approved operation carried to its end (D-1166): its plan is spent before
//! anything changes, then the copied spaces are retired, then the identity is reset, then the
//! marker is written. [`Spent`] records the receipt the run spent and the last durable step it
//! reached, before the plan is consumed and after each step. A run a crash stopped is completed by
//! `restore run` with the same receipt, which does only the steps after the one recorded, under the
//! plan's approvals, and records itself as a resumption; until then no server starts on the Host
//! ([`refused_start`]), and no other plan runs on it.
//!
//! The marker is written last, once the transition is done, as an operation of the mutation
//! transaction ([`record`]), through the Host's [`RestoreStore`]; it stays as the record of the
//! restore. The plan the run consumes is an operation of the same domain, [`PLAN`]. A `dr`
//! marker names the spaces of the Authority and Control Planes with the last `security_seq` the
//! snapshot holds of each, where `restore reconcile` starts: those Planes start not ready, waiting
//! on [`RESTORE_NOT_RECONCILED`], until it has run: `restore reconcile` ([`reconcile`]) settles each
//! space, `reconciled` up to the watermark the Audit Plane proved, or `risk_accepted` on the
//! operator's confirmation, recorded with its name and what reconcile found, never shown as
//! reconciled. A plan or a settlement of a build that did not record what it found names none.
//! Each settlement names the last record it judged of each trail and the Audit Plane that showed it,
//! and a restore from a snapshot taken after it keeps that beside what the snapshot knew of the trail.

use permguard_host_core::manifest::RestoreAnchor;
use std::collections::BTreeMap;

pub mod host;
pub mod reconcile;

use permguard_objects::cbor::{self, Value};

use permguard_core::codes::iam::RESTORE_NOT_RECONCILED as NOT_RECONCILED;
use permguard_core::identifier::{HostId, PermguardId, Uuid};
use permguard_core::security::SecuritySeq;

use crate::operations::journal::Initiator;
use crate::operations::mutation::{
    Applied, Applying, Begin, Domain, Engine, Failure, MutationError, Observed,
};
use crate::spaces::rules::PlaneRules;
use crate::spaces::{Space, SpaceStore as _, Spaces, VolumeSpaces};
use permguard_host_core::ids::{OperationId, PlaneId};
use permguard_host_core::records::Boot;
use permguard_host_core::storage::verify::Finding;
use permguard_host_core::storage::volume::Volume;
use permguard_host_core::storage::{StorageError, format, write};

/// What a Plane restored for disaster recovery waits for before it serves, and the code its
/// domain routes answer meanwhile: `restore_not_reconciled`.
pub const RESTORE_NOT_RECONCILED: &str = NOT_RECONCILED;

/// The marker, in `host/`.
pub const MARKER: &str = "RESTORE";
/// The domain of the mutation transaction a restore's operations run in.
pub const DOMAIN: &str = "restore";
/// The plan step's operation.
pub const PLAN: &str = "restore.plan";
/// The run's operation: the marker written.
pub const RUN: &str = "restore.run";
/// The registered `security` actions of the two.
pub const AUDIT_PLANNED: &str = "host.restore.planned";
pub const AUDIT_RESTORED: &str = "host.restore.completed";
/// The operation of `restore reconcile` that settles one space.
pub const RECONCILE: &str = "restore.reconcile";
/// Its registered `security` action.
pub const AUDIT_RECONCILED: &str = "host.restore.reconciled";
/// The operation of `restore reconcile` that records a plan to accept a space's risk.
pub const RISK_PLAN: &str = "restore.risk_plan";
/// The record a space settled as `risk_accepted` writes in its own trail: the first of the epoch it
/// opens, naming the last number of the epoch before that the space holds
/// (`req1-iam-community.md` Restore and clone).
pub const AUDIT_RISK_ACCEPTED: &str = "host.restore.risk_accepted";
/// The record a space settled as `reconciled` writes in its own trail when a settlement stopped
/// before it had opened an epoch: the first of the next one, naming the watermark it goes on from.
/// No risk is accepted: every number before it is proved.
pub const AUDIT_EPOCH_OPENED: &str = "host.restore.epoch_opened";
/// Under `regulated`, an operator's plan to accept the risk of a space reconcile could not prove
/// complete, which another operator approves (`req1-iam-community.md` Restore and clone:
/// `operations.dual_control`; D-890).
pub const AUDIT_RISK_PLANNED: &str = "host.restore.risk_planned";
/// The most bytes of an operator's reason to accept a risk, and of the name of who confirms it.
pub const MAX_REASON: usize = 512;
pub const MAX_OPERATOR: usize = 128;
/// The most bytes of the reason a space is settled with: an approved plan's names its planner too.
pub const MAX_ACCEPTED_REASON: usize = MAX_REASON + MAX_OPERATOR + 32;
/// The record version this build writes and reads.
const VERSION: i64 = 1;
/// The receipt a `clone` run spent and the last durable step it reached, in `host/`.
pub const SPENT: &str = "RESTORE-SPENT";
/// The operation that records a `clone` run's receipt spent, or a step it reached.
pub const CLONE: &str = "restore.clone";
/// Its registered `security` actions: the receipt spent, the run begun; a later step reached; a
/// run of the same receipt that resumed one a crash stopped.
pub const AUDIT_SPENT: &str = "host.restore.spent";
pub const AUDIT_PROGRESSED: &str = "host.restore.progressed";
pub const AUDIT_RESUMED: &str = "host.restore.resumed";

/// Whether a record of `action` opens an epoch of its space, and carries no mutation of its own.
pub fn opens_epoch(action: &str) -> bool {
    [AUDIT_RISK_ACCEPTED, AUDIT_EPOCH_OPENED].contains(&action)
}

/// How a snapshot is restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Disaster recovery: the same Host, a new incarnation.
    Dr,
    /// Read only: never served.
    Forensic,
    /// A new Host from the snapshot's data.
    Clone,
}

impl Mode {
    /// How the command line and the marker spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dr => "dr",
            Self::Forensic => "forensic",
            Self::Clone => "clone",
        }
    }

    /// The mode `text` names.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "dr" => Some(Self::Dr),
            "forensic" => Some(Self::Forensic),
            "clone" => Some(Self::Clone),
            _ => None,
        }
    }
}

/// What a restore recorded on the volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    pub mode: Mode,
    /// When the restore ran, seconds.
    pub at: u64,
    /// The generation of the storage fence it ran under: the volume's claim generation, or the
    /// Host's lease generation on `postgresql-s3`.
    pub generation: u64,
    /// The boot id the snapshot's last start recorded.
    pub previous_boot_id: [u8; 16],
    /// The plan the restore consumed.
    pub plan_id: [u8; 16],
    /// The spaces awaiting `restore reconcile`, in plane id order: a `dr` restore's Authority and
    /// Control Planes; none in another mode.
    pub awaiting: Vec<Awaiting>,
    /// The awaiting spaces `restore reconcile` settled, in plane id order: each serves again.
    pub settled: Vec<Settled>,
    /// Under `regulated`, the plans to accept a space's risk awaiting another operator's
    /// approval, in plane id order, one a space at most.
    pub plans: Vec<RiskPlan>,
    /// The Audit Plane the platform record of the snapshot names as active, in a `dr` marker: the
    /// Host shipped there until the snapshot. `None` when it holds no record that reads, or in the
    /// marker of a build that did not record it.
    pub audit_plane: Option<PermguardId>,
}

/// An operator's plan to settle as `risk_accepted` a space whose completeness reconcile could not
/// prove: what a second operator approves under `regulated` (D-890).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskPlan {
    pub plan_id: [u8; 16],
    pub plane_id: PlaneId,
    /// The last number of the space's `security_seq` proved, the one the next epoch names.
    pub last: Option<SecuritySeq>,
    /// What reconcile found, which an approval compares by its code; `None` in a plan of a build
    /// that did not record it.
    pub found: Option<reconcile::Found>,
    /// Why the risk is taken, as the operator said.
    pub reason: String,
    /// Who planned it, by name: never the one who approves it.
    pub operator: String,
    /// When, seconds.
    pub at: u64,
}

/// How `restore reconcile` settled a space (`req1-iam-community.md` Restore and clone, the states).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settlement {
    /// Rebuilt up to a watermark the Audit Plane proved.
    Reconciled,
    /// Serving on the operator's confirmation that completeness could not be proved: recorded
    /// with who confirmed and why, beside what reconcile found, and never shown as reconciled.
    RiskAccepted {
        reason: String,
        /// `None` in a settlement of a build that did not record it.
        found: Option<reconcile::Found>,
    },
}

impl Settlement {
    /// How the marker and the reports spell it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Reconciled => "reconciled",
            Self::RiskAccepted { .. } => "risk_accepted",
        }
    }
}

/// A space `restore reconcile` settled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    pub plane_id: PlaneId,
    pub settlement: Settlement,
    /// The last `security_seq` the space holds once settled: the watermark reconcile proved, or
    /// what the space held when the risk was accepted; `None` when it holds none.
    pub watermark: Option<SecuritySeq>,
    /// When, seconds.
    pub at: u64,
    /// Who ran it: the operator, by name.
    pub by: String,
    /// The last record this settlement, or one before it, judged of each trail of the space
    /// at the Audit Plane, by name ([`reconcile::judged`]).
    pub judged: BTreeMap<String, reconcile::Judged>,
}

/// A space a `dr` restore leaves awaiting `restore reconcile` (`req1-iam-community.md` Restore and
/// clone): its Plane starts not ready, and reconcile applies the security mutations past `last`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Awaiting {
    pub plane_id: PlaneId,
    /// The last number of the space's `security_seq` the snapshot holds; `None` when the space
    /// took none before it.
    pub last: Option<SecuritySeq>,
    /// What the snapshot knew of each trail of the space, by name, read before the restored Host
    /// wrote or sealed anything of its own; `None` when it did not read, or in the marker of a build
    /// that did not record it: nothing is proved then.
    pub trails: Option<Vec<reconcile::Known>>,
}

/// The durable steps of a `clone` run once its receipt is spent, in order (D-1166): the copied
/// spaces retired before the identity is reset, so no state the run can stop in holds the
/// snapshot's spaces under a new Host identity. The marker, written after the last, ends the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// The receipt spent: nothing else changed yet.
    Spent,
    /// Every copied space retired.
    SpacesRetired,
    /// The identity reset: the Host is new.
    IdentityReset,
}

impl Step {
    /// How the record and the reports spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Spent => "spent",
            Self::SpacesRetired => "spaces_retired",
            Self::IdentityReset => "identity_reset",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [Self::Spent, Self::SpacesRetired, Self::IdentityReset]
            .into_iter()
            .find(|step| step.as_str() == text)
    }
}

/// The receipt a `clone` run spent and the last durable step it reached (D-1166): what lets
/// `restore run` with the same receipt complete a run a crash stopped, and what refuses every
/// start until it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spent {
    /// The plan the run consumes.
    pub plan_id: [u8; 16],
    /// The SHA-256 of the receipt presented: only that receipt resumes the run.
    pub receipt: [u8; 32],
    /// The generation of the storage fence the run began under.
    pub generation: u64,
    /// The Host identity the receipt names, the snapshot's, which the run resets.
    pub host_id: HostId,
    /// The boot id the snapshot's last start recorded, which the marker names.
    pub previous_boot_id: [u8; 16],
    /// The last durable step reached.
    pub step: Step,
    /// How many runs of the same receipt resumed it.
    pub resumed: u64,
    /// When the run began, seconds.
    pub at: u64,
}

impl Spent {
    /// The canonical bytes.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        cbor::encode(&Value::Map(vec![
            (Value::Int(1), Value::Int(VERSION)),
            (Value::Int(2), Value::Bytes(self.plan_id.to_vec())),
            (Value::Int(3), Value::Bytes(self.receipt.to_vec())),
            (
                Value::Int(4),
                uint(self.generation, "the fence generation")?,
            ),
            (
                Value::Int(5),
                Value::Bytes(self.host_id.as_bytes().to_vec()),
            ),
            (Value::Int(6), Value::Bytes(self.previous_boot_id.to_vec())),
            (Value::Int(7), Value::Text(self.step.as_str().to_owned())),
            (Value::Int(8), uint(self.resumed, "the resumptions")?),
            (Value::Int(9), uint(self.at, "the time the run began")?),
        ]))
        .map_err(|error| error.to_string())
    }

    /// Reads the canonical bytes, closed: labels 1 to 9, this version.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        const WHAT: &str = "a spent restore receipt";
        let corrupt = |error: permguard_host_core::records::RecordError| format!("{WHAT}: {error}");
        let mut map = permguard_host_core::records::Labelled::read(bytes, WHAT).map_err(corrupt)?;
        let version = map.uint(1).map_err(corrupt)?;
        if version != VERSION as u64 {
            return Err(format!(
                "{WHAT} of version {version}, which this build does not read"
            ));
        }
        let plan_id = map.id(2).map_err(corrupt)?;
        let receipt = map.fixed::<32>(3).map_err(corrupt)?;
        let generation = map.uint(4).map_err(corrupt)?;
        let host_id = HostId::from_bytes(map.id(5).map_err(corrupt)?);
        let previous_boot_id = map.id(6).map_err(corrupt)?;
        let step = map.text(7).map_err(corrupt)?;
        let resumed = map.uint(8).map_err(corrupt)?;
        let at = map.uint(9).map_err(corrupt)?;
        map.finish().map_err(corrupt)?;
        Ok(Self {
            plan_id,
            receipt,
            generation,
            host_id,
            previous_boot_id,
            step: Step::parse(&step).ok_or_else(|| format!("{WHAT}: `{step}` is no step"))?,
            resumed,
            at,
        })
    }

    /// The SHA-256 of `receipt`, as the record keeps it.
    pub fn digest(receipt: &[u8]) -> [u8; 32] {
        use sha2::Digest as _;
        sha2::Sha256::digest(receipt).into()
    }
}

fn uint(value: u64, what: &str) -> Result<Value, String> {
    i64::try_from(value)
        .map(Value::Int)
        .map_err(|_| format!("{what} is out of range"))
}

impl Marker {
    /// The canonical bytes.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        if self.mode != Mode::Dr && !self.awaiting.is_empty() {
            return Err("only a `dr` restore leaves spaces awaiting reconcile".to_owned());
        }
        let mut pairs = vec![
            (Value::Int(1), Value::Int(VERSION)),
            (Value::Int(2), Value::Text(self.mode.as_str().to_owned())),
            (Value::Int(3), uint(self.at, "the restore's time")?),
            (
                Value::Int(4),
                uint(self.generation, "the claim generation")?,
            ),
            (Value::Int(5), Value::Bytes(self.previous_boot_id.to_vec())),
            (Value::Int(6), Value::Bytes(self.plan_id.to_vec())),
        ];
        if !self.awaiting.is_empty() {
            let mut awaiting = Vec::with_capacity(self.awaiting.len());
            for space in &self.awaiting {
                let (epoch, number) = space
                    .last
                    .map_or((0, 0), |last| (last.epoch(), last.number()));
                let mut item = vec![
                    (
                        Value::Int(1),
                        Value::Bytes(space.plane_id.as_bytes().to_vec()),
                    ),
                    (Value::Int(2), uint(epoch, "an epoch")?),
                    (Value::Int(3), uint(number, "a number")?),
                ];
                if let Some(trails) = &space.trails {
                    let trails = trails.iter().map(known_value).collect::<Result<_, _>>()?;
                    item.push((Value::Int(4), Value::Array(trails)));
                }
                awaiting.push(Value::Map(item));
            }
            pairs.push((Value::Int(7), Value::Array(awaiting)));
        }
        if !self.settled.is_empty() {
            let mut settled = Vec::with_capacity(self.settled.len());
            for space in &self.settled {
                if !self
                    .awaiting
                    .iter()
                    .any(|held| held.plane_id == space.plane_id)
                {
                    return Err("only a space awaiting reconcile is settled".to_owned());
                }
                let (epoch, number) = space
                    .watermark
                    .map_or((0, 0), |last| (last.epoch(), last.number()));
                let mut item = vec![
                    (
                        Value::Int(1),
                        Value::Bytes(space.plane_id.as_bytes().to_vec()),
                    ),
                    (
                        Value::Int(2),
                        Value::Text(space.settlement.as_str().to_owned()),
                    ),
                    (Value::Int(3), uint(epoch, "an epoch")?),
                    (Value::Int(4), uint(number, "a number")?),
                    (Value::Int(5), uint(space.at, "the time it was settled")?),
                    (Value::Int(6), Value::Text(space.by.clone())),
                ];
                if let Settlement::RiskAccepted { reason, found } = &space.settlement {
                    item.push((Value::Int(7), Value::Text(reason.clone())));
                    item.extend(found_labels(found.as_ref()));
                }
                if !space.judged.is_empty() {
                    let judged = space.judged.iter().map(judged_value);
                    let judged = judged.collect::<Result<_, _>>()?;
                    item.push((Value::Int(10), Value::Array(judged)));
                }
                settled.push(Value::Map(item));
            }
            pairs.push((Value::Int(8), Value::Array(settled)));
        }
        if !self.plans.is_empty() {
            let mut plans = Vec::with_capacity(self.plans.len());
            for plan in &self.plans {
                if !self.awaits(plan.plane_id) {
                    return Err("only a space still awaiting reconcile is planned".to_owned());
                }
                let (epoch, number) = plan
                    .last
                    .map_or((0, 0), |last| (last.epoch(), last.number()));
                let mut item = vec![
                    (Value::Int(1), Value::Bytes(plan.plan_id.to_vec())),
                    (
                        Value::Int(2),
                        Value::Bytes(plan.plane_id.as_bytes().to_vec()),
                    ),
                    (Value::Int(3), uint(epoch, "an epoch")?),
                    (Value::Int(4), uint(number, "a number")?),
                    (Value::Int(5), Value::Text(plan.reason.clone())),
                    (Value::Int(6), Value::Text(plan.operator.clone())),
                    (Value::Int(7), uint(plan.at, "the time it was planned")?),
                ];
                item.extend(found_labels(plan.found.as_ref()));
                plans.push(Value::Map(item));
            }
            pairs.push((Value::Int(9), Value::Array(plans)));
        }
        if let Some(audit_plane) = &self.audit_plane {
            if self.mode != Mode::Dr {
                return Err("only a `dr` restore names the snapshot's Audit Plane".to_owned());
            }
            pairs.push((Value::Int(10), Value::Text(audit_plane.to_string())));
        }
        cbor::encode(&Value::Map(pairs)).map_err(|error| error.to_string())
    }

    /// Reads the canonical bytes, closed: labels 1 to 10, the version first; spaces awaiting
    /// reconcile only in a `dr` marker, each once, in plane id order.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        const WHAT: &str = "a restore marker";
        let Value::Map(pairs) =
            cbor::decode_canonical(bytes).map_err(|error| format!("{WHAT}: {error}"))?
        else {
            return Err(format!("{WHAT} is a map"));
        };
        let mut held = BTreeMap::new();
        for (key, value) in pairs {
            match key {
                Value::Int(label) if (1..=10).contains(&label) => {
                    held.insert(label, value);
                }
                _ => return Err(format!("{WHAT} holds an unknown label")),
            }
        }
        match held.remove(&1) {
            Some(Value::Int(version)) if version == VERSION => {}
            Some(Value::Int(version)) => {
                return Err(format!(
                    "{WHAT} of version {version}, which this build does not read"
                ));
            }
            _ => return Err(format!("{WHAT} names no version")),
        }
        let text =
            |held: &mut BTreeMap<i64, Value>, label: i64, what: &str| match held.remove(&label) {
                Some(Value::Text(text)) => Ok(text),
                _ => Err(format!("{what} is text")),
            };
        let int =
            |held: &mut BTreeMap<i64, Value>, label: i64, what: &str| match held.remove(&label) {
                Some(Value::Int(value)) if value >= 0 => Ok(value as u64),
                _ => Err(format!("{what} is an unsigned integer")),
            };
        let id =
            |held: &mut BTreeMap<i64, Value>, label: i64, what: &str| match held.remove(&label) {
                Some(Value::Bytes(bytes)) => <[u8; 16]>::try_from(bytes.as_slice())
                    .map_err(|_| format!("{what} is 16 bytes")),
                _ => Err(format!("{what} is 16 bytes")),
            };
        let mode = text(&mut held, 2, "the mode")?;
        let marker = Self {
            mode: Mode::parse(&mode).ok_or_else(|| format!("`{mode}` is not a restore mode"))?,
            at: int(&mut held, 3, "the restore's time")?,
            generation: int(&mut held, 4, "the claim generation")?,
            previous_boot_id: id(&mut held, 5, "the previous boot id")?,
            plan_id: id(&mut held, 6, "the plan id")?,
            awaiting: match held.remove(&7) {
                None => Vec::new(),
                Some(Value::Array(items)) if !items.is_empty() => items
                    .into_iter()
                    .map(awaiting_of)
                    .collect::<Result<_, _>>()?,
                Some(_) => return Err(format!("{WHAT}'s awaiting spaces are a non-empty array")),
            },
            settled: match held.remove(&8) {
                None => Vec::new(),
                Some(Value::Array(items)) if !items.is_empty() => items
                    .into_iter()
                    .map(settled_of)
                    .collect::<Result<_, _>>()?,
                Some(_) => return Err(format!("{WHAT}'s settled spaces are a non-empty array")),
            },
            plans: match held.remove(&9) {
                None => Vec::new(),
                Some(Value::Array(items)) if !items.is_empty() => {
                    items.into_iter().map(plan_of).collect::<Result<_, _>>()?
                }
                Some(_) => return Err(format!("{WHAT}'s risk plans are a non-empty array")),
            },
            audit_plane: match held.remove(&10) {
                None => None,
                Some(Value::Text(text)) => Some(
                    PermguardId::parse(&text)
                        .map_err(|error| format!("{WHAT}'s Audit Plane: {error}"))?,
                ),
                Some(_) => return Err(format!("{WHAT}'s Audit Plane is text")),
            },
        };
        if !marker.plans.iter().all(|plan| marker.awaits(plan.plane_id))
            || !marker
                .plans
                .windows(2)
                .all(|pair| pair[0].plane_id < pair[1].plane_id)
        {
            return Err(format!(
                "{WHAT}'s risk plans are not each of a space still awaiting, once, in plane id order"
            ));
        }
        if !marker.settled.iter().all(|space| {
            marker
                .awaiting
                .iter()
                .any(|held| held.plane_id == space.plane_id)
        }) || !marker
            .settled
            .windows(2)
            .all(|pair| pair[0].plane_id < pair[1].plane_id)
        {
            return Err(format!(
                "{WHAT}'s settled spaces are not each once, in plane id order, among those awaiting"
            ));
        }
        if marker.mode != Mode::Dr && !marker.awaiting.is_empty() {
            return Err(format!(
                "{WHAT} of a `{}` restore names spaces awaiting reconcile",
                marker.mode.as_str()
            ));
        }
        if marker.mode != Mode::Dr && marker.audit_plane.is_some() {
            return Err(format!(
                "{WHAT} of a `{}` restore names the snapshot's Audit Plane",
                marker.mode.as_str()
            ));
        }
        if !marker
            .awaiting
            .windows(2)
            .all(|pair| pair[0].plane_id < pair[1].plane_id)
        {
            return Err(format!(
                "{WHAT}'s awaiting spaces are not each once, in plane id order"
            ));
        }
        if let Some(label) = held.keys().next() {
            return Err(format!("{WHAT} holds the unexpected label {label}"));
        }
        Ok(marker)
    }
}

impl Marker {
    /// What a coordinator's memberships re-anchor their chains on at their first revision since
    /// this restore (BUG-0199), when it is a `dr`: its plan, the boot id the snapshot recorded and
    /// when it ran. A `clone` keeps no membership, a `forensic` restore serves none.
    pub fn anchor(&self) -> Option<RestoreAnchor> {
        (self.mode == Mode::Dr).then_some(RestoreAnchor {
            plan_id: self.plan_id,
            previous_boot_id: self.previous_boot_id,
            at: self.at,
        })
    }

    /// Whether the Plane of the space `plane_id` awaits `restore reconcile` before it serves: a
    /// space the restore left awaiting and reconcile has not settled.
    pub fn awaits(&self, plane_id: PlaneId) -> bool {
        self.awaiting.iter().any(|space| space.plane_id == plane_id)
            && !self.settled.iter().any(|space| space.plane_id == plane_id)
    }

    /// How reconcile settled the space `plane_id`, if it did.
    pub fn settled(&self, plane_id: PlaneId) -> Option<&Settled> {
        self.settled.iter().find(|space| space.plane_id == plane_id)
    }

    /// What the settlements this marker carries judged of the trails of the space `plane_id`, by
    /// name: that of its own, else those before the restore, which it kept beside each trail.
    fn judged(&self, plane_id: PlaneId) -> BTreeMap<String, reconcile::Judged> {
        if let Some(settled) = self.settled(plane_id) {
            return settled.judged.clone();
        }
        let mut awaiting = self.awaiting.iter();
        let space = awaiting.find(|space| space.plane_id == plane_id);
        let trails = space.and_then(|space| space.trails.as_deref());
        let judged = trails.unwrap_or_default().iter();
        judged
            .filter_map(|known| Some((known.name.clone(), known.judged.clone()?)))
            .collect()
    }

    /// The marker with `space` settled, in plane id order, replacing how it was settled before.
    pub fn settle(&self, space: Settled) -> Result<Self, String> {
        if !self
            .awaiting
            .iter()
            .any(|held| held.plane_id == space.plane_id)
        {
            return Err(format!(
                "the space {} does not await reconcile",
                space.plane_id
            ));
        }
        let mut marker = self.clone();
        marker.plans.retain(|plan| plan.plane_id != space.plane_id);
        marker
            .settled
            .retain(|held| held.plane_id != space.plane_id);
        marker.settled.push(space);
        marker.settled.sort_by_key(|held| held.plane_id);
        Ok(marker)
    }

    /// The marker with `plan` recorded, in place of an earlier plan of its space: refused for a
    /// space that does not await reconcile.
    pub fn plan(&self, plan: RiskPlan) -> Result<Self, String> {
        if !self.awaits(plan.plane_id) {
            return Err(format!(
                "the space {} does not await reconcile",
                plan.plane_id
            ));
        }
        let mut marker = self.clone();
        marker.plans.retain(|held| held.plane_id != plan.plane_id);
        marker.plans.push(plan);
        marker.plans.sort_by_key(|held| held.plane_id);
        Ok(marker)
    }

    /// The plan `plan_id`, when it is recorded.
    pub fn risk_plan(&self, plan_id: &[u8; 16]) -> Option<&RiskPlan> {
        self.plans.iter().find(|plan| &plan.plan_id == plan_id)
    }
}

/// What reconcile found, as labels 8 and 9 of a plan or a settlement: both, or neither.
fn found_labels(found: Option<&reconcile::Found>) -> Vec<(Value, Value)> {
    let Some(found) = found else {
        return Vec::new();
    };
    vec![
        (
            Value::Int(8),
            Value::Text(found.finding.as_str().to_owned()),
        ),
        (Value::Int(9), Value::Text(found.why.clone())),
    ]
}

/// Reads what [`found_labels`] writes.
fn found_of(
    map: &mut permguard_host_core::records::Labelled,
    what: &str,
) -> Result<Option<reconcile::Found>, String> {
    let corrupt = |error: permguard_host_core::records::RecordError| format!("{what}: {error}");
    let (finding, why) = (
        map.optional_text(8).map_err(corrupt)?,
        map.optional_text(9).map_err(corrupt)?,
    );
    match (finding, why) {
        (None, None) => Ok(None),
        (Some(finding), Some(why)) => reconcile::Finding::parse(&finding)
            .map(|finding| Some(reconcile::Found::new(finding, why)))
            .ok_or_else(|| format!("{what}: `{finding}` is no finding this build knows")),
        _ => Err(format!(
            "{what} names a finding without its words, or the words alone"
        )),
    }
}

/// One plan of a marker's plans array.
fn plan_of(value: Value) -> Result<RiskPlan, String> {
    const WHAT: &str = "a plan to accept a space's risk";
    let corrupt = |error: permguard_host_core::records::RecordError| format!("{WHAT}: {error}");
    let mut map =
        permguard_host_core::records::Labelled::from_value(value, WHAT).map_err(corrupt)?;
    let plan_id = map.id(1).map_err(corrupt)?;
    let plane_id = PlaneId::from_bytes(map.id(2).map_err(corrupt)?);
    let epoch = map.uint(3).map_err(corrupt)?;
    let number = map.uint(4).map_err(corrupt)?;
    let reason = map.text(5).map_err(corrupt)?;
    let operator = map.text(6).map_err(corrupt)?;
    let at = map.uint(7).map_err(corrupt)?;
    let found = found_of(&mut map, WHAT)?;
    map.finish().map_err(corrupt)?;
    if number == 0 && epoch != 0 {
        return Err(format!("{WHAT} names epoch {epoch} and no number"));
    }
    if reason.trim().is_empty() || operator.trim().is_empty() {
        return Err(format!("{WHAT} names why and who"));
    }
    Ok(RiskPlan {
        plan_id,
        plane_id,
        last: SecuritySeq::new(epoch, number),
        found,
        reason,
        operator,
        at,
    })
}

/// One space of a marker's settled array.
fn settled_of(value: Value) -> Result<Settled, String> {
    const WHAT: &str = "a space reconcile settled";
    let corrupt = |error: permguard_host_core::records::RecordError| format!("{WHAT}: {error}");
    let mut map =
        permguard_host_core::records::Labelled::from_value(value, WHAT).map_err(corrupt)?;
    let plane_id = PlaneId::from_bytes(map.id(1).map_err(corrupt)?);
    let state = map.text(2).map_err(corrupt)?;
    let epoch = map.uint(3).map_err(corrupt)?;
    let number = map.uint(4).map_err(corrupt)?;
    let at = map.uint(5).map_err(corrupt)?;
    let by = map.text(6).map_err(corrupt)?;
    let reason = map.optional_text(7).map_err(corrupt)?;
    let found = found_of(&mut map, WHAT)?;
    let judged = match map.optional_array(10).map_err(corrupt)? {
        None => BTreeMap::new(),
        Some(trails) => judged_of(trails)?,
    };
    map.finish().map_err(corrupt)?;
    let settlement = match (state.as_str(), reason, found) {
        ("reconciled", None, None) => Settlement::Reconciled,
        ("risk_accepted", Some(reason), found) => Settlement::RiskAccepted { reason, found },
        _ => {
            return Err(format!(
                "{WHAT}: `{state}` is no settlement, or its reason is not as it asks"
            ));
        }
    };
    if number == 0 && epoch != 0 {
        return Err(format!("{WHAT} names epoch {epoch} and no number"));
    }
    Ok(Settled {
        plane_id,
        settlement,
        watermark: SecuritySeq::new(epoch, number),
        at,
        by,
        judged,
    })
}

/// One trail of a settled space, as far as it was judged: `{1 trail, 2 seq, 3 record,
/// 4 audit_plane}`.
fn judged_value((trail, judged): (&String, &reconcile::Judged)) -> Result<Value, String> {
    let (seq, record) = &judged.place;
    Ok(Value::Map(vec![
        (Value::Int(1), Value::Text(trail.clone())),
        (Value::Int(2), uint(*seq, "a judged record")?),
        (Value::Int(3), Value::Bytes(record.raw().to_vec())),
        (Value::Int(4), Value::Text(judged.audit_plane.clone())),
    ]))
}

/// The Audit Plane a marker names as the one that showed a record.
fn audit_plane_of(text: String, what: &str) -> Result<String, String> {
    match PermguardId::parse(&text) {
        Ok(_) => Ok(text),
        Err(error) => Err(format!("{what}: `{text}` is no Audit Plane: {error}")),
    }
}

/// Reads the array of what [`judged_value`] writes: not empty, each trail once, in name order.
fn judged_of(trails: Vec<Value>) -> Result<BTreeMap<String, reconcile::Judged>, String> {
    const WHAT: &str = "a trail reconcile judged";
    let corrupt = |error: permguard_host_core::records::RecordError| format!("{WHAT}: {error}");
    let mut judged = BTreeMap::new();
    if trails.is_empty() {
        return Err(format!("{WHAT}: none, in an array"));
    }
    for value in trails {
        let mut map =
            permguard_host_core::records::Labelled::from_value(value, WHAT).map_err(corrupt)?;
        let trail = map.text(1).map_err(corrupt)?;
        let seq = map.uint(2).map_err(corrupt)?;
        let record = map.fixed::<32>(3).map_err(corrupt)?;
        let audit_plane = audit_plane_of(map.text(4).map_err(corrupt)?, WHAT)?;
        map.finish().map_err(corrupt)?;
        if judged
            .last_key_value()
            .is_some_and(|(last, _)| *last >= trail)
        {
            return Err(format!("{WHAT} is not once, in name order"));
        }
        let record = permguard_objects::digest::Digest::from_raw(record);
        let place = (seq, record);
        judged.insert(trail, reconcile::Judged { place, audit_plane });
    }
    Ok(judged)
}

/// One trail of a marker's awaiting space: `{1 trail, 2 checkpoint, 3 acknowledged, 4 last_seq,
/// 5 last_record, 6 judged_seq, 7 judged_record, 8 judged_audit_plane}`, all but the first only when
/// it has them, 4 and 5 together, and 6, 7 and 8.
fn known_value(known: &reconcile::Known) -> Result<Value, String> {
    let mut item = vec![(Value::Int(1), Value::Text(known.name.clone()))];
    if let Some(checkpoint) = &known.checkpoint {
        item.push((Value::Int(2), Value::Bytes(checkpoint.raw().to_vec())));
    }
    if let Some(acknowledged) = known.acknowledged {
        item.push((Value::Int(3), uint(acknowledged, "an acknowledged record")?));
    }
    if let Some((seq, record)) = &known.last {
        item.push((Value::Int(4), uint(*seq, "a last record")?));
        item.push((Value::Int(5), Value::Bytes(record.raw().to_vec())));
    }
    if let Some(judged) = &known.judged {
        let (seq, record) = &judged.place;
        item.push((Value::Int(6), uint(*seq, "a judged record")?));
        item.push((Value::Int(7), Value::Bytes(record.raw().to_vec())));
        item.push((Value::Int(8), Value::Text(judged.audit_plane.clone())));
    }
    Ok(Value::Map(item))
}

/// Reads what [`known_value`] writes.
fn known_of(value: Value) -> Result<reconcile::Known, String> {
    const WHAT: &str = "a trail of a space awaiting reconcile";
    let corrupt = |error: permguard_host_core::records::RecordError| format!("{WHAT}: {error}");
    let mut map =
        permguard_host_core::records::Labelled::from_value(value, WHAT).map_err(corrupt)?;
    let mut digest = |label| {
        let held = map.optional_fixed::<32>(label).map_err(corrupt)?;
        Ok::<_, String>(held.map(permguard_objects::digest::Digest::from_raw))
    };
    let (checkpoint, last_record, judged_record) = (digest(2)?, digest(5)?, digest(7)?);
    let mut place = |label, record: Option<permguard_objects::digest::Digest>, what: &str| {
        let seq = map.optional_uint(label).map_err(corrupt)?;
        if seq.is_some() != record.is_some() {
            return Err(format!(
                "{WHAT} names {what} without its place, or the place alone"
            ));
        }
        Ok(seq.zip(record))
    };
    let last = place(4, last_record, "a last record")?;
    let judged = place(6, judged_record, "a judged record")?;
    let judged = match (judged, map.optional_text(8).map_err(corrupt)?) {
        (None, None) => None,
        (Some(place), Some(audit_plane)) => Some(reconcile::Judged {
            place,
            audit_plane: audit_plane_of(audit_plane, WHAT)?,
        }),
        _ => {
            return Err(format!(
                "{WHAT} names a judged record without the Audit Plane that showed it, or the Audit \
                 Plane alone"
            ));
        }
    };
    let known = reconcile::Known {
        name: map.text(1).map_err(corrupt)?,
        checkpoint,
        acknowledged: map.optional_uint(3).map_err(corrupt)?,
        last,
        judged,
    };
    map.finish().map_err(corrupt)?;
    Ok(known)
}

/// One space of a marker's awaiting array: `{1 plane_id, 2 epoch, 3 number, 4 trails}`, number 0
/// for a space that took none.
fn awaiting_of(value: Value) -> Result<Awaiting, String> {
    const WHAT: &str = "a space awaiting reconcile";
    let corrupt = |error: permguard_host_core::records::RecordError| format!("{WHAT}: {error}");
    let mut map =
        permguard_host_core::records::Labelled::from_value(value, WHAT).map_err(corrupt)?;
    let plane_id = PlaneId::from_bytes(map.id(1).map_err(corrupt)?);
    let epoch = map.uint(2).map_err(corrupt)?;
    let number = map.uint(3).map_err(corrupt)?;
    let trails = map
        .optional_array(4)
        .map_err(corrupt)?
        .map(|trails| trails.into_iter().map(known_of).collect::<Result<_, _>>())
        .transpose()?;
    map.finish().map_err(corrupt)?;
    if number == 0 && epoch != 0 {
        return Err(format!("{WHAT} names epoch {epoch} and no number"));
    }
    Ok(Awaiting {
        plane_id,
        last: SecuritySeq::new(epoch, number),
        trails,
    })
}

/// The restore the Host's marker records, as the Host hands it to its Planes: a restored Authority
/// Plane issues no token toward an Audit or Inventory Plane until it has read the Platform Plane's
/// document again (`req1-iam-community.md` Changing the Audit Plane), and a restored Control Plane
/// counts from no sooner than it serves what the one it replaces was told past the snapshot
/// (`req-005-plane-isolation.md`, D-058).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// The generation of the fence the restore ran under.
    pub generation: u64,
    since: BTreeMap<PlaneId, u64>,
}

impl Restored {
    /// What `marker` says to the Planes.
    pub fn of(marker: &Marker) -> Self {
        let since = marker.awaiting.iter().map(|space| {
            let settled = marker
                .settled(space.plane_id)
                .map_or(0, |settled| settled.at);
            (space.plane_id, settled.max(marker.at))
        });
        Self {
            generation: marker.generation,
            since: since.collect(),
        }
    }

    /// Since when the Plane restored in the space `plane_id` may serve, seconds since the epoch: when
    /// `restore reconcile` settled the space, and no sooner than the restore. No later start moves it.
    /// `None` for a space the restore did not bring back.
    pub fn serves_since(&self, plane_id: PlaneId) -> Option<u64> {
        self.since.get(&plane_id).copied()
    }
}

/// Where the Host keeps its restore marker and the receipt a `clone` run spent: the volume's
/// `host/RESTORE` and `host/RESTORE-SPENT` here, and `postgresql-s3`'s with the Host's shared
/// state.
pub trait RestoreStore: Send + Sync {
    /// The marker, or `None` when the Host was never restored.
    fn load(&self) -> Result<Option<Marker>, String>;
    /// Replaces the marker, durably, before the call returns.
    fn store(&self, marker: &Marker) -> Result<(), String>;
    /// The receipt the last `clone` run spent, or `None` when no such run ever began.
    fn spent(&self) -> Result<Option<Spent>, String>;
    /// Replaces it, durably, before the call returns.
    fn keep_spent(&self, spent: &Spent) -> Result<(), String>;
}

/// The restore marker of a Host on a volume: `host/RESTORE`, and `host/RESTORE-SPENT`.
pub struct VolumeRestore<'a>(pub &'a Volume);

impl RestoreStore for VolumeRestore<'_> {
    fn load(&self) -> Result<Option<Marker>, String> {
        marked(self.0).map_err(|error| format!("reading host/{MARKER}: {error}"))
    }

    fn store(&self, marker: &Marker) -> Result<(), String> {
        let body = marker.encode()?;
        write::replace_view(self.0.host(), MARKER, format::VIEW, &body)
            .map_err(|error| format!("writing host/{MARKER}: {error}"))
    }

    fn spent(&self) -> Result<Option<Spent>, String> {
        write::read_view(self.0.host(), SPENT, format::VIEW)
            .map_err(|error| error.to_string())
            .and_then(|bytes| bytes.map(|bytes| Spent::decode(&bytes)).transpose())
            .map_err(|error| format!("reading host/{SPENT}: {error}"))
    }

    fn keep_spent(&self, spent: &Spent) -> Result<(), String> {
        let body = spent.encode()?;
        write::replace_view(self.0.host(), SPENT, format::VIEW, &body)
            .map_err(|error| format!("writing host/{SPENT}: {error}"))
    }
}

/// The `clone` run `store` holds under way, if any: its receipt spent, and no marker written since
/// it began (a marker of its fence generation or a later one ends it).
pub fn under_way(store: &dyn RestoreStore) -> Result<Option<Spent>, String> {
    let Some(spent) = store.spent()? else {
        return Ok(None);
    };
    let ended = store
        .load()?
        .is_some_and(|marker| marker.generation >= spent.generation);
    Ok((!ended).then_some(spent))
}

/// Why a server must not start on the Host `store` keeps, if a restore says so: a `forensic` one is
/// never served, and one a `clone` run left under way is not served until `restore run` with the
/// same receipt completes it (D-1166).
pub fn refused_start(store: &dyn RestoreStore) -> Result<Option<String>, String> {
    if store
        .load()?
        .is_some_and(|marker| marker.mode == Mode::Forensic)
    {
        return Ok(Some(
            "the Host was restored for forensics: it is never served; read it with the offline \
             tools"
                .to_owned(),
        ));
    }
    Ok(under_way(store)?.map(|spent| {
        format!(
            "a `clone` restore of this Host stopped after it spent its plan {}, at the step `{}`: \
             nothing starts on it until `restore run --mode clone` with the same receipt \
             completes it",
            Uuid::from_bytes(spent.plan_id),
            spent.step.as_str()
        )
    }))
}

/// The target of the operation that records `spent`.
fn clone_target(spent: &Spent) -> String {
    format!(
        "clone:{}:{}:{}",
        Uuid::from_bytes(spent.plan_id),
        spent.step.as_str(),
        spent.resumed
    )
}

/// Records `spent` in `store` as an operation of the mutation transaction, audited `action`:
/// [`AUDIT_SPENT`] when the run begins, [`AUDIT_PROGRESSED`] at each step it reaches,
/// [`AUDIT_RESUMED`] when a run of the same receipt resumes it.
pub fn progress(
    mutations: &dyn Engine,
    store: &dyn RestoreStore,
    spent: &Spent,
    action: &'static str,
    initiator: Initiator,
) -> Result<(), MutationError<StorageError>> {
    let target = Some(clone_target(spent));
    mutations
        .run(
            Begin {
                domain: DOMAIN,
                operation: CLONE,
                action,
                initiator,
                request: None,
                target: target.clone(),
            },
            |_applying: &Applying<'_>| {
                store
                    .keep_spent(spent)
                    .map_err(|error| Failure::Indeterminate(StorageError::Corruption(error)))?;
                Ok(Applied {
                    revision: spent.generation,
                    target: target.clone(),
                    value: (),
                })
            },
        )
        .map(|_| ())
}

/// The anchor every side of the Host's memberships opens with (BUG-0199; D-652): that of the
/// `dr` the restore marker `restores` holds, on a volume or on `postgresql-s3`.
pub fn anchor(restores: &dyn RestoreStore) -> Result<Option<RestoreAnchor>, String> {
    Ok(restores.load()?.and_then(|marker| marker.anchor()))
}

/// The marker `volume` holds, if it was restored.
pub fn marked(volume: &Volume) -> Result<Option<Marker>, StorageError> {
    write::read_view(volume.host(), MARKER, format::VIEW)?
        .map(|bytes| Marker::decode(&bytes).map_err(StorageError::Corruption))
        .transpose()
}

/// The target a run names: the plan it consumed, which the marker records.
fn run_target(plan_id: &[u8; 16]) -> String {
    format!("restore:{}", Uuid::from_bytes(*plan_id))
}

/// The target `restore reconcile` names for the plan `plan_id` it records.
pub fn risk_plan_target(plan_id: &[u8; 16]) -> String {
    format!("reconcile-plan:{}", Uuid::from_bytes(*plan_id))
}

/// The target `restore reconcile` names for the space it settles.
pub fn reconcile_target(plane_id: PlaneId) -> String {
    format!("reconcile:{plane_id}")
}

/// Records the restore `marker` describes in `store`, once its transition is done: the marker
/// written as an operation of the mutation transaction, audited `host.restore.completed`.
pub fn record(
    mutations: &dyn Engine,
    store: &dyn RestoreStore,
    marker: &Marker,
    initiator: Initiator,
) -> Result<(), MutationError<StorageError>> {
    let target = Some(run_target(&marker.plan_id));
    mutations
        .run(
            Begin {
                domain: DOMAIN,
                operation: RUN,
                action: AUDIT_RESTORED,
                initiator,
                request: None,
                target: target.clone(),
            },
            |_applying: &Applying<'_>| {
                // A marker that may be half written is the recovery's to judge.
                store
                    .store(marker)
                    .map_err(|error| Failure::Indeterminate(StorageError::Corruption(error)))?;
                Ok(Applied {
                    revision: marker.generation,
                    target: target.clone(),
                    value: (),
                })
            },
        )
        .map(|_| ())
}

/// A Host's restores as a domain of the mutation engine: a run shows applied once the marker
/// records the plan it names; a plan step shows nothing of its own, so one a crash interrupted is
/// failed and planned again.
pub struct Restores<'a>(pub &'a dyn RestoreStore);

impl Domain for Restores<'_> {
    fn name(&self) -> &'static str {
        DOMAIN
    }

    fn observe(
        &self,
        _operation_id: &OperationId,
        target: Option<&str>,
    ) -> Result<Option<Observed>, String> {
        // A `clone` run's record shows applied once the store holds it, or a later one of the
        // same run.
        if let Some(spent) = self.0.spent()?
            && let Some(asked) = target.and_then(|target| target.strip_prefix("clone:"))
        {
            let held = clone_target(&spent);
            let reached = |target: &str| {
                let mut parts = target.split(':');
                let (plan, step, resumed) = (parts.next(), parts.next(), parts.next());
                Some((
                    plan?.to_owned(),
                    Step::parse(step?)?,
                    resumed?.parse::<u64>().ok()?,
                ))
            };
            return Ok(
                match (
                    reached(asked),
                    held.strip_prefix("clone:").and_then(reached),
                ) {
                    (Some((plan, step, resumed)), Some((held_plan, held_step, held_resumed)))
                        if plan == held_plan && (step, resumed) <= (held_step, held_resumed) =>
                    {
                        Some(Observed {
                            revision: spent.generation,
                            target: target.map(ToOwned::to_owned),
                        })
                    }
                    _ => None,
                },
            );
        }
        // A marker that does not read is not a restore that never ran: it stops the recovery,
        // as it refuses every restore and every start that reads it.
        let Some(marker) = self.0.load()? else {
            return Ok(None);
        };
        // A plan shows applied once the marker records it.
        if let Some(plan) = marker
            .plans
            .iter()
            .find(|plan| target == Some(risk_plan_target(&plan.plan_id).as_str()))
        {
            return Ok(Some(Observed {
                revision: plan.at,
                target: Some(risk_plan_target(&plan.plan_id)),
            }));
        }
        // A reconcile shows applied once the marker records the space settled.
        if let Some(settled) = marker
            .settled
            .iter()
            .find(|space| target == Some(reconcile_target(space.plane_id).as_str()))
        {
            return Ok(Some(Observed {
                revision: settled.watermark.map_or(0, SecuritySeq::number),
                target: Some(reconcile_target(settled.plane_id)),
            }));
        }
        Ok(
            (target == Some(run_target(&marker.plan_id).as_str())).then(|| Observed {
                revision: marker.generation,
                target: Some(run_target(&marker.plan_id)),
            }),
        )
    }
}

/// The spaces a `dr` restore of `spaces` leaves awaiting `restore reconcile`, those of the Planes
/// that `planes` says await one, and the Host's own, each with the last number of its `security_seq` the
/// snapshot holds, as `last` answers it, and its trails, as `known` does, `None` when they do not
/// read: what the snapshot knew, where reconcile starts (`req1-iam-community.md` Restore and
/// clone). `marked` is the marker the snapshot itself holds, of an earlier restore: what its
/// settlements judged goes with each trail. The volume's mutation journal answers the number, and
/// on `postgresql-s3` the space's row. Only a Plane waits on it at start: the Host's own space, no
/// Plane, serves at once, and reconcile replays its records whenever it runs.
pub fn awaiting(
    spaces: &Spaces,
    planes: &PlaneRules,
    last: impl Fn(&PlaneId) -> Option<SecuritySeq>,
    known: impl Fn(PlaneId) -> Option<Vec<reconcile::Known>>,
    marked: Option<&Marker>,
) -> Vec<Awaiting> {
    let with_judged = |plane_id, mut trails: Vec<reconcile::Known>| {
        let judged = marked.map(|marked| marked.judged(plane_id));
        for (name, place) in judged.unwrap_or_default() {
            match trails.iter_mut().find(|known| known.name == name) {
                Some(known) => known.judged = Some(place),
                // A trail the snapshot holds nothing of: what replayed it wrote none of its own.
                None => trails.push(reconcile::Known {
                    name,
                    checkpoint: None,
                    acknowledged: None,
                    last: None,
                    judged: Some(place),
                }),
            }
        }
        trails.sort_by(|a, b| a.name.cmp(&b.name));
        trails
    };
    // In plane id order, as the marker keeps them.
    let mut awaiting: Vec<Awaiting> = spaces
        .iter()
        .filter(|space| planes.of(space).awaits_reconcile)
        .map(|space| space.plane_id())
        .chain(std::iter::once(PlaneId::HOST))
        .map(|plane_id| Awaiting {
            plane_id,
            last: last(&plane_id),
            trails: known(plane_id).map(|trails| with_judged(plane_id, trails)),
        })
        .collect();
    awaiting.sort_by_key(|space| space.plane_id);
    awaiting
}

/// What a `clone` restore does to the snapshot's spaces: none of them starts on the new Host
/// (`req1-iam-community.md` Restore and clone), so each leaves the registry and the volume, its
/// keys, memberships, streams and data with it, and so does what the spaces removed before had
/// published, which was the other Host's; the configuration's Planes start in new spaces.
/// The registry is emptied first, then every directory of `spaces/` removed, so a run a crash
/// interrupted leaves only directories no registry names, which the next run removes. Answers the
/// spaces the registry held.
pub fn retire_copied_spaces(volume: &Volume) -> Result<Vec<Space>, String> {
    let registry = VolumeSpaces::new(volume);
    let held = registry.load()?.unwrap_or_default();
    if held != Spaces::default() {
        registry.store(&Spaces::default())?;
    }
    let root = volume.root().join(crate::spaces::DIRECTORY);
    if root.is_dir() {
        let dir =
            permguard_host_core::storage::Dir::open(&root).map_err(|error| error.to_string())?;
        for name in dir.subdirs().map_err(|error| error.to_string())? {
            dir.remove_tree(&name)
                .map_err(|error| format!("removing spaces/{name}: {error}"))?;
        }
    }
    Ok(held.iter().cloned().collect())
}

/// The damage a restore's scan finds in the layout of the volume at `root`, beside what the storage
/// library's verification finds in its files (`req1-iam-community.md` Restore and clone: the scan
/// covers every space): a space registry that does not read; an entry of `spaces/` that is not the
/// directory of a plane id; and, in each space, an entry of a `tenants/` directory, under `data/`,
/// `secrets/` or a stream's `consumer/`, that is not the directory of a tenant. The Host's own space,
/// `spaces/<nil>/`, holds what a Plane that runs in none keeps, below that Plane's name: what it
/// keeps in `data/` is its own to lay out, and its streams are read as any other's. Reads only.
pub fn layout_findings(root: &std::path::Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut found = |path: std::path::PathBuf, what: String| findings.push(Finding { path, what });
    let registry = root
        .join(permguard_host_core::storage::volume::HOST)
        .join(crate::spaces::FILE);
    if registry.is_file() {
        let read = permguard_host_core::storage::Dir::open(
            &root.join(permguard_host_core::storage::volume::HOST),
        )
        .map_err(|error| error.to_string())
        .and_then(|host| {
            write::read_view(&host, crate::spaces::FILE, format::VIEW)
                .map_err(|error| error.to_string())
        })
        .and_then(|body| body.map(|body| Spaces::decode(&body)).transpose());
        if let Err(error) = read {
            found(
                registry,
                format!("the space registry does not read: {error}"),
            );
        }
    }
    let spaces = root.join(crate::spaces::DIRECTORY);
    for (path, name, is_dir) in entries(&spaces, &mut found) {
        let space = PlaneId::parse(&name);
        if !is_dir || space.is_none() {
            found(
                path,
                "not the directory of a space: its name is no plane id".to_owned(),
            );
            continue;
        }
        let streams = path.join(STREAMS);
        let (mut tenants, planes) = if space == Some(PlaneId::HOST) {
            let planes = entries(&streams, &mut found)
                .into_iter()
                .filter(|(_, _, is_dir)| *is_dir)
                .map(|(plane, _, _)| plane)
                .collect();
            (Vec::new(), planes)
        } else {
            let tenants = [crate::spaces::DATA, crate::spaces::SECRETS]
                .map(|kept| path.join(kept).join(crate::spaces::tenants::TENANTS));
            (tenants.to_vec(), vec![streams])
        };
        for streams in planes {
            for (stream, _, is_dir) in entries(&streams, &mut found) {
                if !is_dir {
                    continue;
                }
                for (version, _, is_dir) in entries(&stream, &mut found) {
                    if is_dir {
                        tenants.push(version.join(CONSUMER).join(crate::spaces::tenants::TENANTS));
                    }
                }
            }
        }
        for directory in tenants {
            for (path, name, is_dir) in entries(&directory, &mut found) {
                let tenant = permguard_core::identifier::Tenant::parse(&name)
                    .filter(|tenant| tenant.to_string() == name);
                if !is_dir || tenant.is_none() {
                    found(
                        path,
                        "not the directory of a tenant: its name is no tenant".to_owned(),
                    );
                }
            }
        }
    }
    findings
}

/// A space's streams, `spaces/<plane_id>/streams/<type>/<version>/`, as the stream engine lays them.
const STREAMS: &str = "streams";
/// What a stream's consumer received, below its version: `consumer/tenants/<tenant>/`.
const CONSUMER: &str = "consumer";

/// The entries of `directory`, each with its name and whether it is a directory, in name order;
/// none when it does not exist, and a finding when it cannot be listed.
fn entries(
    directory: &std::path::Path,
    found: &mut impl FnMut(std::path::PathBuf, String),
) -> Vec<(std::path::PathBuf, String, bool)> {
    let listed = match std::fs::read_dir(directory) {
        Ok(listed) => listed,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => {
            found(directory.to_path_buf(), format!("unreadable: {error}"));
            return Vec::new();
        }
    };
    let mut held = Vec::new();
    for entry in listed {
        match entry {
            Ok(entry) => held.push((
                entry.path(),
                entry.file_name().to_string_lossy().into_owned(),
                entry.file_type().is_ok_and(|kind| kind.is_dir()),
            )),
            Err(error) => found(directory.to_path_buf(), format!("unreadable: {error}")),
        }
    }
    held.sort();
    held
}

/// The `BOOT` the snapshot's last start recorded: its boot id and the claim generation it ran
/// under.
pub fn previous_boot(volume: &Volume) -> Result<Option<Boot>, String> {
    let dir = volume
        .host()
        .subdir(crate::identity::DIRECTORY, false)
        .map_err(|error| format!("the identity directory: {error}"))?;
    dir.read(crate::identity::BOOT)
        .map_err(|error| format!("the identity's BOOT: {error}"))?
        .map(|bytes| Boot::decode(&bytes).map_err(|error| format!("the identity's BOOT: {error}")))
        .transpose()
}

/// Puts back the `BOOT` a restore's run found before it opened the identity, which records the
/// run's own: a run is not an incarnation. A refused run so leaves the plan's `BOOT`, which a run
/// under the same plan checks again, and a start since the plan leaves its own (BUG-0402).
pub fn put_back_boot(volume: &Volume, boot: &Boot) -> Result<(), String> {
    let dir = volume
        .host()
        .subdir(crate::identity::DIRECTORY, false)
        .map_err(|error| format!("the identity directory: {error}"))?;
    let bytes = boot
        .encode()
        .map_err(|error| format!("the identity's BOOT: {error}"))?;
    permguard_host_core::storage::write::replace_bytes(&dir, crate::identity::BOOT, &bytes)
        .map_err(|error| format!("the identity's BOOT: {error}"))
}

/// The storage fence a restore proves (WP-7.9): the volume's claim generation exceeds the one the
/// snapshot's last start ran under, which only the recovery operator's `volume claim` raises.
/// Answers the snapshot's `BOOT`.
pub fn fence(volume: &Volume) -> Result<Boot, String> {
    let boot = previous_boot(volume)?.ok_or_else(|| {
        "the snapshot records no start (no `host/identity/BOOT`): there is no Host to restore"
            .to_owned()
    })?;
    if volume.generation() == boot.generation {
        return Err(format!(
            "the claim generation {} does not exceed the {} a start or an offline open already \
             recorded under it: raise it again with `volume claim` and plan again",
            volume.generation(),
            boot.generation
        ));
    }
    if volume.generation() < boot.generation {
        return Err(format!(
            "the claim generation {} does not exceed the snapshot's {}: fence the previous owner \
             and raise it with `volume claim` before a restore",
            volume.generation(),
            boot.generation
        ));
    }
    Ok(boot)
}

/// Why a server must not start on `volume`, if a restore said so ([`refused_start`]): a `forensic`
/// volume is never served, and one a `clone` run left under way waits for its completion.
pub fn serving_refused(volume: &Volume) -> Result<Option<String>, StorageError> {
    refused_start(&VolumeRestore(volume)).map_err(StorageError::Corruption)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::assurance::AssuranceProfile;
    use permguard_core::identifier::{Kind, PermguardId};

    use super::*;
    use crate::operations::mutation::Mutations;
    use crate::spaces::rules::StorageRules;

    const AUDIT_PLANE: &str =
        "permguard://cluster.local/global/local-region/platform/audit-plane/default";

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pg-host-restore-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory");
        dir
    }

    /// The Planes that await a reconcile: the Control and the Authority Plane, no other.
    fn reconciled() -> PlaneRules {
        let awaits = StorageRules {
            awaits_reconcile: true,
            ..StorageRules::default()
        };
        PlaneRules::default()
            .with(Kind::ControlPlane, awaits)
            .with(Kind::AuthorityPlane, awaits)
    }

    fn marker(mode: Mode) -> Marker {
        Marker {
            mode,
            at: 1_800_000_000,
            generation: 3,
            previous_boot_id: [7; 16],
            plan_id: [8; 16],
            awaiting: Vec::new(),
            settled: Vec::new(),
            plans: Vec::new(),
            audit_plane: None,
        }
    }

    fn fork() -> reconcile::Found {
        reconcile::Found::new(reconcile::Finding::TrailForked, "two records 0.8: a fork")
    }

    /// D-890: under `regulated` a plan to accept a space's risk is kept in the marker until a
    /// second operator approves it: it round trips with what reconcile found, names only a space
    /// still awaiting, is one a space, and goes once the space is settled. One of a build that did
    /// not record what it found still reads.
    #[test]
    fn a_risk_plan_is_kept_until_its_space_is_settled() {
        let space = PlaneId::from_bytes([0x0c; 16]);
        let awaiting = Marker {
            awaiting: vec![Awaiting {
                plane_id: space,
                last: SecuritySeq::new(1, 7),
                trails: None,
            }],
            ..marker(Mode::Dr)
        };
        let plan = |plan_id: [u8; 16]| RiskPlan {
            plan_id,
            plane_id: space,
            last: SecuritySeq::new(1, 7),
            found: (plan_id != [9; 16]).then(fork),
            reason: "the Audit Plane was lost".to_owned(),
            operator: "mario".to_owned(),
            at: 1_800_000_100,
        };
        let planned = awaiting.plan(plan([1; 16])).expect("planned");
        let read = Marker::decode(&planned.encode().expect("encodes")).expect("reads");
        assert_eq!(read, planned);
        assert_eq!(read.risk_plan(&[1; 16]), Some(&plan([1; 16])));
        let older = awaiting.plan(plan([9; 16])).expect("planned");
        let read_older = Marker::decode(&older.encode().expect("encodes")).expect("reads");
        assert_eq!(read_older.plans[0].found, None);
        assert!(read.awaits(space), "a plan settles nothing");
        let again = planned.plan(plan([2; 16])).expect("planned again");
        assert_eq!(again.plans.len(), 1, "one plan a space");
        assert_eq!(again.risk_plan(&[1; 16]), None);
        assert!(
            awaiting
                .plan(RiskPlan {
                    plane_id: PlaneId::from_bytes([0x0d; 16]),
                    ..plan([3; 16])
                })
                .is_err(),
            "a space that awaits nothing"
        );
        let settled = again
            .settle(Settled {
                plane_id: space,
                settlement: Settlement::RiskAccepted {
                    reason: "the Audit Plane was lost (planned by mario)".to_owned(),
                    found: Some(fork()),
                },
                watermark: SecuritySeq::new(2, 1),
                at: 1_800_000_200,
                by: "lucia".to_owned(),
                judged: BTreeMap::new(),
            })
            .expect("settled");
        assert!(
            settled.plans.is_empty(),
            "the plan goes with the settlement"
        );
    }

    /// WP-7.9: a marker round trips in every mode, and is closed: another version, a label more
    /// or an unknown mode is refused.
    #[test]
    fn a_marker_round_trips_and_is_closed() {
        for mode in [Mode::Dr, Mode::Forensic, Mode::Clone] {
            let held = marker(mode);
            assert_eq!(
                Marker::decode(&held.encode().expect("encodes")).expect("reads"),
                held
            );
            assert_eq!(Mode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(Mode::parse("warm"), None);
        let Value::Map(pairs) =
            cbor::decode_canonical(&marker(Mode::Dr).encode().expect("encodes")).expect("cbor")
        else {
            panic!("a map");
        };
        let encode =
            |pairs: Vec<(Value, Value)>| cbor::encode(&Value::Map(pairs)).expect("encodes");
        let mut extra = pairs.clone();
        extra.push((Value::Int(7), Value::Int(0)));
        assert!(Marker::decode(&encode(extra)).is_err());
        let mut other = pairs.clone();
        other[0].1 = Value::Int(2);
        assert!(Marker::decode(&encode(other)).is_err());
        let mut unknown = pairs;
        unknown[1].1 = Value::Text("warm".to_owned());
        assert!(Marker::decode(&encode(unknown)).is_err());
    }

    /// WP-7.9: the fence needs a claim generation above the snapshot's `BOOT`; a forensic marker
    /// refuses serving, another mode does not.
    #[test]
    fn the_fence_needs_a_raised_claim_and_forensic_is_never_served() {
        let root = scratch("fence");
        {
            let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
            assert!(fence(&volume).is_err(), "no start recorded");
            let dir = volume
                .host()
                .subdir(crate::identity::DIRECTORY, true)
                .expect("the identity directory");
            write::replace_bytes(
                &dir,
                crate::identity::BOOT,
                &Boot {
                    boot_id: [9; 16],
                    generation: 0,
                }
                .encode()
                .expect("encodes"),
            )
            .expect("BOOT");
            let refused = fence(&volume).expect_err("the claim was not raised");
            assert!(refused.contains("does not exceed"), "{refused}");
        }
        permguard_host_core::storage::volume::set_claim(&root, 1).expect("raised");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        assert_eq!(fence(&volume).expect("fenced").boot_id, [9; 16]);

        assert_eq!(serving_refused(&volume).expect("reads"), None);
        VolumeRestore(&volume)
            .store(&marker(Mode::Dr))
            .expect("marked");
        assert_eq!(serving_refused(&volume).expect("reads"), None);
        assert_eq!(marked(&volume).expect("reads"), Some(marker(Mode::Dr)));
        VolumeRestore(&volume)
            .store(&marker(Mode::Forensic))
            .expect("marked");
        assert!(serving_refused(&volume).expect("reads").is_some());
    }

    fn spent(step: Step) -> Spent {
        Spent {
            plan_id: [8; 16],
            receipt: [5; 32],
            generation: 3,
            host_id: HostId::from_bytes([6; 16]),
            previous_boot_id: [7; 16],
            step,
            resumed: 0,
            at: 1_800_000_000,
        }
    }

    /// D-1166: a `clone` run's spent receipt round trips, closed; it is under way, refusing every
    /// start and naming the run that completes it, until a marker of its fence generation or a
    /// later one is written; a `forensic` marker refuses every start as before.
    #[test]
    fn a_spent_clone_receipt_refuses_every_start_until_its_marker() {
        for step in [Step::Spent, Step::SpacesRetired, Step::IdentityReset] {
            let held = spent(step);
            assert_eq!(Spent::decode(&held.encode().expect("encodes")), Ok(held));
        }
        let mut bytes = spent(Step::Spent).encode().expect("encodes");
        bytes.push(0);
        assert!(Spent::decode(&bytes).is_err(), "trailing bytes");

        let root = scratch("spent");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let store = VolumeRestore(&volume);
        assert_eq!(under_way(&store).expect("reads"), None);
        store.keep_spent(&spent(Step::SpacesRetired)).expect("kept");
        assert_eq!(
            under_way(&store).expect("reads"),
            Some(spent(Step::SpacesRetired))
        );
        let refused = serving_refused(&volume).expect("reads").expect("refused");
        assert!(refused.contains("`restore run --mode clone`"), "{refused}");
        // A marker from before the run, under a lower fence, does not end it.
        let mut older = marker(Mode::Dr);
        older.generation = 2;
        store.store(&older).expect("marked");
        assert!(serving_refused(&volume).expect("reads").is_some());
        store.store(&marker(Mode::Clone)).expect("marked");
        assert_eq!(under_way(&store).expect("reads"), None);
        assert_eq!(serving_refused(&volume).expect("reads"), None);
        let mut later = marker(Mode::Forensic);
        later.generation = 4;
        store.store(&later).expect("marked");
        assert!(
            serving_refused(&volume)
                .expect("reads")
                .is_some_and(|refused| refused.contains("forensics"))
        );
    }

    /// D-1166: each record of a `clone` run is an operation of the mutation transaction, and the
    /// domain shows one applied once the store holds it, or a later record of the same run.
    #[test]
    fn a_clone_runs_records_are_shown_by_the_step_they_reached() {
        let root = scratch("progress");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let mutations =
            Mutations::open_offline(&volume, crate::audit::REGISTRY, "test").expect("the journal");
        let store = VolumeRestore(&volume);
        let restores = Restores(&store);
        let id = OperationId::from_bytes([1; 16]);
        let shown = |held: &Spent| {
            restores
                .observe(&id, Some(&clone_target(held)))
                .expect("the domain answers")
                .is_some()
        };
        assert!(!shown(&spent(Step::Spent)));
        progress(
            &mutations,
            &store,
            &spent(Step::SpacesRetired),
            AUDIT_PROGRESSED,
            Initiator::System("cli".to_owned()),
        )
        .expect("recorded");
        assert!(shown(&spent(Step::Spent)), "an earlier step of the run");
        assert!(shown(&spent(Step::SpacesRetired)));
        assert!(!shown(&spent(Step::IdentityReset)), "a later one");
        assert!(
            !shown(&Spent {
                resumed: 1,
                ..spent(Step::SpacesRetired)
            }),
            "a resumption not recorded"
        );
        assert!(
            !shown(&Spent {
                plan_id: [9; 16],
                ..spent(Step::Spent)
            }),
            "another run"
        );
    }

    /// WP-7.9: a run's marker is written through the mutation transaction, and the domain shows a
    /// run applied only when the marker records the plan the run names.
    #[test]
    fn a_run_is_recorded_and_shown_by_its_plan() {
        let root = scratch("record");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let mutations =
            Mutations::open_offline(&volume, crate::audit::REGISTRY, "test").expect("the journal");
        let id = OperationId::from_bytes([1; 16]);
        let store = VolumeRestore(&volume);
        let restores = Restores(&store);
        assert_eq!(
            restores
                .observe(&id, Some(&run_target(&[8; 16])))
                .expect("the domain answers"),
            None
        );
        record(
            &mutations,
            &store,
            &marker(Mode::Clone),
            Initiator::System("cli".to_owned()),
        )
        .expect("recorded");
        assert_eq!(marked(&volume).expect("reads"), Some(marker(Mode::Clone)));
        assert_eq!(
            restores
                .observe(&id, Some(&run_target(&[8; 16])))
                .expect("the domain answers"),
            Some(Observed {
                revision: 3,
                target: Some(run_target(&[8; 16])),
            })
        );
        assert_eq!(
            restores
                .observe(&id, Some(&run_target(&[9; 16])))
                .expect("the domain answers"),
            None
        );
        assert_eq!(
            restores
                .observe(&id, Some("restore-plan:clone"))
                .expect("the domain answers"),
            None
        );
        assert_eq!(
            restores.observe(&id, None).expect("the domain answers"),
            None
        );
    }

    fn space(identifier: &str) -> PermguardId {
        PermguardId::parse(identifier).expect("an identifier")
    }

    const AUTHORITY: &str = "permguard://acme.com/global/eu-west-1/platform/authority-plane";
    const CONTROL: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
    const DATA: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";

    /// The spaces of `identifiers`, recorded in the volume's registry as a first start records
    /// them, each with a file in its data.
    fn registered(volume: &Volume, identifiers: &[&str]) -> Spaces {
        let configured: Vec<PermguardId> = identifiers.iter().map(|text| space(text)).collect();
        let opened =
            crate::spaces::open(&VolumeSpaces::new(volume), &configured, 1_797_096_425_000)
                .expect("the spaces open");
        for held in opened.spaces.iter() {
            let data = crate::spaces::state_dir(volume.root(), held).expect("its data");
            std::fs::write(data.path().join("state"), b"held").expect("written");
        }
        opened.spaces
    }

    /// WP-18 (Restore and clone): a `dr` marker names the spaces awaiting reconcile with the
    /// snapshot's last number of each, and reads back whole; another mode never names one, a
    /// space twice or out of order, or an epoch without a number, is refused.
    #[test]
    /// SEC-010: reconcile settles a space awaiting it, `reconciled` to a watermark or
    /// `risk_accepted` by name with its reason and, beside it, what reconcile found, never confused;
    /// a settled space serves, another still waits; only an awaiting space is settled. A finding is
    /// one this build knows, with its words.
    fn sec_010_a_settled_space_serves_and_risk_accepted_is_recorded_apart() {
        let one = PlaneId::from_bytes([1; 16]);
        let two = PlaneId::from_bytes([2; 16]);
        let mut held = marker(Mode::Dr);
        held.awaiting = vec![
            Awaiting {
                plane_id: one,
                last: SecuritySeq::new(0, 9),
                trails: None,
            },
            Awaiting {
                plane_id: two,
                last: None,
                trails: None,
            },
        ];
        let settled = held
            .settle(Settled {
                plane_id: two,
                settlement: Settlement::RiskAccepted {
                    reason: "the Audit Plane was lost".to_owned(),
                    found: Some(fork()),
                },
                watermark: None,
                at: 1_800_000_100,
                by: "mario".to_owned(),
                judged: BTreeMap::new(),
            })
            .expect("settled")
            .settle(Settled {
                plane_id: one,
                settlement: Settlement::Reconciled,
                watermark: SecuritySeq::new(0, 12),
                at: 1_800_000_200,
                by: "mario".to_owned(),
                judged: BTreeMap::new(),
            })
            .expect("settled");
        let read = Marker::decode(&settled.encode().expect("encodes")).expect("reads");
        assert_eq!(read, settled);
        let bytes = settled.encode().expect("encodes");
        let named = |from: &str, to: &str| {
            assert_eq!(from.len(), to.len(), "the same frame");
            let at = bytes
                .windows(from.len())
                .position(|held| held == from.as_bytes())
                .expect("named");
            let mut changed = bytes.clone();
            changed[at..at + to.len()].copy_from_slice(to.as_bytes());
            Marker::decode(&changed)
        };
        assert!(named("trail_forked", "trail_mended").is_err());
        assert!(!read.awaits(one) && !read.awaits(two));
        assert!(held.awaits(one), "the marker before it still waits");
        let restored = Restored::of(&read);
        assert_eq!(restored.generation, read.generation);
        assert_eq!(restored.serves_since(one), Some(1_800_000_200));
        assert_eq!(restored.serves_since(two), Some(1_800_000_100));
        assert_eq!(
            restored.serves_since(PlaneId::from_bytes([3; 16])),
            None,
            "a space the restore did not bring back"
        );
        assert_eq!(Restored::of(&held).serves_since(one), Some(held.at));
        assert_eq!(
            read.settled(one).map(|space| space.settlement.as_str()),
            Some("reconciled")
        );
        assert_eq!(
            read.settled(two).map(|space| space.settlement.as_str()),
            Some("risk_accepted"),
            "never shown as reconciled"
        );
        assert!(
            held.settle(Settled {
                plane_id: PlaneId::from_bytes([3; 16]),
                settlement: Settlement::Reconciled,
                watermark: None,
                at: 1,
                by: "mario".to_owned(),
                judged: BTreeMap::new(),
            })
            .is_err(),
            "a space the restore did not leave awaiting"
        );
    }

    #[test]
    fn a_dr_marker_names_the_spaces_awaiting_reconcile() {
        let one = PlaneId::from_bytes([1; 16]);
        let two = PlaneId::from_bytes([2; 16]);
        let mut held = marker(Mode::Dr);
        held.awaiting = vec![
            Awaiting {
                plane_id: one,
                last: SecuritySeq::new(2, 9),
                trails: Some(vec![
                    reconcile::Known {
                        name: "security:plane/control/zones".to_owned(),
                        checkpoint: Some(permguard_objects::digest::Digest::compute(b"sealed")),
                        acknowledged: Some(12),
                        last: Some((14, permguard_objects::digest::Digest::compute(b"last"))),
                        judged: None,
                    },
                    reconcile::Known {
                        name: "operations:plane/control".to_owned(),
                        checkpoint: None,
                        acknowledged: None,
                        last: None,
                        judged: None,
                    },
                ]),
            },
            Awaiting {
                plane_id: two,
                last: None,
                trails: None,
            },
        ];
        let bytes = held.encode().expect("encodes");
        let read = Marker::decode(&bytes).expect("reads");
        assert_eq!(read, held);
        assert!(read.awaits(one) && read.awaits(two));
        assert!(!read.awaits(PlaneId::from_bytes([3; 16])));

        let mut clone = held.clone();
        clone.mode = Mode::Clone;
        assert!(clone.encode().is_err(), "a clone awaits nothing");
        let Value::Map(mut pairs) = cbor::decode_canonical(&bytes).expect("cbor") else {
            panic!("a map");
        };
        let encode =
            |pairs: Vec<(Value, Value)>| cbor::encode(&Value::Map(pairs)).expect("encodes");
        let mut forensic = pairs.clone();
        forensic[1].1 = Value::Text("forensic".to_owned());
        assert!(Marker::decode(&encode(forensic)).is_err());
        let entry = |id: [u8; 16], epoch: i64, number: i64| {
            Value::Map(vec![
                (Value::Int(1), Value::Bytes(id.to_vec())),
                (Value::Int(2), Value::Int(epoch)),
                (Value::Int(3), Value::Int(number)),
            ])
        };
        for awaiting in [
            vec![entry([2; 16], 0, 1), entry([1; 16], 0, 1)],
            vec![entry([1; 16], 0, 1), entry([1; 16], 0, 2)],
            vec![entry([1; 16], 3, 0)],
            vec![],
        ] {
            pairs[6].1 = Value::Array(awaiting.clone());
            assert!(
                Marker::decode(&encode(pairs.clone())).is_err(),
                "{awaiting:?}"
            );
        }
        let name = (Value::Int(1), Value::Text("security:host".to_owned()));
        for (what, alone) in [
            ("a last record", (Value::Int(4), Value::Int(14))),
            ("a last record", (Value::Int(5), Value::Bytes(vec![7; 32]))),
            ("a judged record", (Value::Int(6), Value::Int(14))),
            (
                "a judged record",
                (Value::Int(7), Value::Bytes(vec![7; 32])),
            ),
        ] {
            let error = known_of(Value::Map(vec![name.clone(), alone])).expect_err("a half");
            assert!(error.contains(what), "{error}");
        }
        // A judged record goes with the Audit Plane that showed it, its identifier.
        let place = [
            (Value::Int(6), Value::Int(14)),
            (Value::Int(7), Value::Bytes(vec![7; 32])),
        ];
        let shown = (Value::Int(8), Value::Text(AUDIT_PLANE.to_owned()));
        let of = |fields: &[(Value, Value)]| {
            known_of(Value::Map([std::slice::from_ref(&name), fields].concat()))
        };
        let [seq, record] = place.clone();
        let whole = of(&[seq.clone(), record.clone(), shown.clone()]).expect("reads");
        assert_eq!(whole.judged.expect("judged").audit_plane, AUDIT_PLANE);
        for refused in [
            place.to_vec(),
            vec![shown],
            vec![seq, record, (Value::Int(8), Value::Text("this".to_owned()))],
        ] {
            let error = of(&refused).expect_err("no Audit Plane of it");
            assert!(error.contains("Audit Plane"), "{error}");
        }
    }

    /// WP-18 (Restore and clone): the spaces a `dr` leaves awaiting reconcile are the Authority
    /// and Control Planes', and the Host's own, whose records reconcile replays, each after the
    /// last number the snapshot's mutation journal holds; a Data Plane awaits nothing.
    #[test]
    fn a_dr_leaves_the_authority_and_control_planes_awaiting_reconcile() {
        let root = scratch("awaiting");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let spaces = registered(&volume, &[AUTHORITY, CONTROL, DATA]);
        let control = spaces.of(&space(CONTROL)).expect("held").plane_id();
        let authority = spaces.of(&space(AUTHORITY)).expect("held").plane_id();
        let mutations =
            Mutations::open_offline(&volume, crate::audit::REGISTRY, "test").expect("the journal");
        for _ in 0..3 {
            mutations
                .run(
                    Begin {
                        domain: DOMAIN,
                        operation: PLAN,
                        action: AUDIT_PLANNED,
                        initiator: Initiator::System("test".to_owned()),
                        request: None,
                        target: None,
                    },
                    |applying: &Applying<'_>| {
                        mutations
                            .security_seq(applying.operation_id(), &control)
                            .map_err(|error| Failure::Refused(StorageError::Corruption(error)))?;
                        Ok(Applied {
                            revision: 1,
                            target: None,
                            value: (),
                        })
                    },
                )
                .expect("numbered");
        }
        // What the snapshot knew of each space's trails goes into the marker with its number; that
        // one space's do not read keeps none of the others from it, nor the space.
        let known = |space: PlaneId| reconcile::Known {
            name: format!("security:{space}"),
            checkpoint: None,
            acknowledged: None,
            last: None,
            judged: None,
        };
        let mut awaiting = super::awaiting(
            &spaces,
            &reconciled(),
            |space| mutations.last_security_seq(space),
            |space| (space != authority).then(|| vec![known(space)]),
            None,
        );
        awaiting.sort_by_key(|space| space.plane_id);
        let mut expected = vec![
            Awaiting {
                plane_id: control,
                last: SecuritySeq::new(0, 3),
                trails: Some(vec![known(control)]),
            },
            Awaiting {
                plane_id: authority,
                last: None,
                trails: None,
            },
            // The Host's own space, from which reconcile replays its records; no Plane waits on it.
            Awaiting {
                plane_id: PlaneId::HOST,
                last: None,
                trails: Some(vec![known(PlaneId::HOST)]),
            },
        ];
        expected.sort_by_key(|space| space.plane_id);
        assert_eq!(awaiting, expected);
    }

    /// Restore and clone: a `dr` from a snapshot taken after a settlement keeps, beside what the
    /// snapshot knew of each trail, what that settlement judged of it; a space the earlier restore
    /// left awaiting keeps what the ones before it did. A space whose trails do not read keeps none.
    #[test]
    fn a_dr_keeps_what_the_settlements_before_it_judged() {
        let root = scratch("judged");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let spaces = registered(&volume, &[AUTHORITY, CONTROL]);
        let control = spaces.of(&space(CONTROL)).expect("held").plane_id();
        let authority = spaces.of(&space(AUTHORITY)).expect("held").plane_id();
        let place = |seq: u64| {
            let record = permguard_objects::digest::Digest::compute(&seq.to_be_bytes());
            Some((seq, record))
        };
        let shown = |seq: u64| {
            Some(reconcile::Judged {
                place: place(seq).expect("a place"),
                audit_plane: AUDIT_PLANE.to_owned(),
            })
        };
        let known = |name: &str, last, judged| reconcile::Known {
            name: name.to_owned(),
            checkpoint: None,
            acknowledged: None,
            last,
            judged,
        };
        let own = known("security:host", place(4), None);
        let mut marked = marker(Mode::Dr);
        marked.awaiting = [control, authority, PlaneId::HOST]
            .map(|plane_id| Awaiting {
                plane_id,
                last: None,
                trails: Some(vec![
                    known("security:a", None, shown(3)),
                    known("security:b", place(5), None),
                    known("security:host", None, shown(7)),
                ]),
            })
            .into();
        marked.awaiting.sort_by_key(|space| space.plane_id);
        let settled = |plane_id| Settled {
            plane_id,
            settlement: Settlement::Reconciled,
            watermark: None,
            at: 1_800_000_200,
            by: "mario".to_owned(),
            judged: [("security:a", shown(9)), ("security:host", shown(8))]
                .map(|(name, judged)| (name.to_owned(), judged.expect("judged")))
                .into(),
        };
        for plane_id in [control, authority] {
            marked = marked.settle(settled(plane_id)).expect("settled");
        }
        let marked = Marker::decode(&marked.encode().expect("encodes")).expect("reads");
        let awaiting = super::awaiting(
            &spaces,
            &reconciled(),
            |_| None,
            |space| (space != authority).then(|| vec![own.clone()]),
            Some(&marked),
        );
        let trails = |plane_id| {
            let mut awaiting = awaiting.iter();
            let space = awaiting.find(|space| space.plane_id == plane_id);
            space.expect("awaiting").trails.clone()
        };
        let of = |a, host| {
            Some(vec![
                known("security:a", None, shown(a)),
                known("security:host", place(4), shown(host)),
            ])
        };
        assert_eq!(trails(control), of(9, 8), "of its settlement");
        assert_eq!(trails(PlaneId::HOST), of(3, 7), "of those before");
        assert_eq!(trails(authority), None);

        // Each trail once, in name order, with the Audit Plane that showed it, and never none of
        // them.
        let shown_by = |seq: i64, name: &str, audit_plane: &str| {
            Value::Map(vec![
                (Value::Int(1), Value::Text(name.to_owned())),
                (Value::Int(2), Value::Int(seq)),
                (Value::Int(3), Value::Bytes(vec![7; 32])),
                (Value::Int(4), Value::Text(audit_plane.to_owned())),
            ])
        };
        let judged = |seq: i64, name: &str| shown_by(seq, name, AUDIT_PLANE);
        assert!(judged_of(vec![judged(1, "a"), judged(0, "b")]).is_ok());
        for refused in [
            vec![],
            vec![judged(1, "b"), judged(1, "a")],
            vec![judged(1, "a"), judged(2, "a")],
            vec![shown_by(1, "a", "the active one")],
        ] {
            assert!(judged_of(refused.clone()).is_err(), "{refused:?}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Restore and clone: a `dr` marker names the Audit Plane the snapshot's Host shipped to; one of
    /// another mode names none.
    #[test]
    fn a_dr_marker_names_the_audit_plane_of_the_snapshot() {
        let named = AUDIT_PLANE;
        let mut held = marker(Mode::Dr);
        held.audit_plane = Some(PermguardId::parse(named).expect("an identifier"));
        let bytes = held.encode().expect("encodes");
        assert_eq!(Marker::decode(&bytes).expect("reads"), held);
        let Value::Map(mut pairs) = cbor::decode_canonical(&bytes).expect("cbor") else {
            panic!("a map");
        };
        let last = pairs.len() - 1;
        let decoded = |pairs: &[(Value, Value)]| {
            Marker::decode(&cbor::encode(&Value::Map(pairs.to_vec())).expect("encodes"))
        };
        pairs[1].1 = Value::Text("clone".to_owned());
        assert!(decoded(&pairs).is_err());
        pairs[1].1 = Value::Text("dr".to_owned());
        assert!(decoded(&pairs).is_ok());
        for refused in [Value::Text("the audit plane".to_owned()), Value::Int(1)] {
            pairs[last].1 = refused;
            assert!(decoded(&pairs).is_err());
        }
        held.mode = Mode::Clone;
        assert!(held.encode().is_err());
    }

    /// SEC-007 (Restore and clone: `clone` starts no copied space): a clone retires every space
    /// of the snapshot, from the registry and from the volume, so the new Host's Planes start in
    /// new spaces under new plane ids; a run a crash interrupted after the registry is finished by
    /// the next, and one more run finds nothing to retire.
    #[test]
    fn sec_007_a_clone_starts_no_copied_space() {
        let root = scratch("clone-spaces");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let copied = registered(&volume, &[CONTROL, DATA]);
        // What the Host copied had published before is no number of the new one.
        let mut floors = crate::spaces::Floors::default();
        floors.raise("authority.tokens", 5);
        VolumeSpaces::new(&volume)
            .store(&copied.clone().above(&floors))
            .expect("stored");

        let retired = retire_copied_spaces(&volume).expect("retired");
        assert_eq!(retired, copied.iter().cloned().collect::<Vec<_>>());
        assert_eq!(
            VolumeSpaces::new(&volume).load().expect("reads"),
            Some(Spaces::default())
        );
        assert_eq!(
            std::fs::read_dir(root.join(crate::spaces::DIRECTORY))
                .expect("the spaces' directory")
                .count(),
            0,
            "no copied space is left on the volume"
        );
        let started = registered(&volume, &[CONTROL, DATA]);
        for space in started.iter() {
            assert!(
                copied.get(space.plane_id()).is_none(),
                "{} starts in a new space",
                space.identifier()
            );
        }

        // Interrupted after the registry: the directories left are removed by the next run.
        VolumeSpaces::new(&volume)
            .store(&Spaces::default())
            .expect("the registry emptied");
        assert!(
            root.join(started.iter().next().expect("one").directory())
                .is_dir()
        );
        assert_eq!(retire_copied_spaces(&volume).expect("retired"), Vec::new());
        assert_eq!(
            std::fs::read_dir(root.join(crate::spaces::DIRECTORY))
                .expect("the spaces' directory")
                .count(),
            0
        );
        assert_eq!(retire_copied_spaces(&volume).expect("retired"), Vec::new());
    }

    /// WP-18 (Restore and clone: the scan covers every space; Tenants on the volume): a layout of
    /// spaces and tenants as the Host writes it holds no finding; a registry that does not read,
    /// an entry of `spaces/` that is no space's, and an entry of a `tenants/` directory that is no
    /// tenant's, under `data/`, `secrets/` or a stream's consumer, are each found.
    #[test]
    fn the_scan_covers_every_space_and_its_tenants() {
        let root = scratch("layout");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let spaces = registered(&volume, &[CONTROL]);
        let space = root.join(spaces.iter().next().expect("one").directory());
        for good in [
            "data/tenants/platform/zones/z",
            "data/tenants/1048293746102938",
            "secrets/tenants/platform",
            "streams/decisions/1/consumer/tenants/platform",
            "streams/decisions/1/producer/abc",
        ] {
            std::fs::create_dir_all(space.join(good)).expect("laid out");
        }
        // The Host's own space, for the Planes that run in none, each below its name (iteration 6).
        let host_space = root.join("spaces").join(PlaneId::HOST.to_string());
        for good in [
            "data/fixture/receipts",
            "data/tenants/of-its-own",
            "streams/fixture/receipts/1/consumer/tenants/platform",
            "streams/fixture/receipts/1/producer/abc",
        ] {
            std::fs::create_dir_all(host_space.join(good)).expect("laid out");
        }
        assert_eq!(layout_findings(&root), Vec::new());

        for bad in [
            "data/tenants/acme",
            "secrets/tenants/0048293746102938",
            "streams/events/1/consumer/tenants/nobody",
        ] {
            std::fs::create_dir_all(space.join(bad)).expect("laid out");
        }
        std::fs::write(space.join("data/tenants/stray"), b"a file").expect("written");
        std::fs::create_dir_all(root.join("spaces/not-a-plane")).expect("laid out");
        std::fs::create_dir_all(
            host_space.join("streams/fixture/receipts/1/consumer/tenants/nobody"),
        )
        .expect("laid out");
        std::fs::write(root.join("spaces/stray"), b"a file").expect("written");
        // Compared as paths, component by component: a finding names a path of the platform's own
        // separator, which on Windows is not the `/` these are written with.
        let mut found: Vec<std::path::PathBuf> = layout_findings(&root)
            .into_iter()
            .map(|finding| {
                finding
                    .path
                    .strip_prefix(&root)
                    .expect("below the volume")
                    .to_path_buf()
            })
            .collect();
        found.sort();
        let relative = |path: &str| path.split('/').collect::<std::path::PathBuf>();
        let at = |rest: &str| {
            space
                .strip_prefix(&root)
                .expect("below")
                .join(relative(rest))
        };
        let mut expected = vec![
            at("data/tenants/acme"),
            at("data/tenants/stray"),
            at("secrets/tenants/0048293746102938"),
            at("streams/events/1/consumer/tenants/nobody"),
            relative("spaces/not-a-plane"),
            relative(&format!(
                "spaces/{}/streams/fixture/receipts/1/consumer/tenants/nobody",
                PlaneId::HOST
            )),
            relative("spaces/stray"),
        ];
        expected.sort();
        assert_eq!(found, expected);

        write::replace_view(volume.host(), crate::spaces::FILE, format::VIEW, b"\x01")
            .expect("damaged");
        assert!(
            layout_findings(&root)
                .iter()
                .any(|finding| finding.what.contains("the space registry does not read"))
        );
    }
}
