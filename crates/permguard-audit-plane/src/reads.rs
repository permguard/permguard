// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane's reads (`req1-iam-community.md` Audit reads), each under `audit.read` toward
//! this Audit Plane, answered while it is active or in the record's `history`.
//!
//! | Read                         | Under `audit.read` on          | Answers                                              |
//! | ---------------------------- | ------------------------------ | ---------------------------------------------------- |
//! | [`AuditPlane::trails`]       | `plane/audit/tenant/<tenant>`  | the tenant's trails, a page                           |
//! | [`AuditPlane::trail_records`]| `plane/audit/tenant/<tenant>`  | one page of a trail, in order; `zone` a view          |
//! | [`AuditPlane::export`]       | `plane/audit/tenant/<tenant>`  | the whole trail with its seals, which verifies alone |
//! | [`AuditPlane::query`]        | `plane/audit/tenant/<tenant>`  | the tenant's records that match, by time, then trail and sequence |
//! | [`AuditPlane::hosts`], [`AuditPlane::host`] | `plane/audit`   | each Host's trails, last contact, state, gaps and forks |
//!
//! A tenant's trails are answered whole, with their seals, never a trail filtered for it; a view
//! across trails, or by zone, names for each record its trail and sequence, which that trail's
//! export verifies. The Host's trails and a Plane's, whose resource names no tenant, are filed
//! under `platform` and opened only to a caller that may also read `plane/audit`, never one of
//! type `application` (D-007, [`Reach`]): such a caller with `audit.read` on
//! `plane/audit/tenant/platform` reads its tenant's trails and none of the administrators'.

use std::collections::BTreeMap;

use serde::Serialize;

use permguard_core::authz::{Actor, Resource};
use permguard_core::codes;
use permguard_core::identifier::{HostId, Tenant, Uuid};
use permguard_core::time::to_rfc3339;
use permguard_core::{ErrorClass, Refusal};
use permguard_host_core::ids::PlaneId;

use crate::plane::{AuditPlane, READ, liveness};
use crate::store::{Position, Query, Reach, Reason, Stated, StatedHead, StoreError};
use crate::trail::{KeptRecord, Trail, TrailKey};

/// Items a page carries when the caller names no size.
pub const PAGE_DEFAULT: usize = 100;
/// The most items a page carries.
pub const PAGE_MOST: usize = 1000;

/// One trail, as every read names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrailView {
    pub digest: String,
    pub host_id: String,
    pub plane_id: Option<String>,
    pub class: String,
    pub resource: String,
    pub last_seq: u64,
    pub last_checkpoint: Option<String>,
}

impl TrailView {
    fn of(trail: &Trail) -> Self {
        Self {
            digest: trail.digest(),
            host_id: trail.key.host_id.hyphenated(),
            plane_id: trail.key.plane_id.map(plane_text),
            class: trail.key.class().to_owned(),
            resource: trail.key.resource().to_owned(),
            last_seq: trail.last_seq,
            last_checkpoint: trail.last_seal.clone(),
        }
    }
}

/// A security mutation's place in its space's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SecuritySeqView {
    pub epoch: u64,
    pub number: u64,
}

/// The handover that starts a trail here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HandoverView {
    /// The Audit Plane before, as the handover record's facts state it: the record's own text,
    /// shown as the Host signed it, not a Permguard ID read again (`trail::KeptRecord::handover`).
    pub audit_plane: String,
    pub checkpoint: String,
}

/// One record, as the Host wrote, signed and shipped it, with what the Audit Plane reads from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordView {
    pub trail: String,
    pub seq: u64,
    pub host_id: String,
    pub plane_id: Option<String>,
    pub tenant: String,
    pub zone: Option<String>,
    pub at: String,
    pub record: String,
    pub digest: String,
    pub security_seq: Option<SecuritySeqView>,
    pub handover: Option<HandoverView>,
}

impl RecordView {
    fn of(trail: &Trail, record: &KeptRecord) -> Self {
        Self {
            trail: trail.digest(),
            seq: record.seq,
            host_id: trail.key.host_id.hyphenated(),
            plane_id: trail.key.plane_id.map(plane_text),
            tenant: trail.tenant.to_string(),
            zone: trail.zone.clone(),
            at: to_rfc3339(i64::try_from(record.at).unwrap_or(i64::MAX)),
            record: record.encoded(),
            digest: record.digest.clone(),
            security_seq: record
                .security_seq
                .map(|(epoch, number)| SecuritySeqView { epoch, number }),
            handover: record
                .handover
                .as_ref()
                .map(|(audit_plane, checkpoint)| HandoverView {
                    audit_plane: audit_plane.clone(),
                    checkpoint: checkpoint.clone(),
                }),
        }
    }
}

/// One page of a tenant's trails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrailsPage {
    pub trails: Vec<TrailView>,
    pub next_page_token: String,
}

/// One page of records, in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordPage {
    pub records: Vec<RecordView>,
    pub next_cursor: String,
}

/// One seal of a trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckpointView {
    pub envelope: String,
}

/// A whole trail, which verifies on its own with the keys its Host registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrailExport {
    pub trail: TrailView,
    pub records: Vec<RecordView>,
    pub checkpoints: Vec<CheckpointView>,
}

/// A gap a Host's trail showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GapView {
    pub trail: String,
    pub from_seq: u64,
    pub to_seq: u64,
    /// The digest of the record `to_seq`, as the record that followed it names it; absent when none
    /// did.
    pub to_record: Option<String>,
    /// The last record the trail was seen to go to past the gap: its sequence, and its digest.
    /// Absent when none followed.
    pub through_seq: Option<u64>,
    pub through_record: Option<String>,
}

/// A fork a Host's trail showed: the batch kept in the quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ForkView {
    pub trail: String,
    pub at_seq: u64,
    pub batch: String,
}

/// A trail of a Host stated beyond what this Audit Plane keeps: records or a checkpoint the Host
/// holds and has not shipped, a trail that stopped; one whose last record on the Host is not the one
/// kept at its sequence, a Host restored from an older backup writing another life of it; or one the
/// Host could not read, which may go on past what is kept. It stands until a heartbeat that reads
/// the trail states it again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BehindView {
    /// The trail's digest, as the trail list names it.
    pub trail: String,
    pub plane_id: Option<String>,
    pub class: String,
    pub resource: String,
    /// The sequence of its last record on the Host, as the heartbeat stated it.
    pub host_last_seq: Option<u64>,
    /// The digest of that record; absent when the Host did not state it.
    pub host_last_record: Option<String>,
    /// Its last checkpoint on the Host, as the heartbeat stated it.
    pub host_checkpoint: Option<String>,
    /// The sequence of the last record this Audit Plane keeps; absent while it keeps none.
    pub kept_last_seq: Option<u64>,
    /// RFC 3339: when the heartbeat that stated it was heard.
    pub stated_at: String,
    /// The Host could not read the trail then: how far it goes is not known, `host_last_seq` and
    /// `host_checkpoint` what an earlier heartbeat stated.
    pub unreadable: bool,
}

/// When a Host last stated the trails of one of its spaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatedView {
    /// The space; absent for the Host's own.
    pub plane_id: Option<String>,
    /// RFC 3339: when the last heartbeat that stated any trail of it was heard.
    pub stated_at: String,
}

/// A trail a Host reported this Audit Plane keeping less of than it acknowledged
/// to it (`audit_rollback`): this Audit Plane restored from an older backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RollbackView {
    /// The trail's digest, as the trail list names it.
    pub trail: String,
    pub plane_id: Option<String>,
    pub class: String,
    pub resource: String,
    /// The last record this Audit Plane acknowledged to the Host, as the Host kept it.
    pub acknowledged: Option<u64>,
    /// The last record the Host found kept here; absent when none, or not said.
    pub kept: Option<u64>,
    /// RFC 3339: when the heartbeat that reported it was heard.
    pub stated_at: String,
}

/// What this Audit Plane shows missing of the trails of one space of a Host: with none, the trails
/// it keeps are all the Host stated of them, once it stated them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Completeness {
    pub gaps: Vec<GapView>,
    pub forks: Vec<ForkView>,
    pub behind: Vec<BehindView>,
    pub audit_rollback: Vec<RollbackView>,
    /// RFC 3339: when the Host last stated the space's trails; absent when it never did, and the
    /// trails kept are not known to be complete.
    pub stated_at: Option<String>,
}

/// What the quarantine shows of the trails of a Host.
#[derive(Default)]
struct Evidence {
    /// Each gap with the space that shipped it, the nil id for the Host's own; `None` when its
    /// entry does not say.
    gaps: Vec<(Option<[u8; 16]>, GapView)>,
    /// Each fork likewise.
    forks: Vec<(Option<[u8; 16]>, ForkView)>,
}

/// Those of `shown` that may be of `space`: one whose entry names no space may be of any.
fn that_may_be_of<T>(shown: Vec<(Option<[u8; 16]>, T)>, space: &[u8; 16]) -> Vec<T> {
    shown
        .into_iter()
        .filter(|(of, _)| of.is_none_or(|of| of == *space))
        .map(|(_, shown)| shown)
        .collect()
}

/// When each space of a Host last stated a trail.
fn spaces_stated(stated: Option<&Stated>) -> BTreeMap<Option<[u8; 16]>, u64> {
    let mut spaces = BTreeMap::new();
    for (stated, head) in stated
        .iter()
        .flat_map(|stated| stated.heads.iter().map(move |head| (stated, head)))
    {
        let at = spaces.entry(head.plane_id).or_default();
        *at = head.at.unwrap_or(stated.at).max(*at);
    }
    spaces
}

/// A Host that ships here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostView {
    pub host_id: String,
    pub state: String,
    pub last_contact: String,
    pub trails: Vec<TrailView>,
    pub gaps: Vec<GapView>,
    pub forks: Vec<ForkView>,
    /// The trails it stated beyond what this Audit Plane keeps.
    pub behind: Vec<BehindView>,
    /// The trails it reported this Audit Plane keeping less of than it acknowledged.
    pub audit_rollback: Vec<RollbackView>,
    /// When it last stated the trails of each of its spaces; one it never stated is not listed.
    pub stated: Vec<StatedView>,
}

fn rfc3339(at: u64) -> String {
    to_rfc3339(i64::try_from(at).unwrap_or(i64::MAX))
}

/// One page of the Hosts that ship here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostsPage {
    pub hosts: Vec<HostView>,
    pub next_page_token: String,
}

/// What the query across a tenant's trails asks, as a caller wrote it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryArgs {
    pub host_id: Option<String>,
    pub space: Option<String>,
    pub zone: Option<String>,
    pub class: Option<String>,
    pub from: Option<u64>,
    pub to: Option<u64>,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

/// What one page of a trail asks, as a caller wrote it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordsArgs {
    pub zone: Option<String>,
    pub from: Option<u64>,
    pub to: Option<u64>,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

fn invalid(why: impl Into<String>) -> Refusal {
    Refusal::new(ErrorClass::Validation, codes::common::INVALID_ARGUMENT, why)
}

pub(crate) fn not_found(why: impl Into<String>) -> Refusal {
    Refusal::new(ErrorClass::NotFound, codes::common::NOT_FOUND, why)
}

/// The tenant a read names: `platform` when it names none, otherwise `platform` or an Account ID,
/// anything else `invalid_argument` before anything is authorized.
fn tenant_of(text: &str) -> Result<Tenant, Refusal> {
    permguard_core::identifier::named_tenant(Some(text)).map_err(Refusal::Api)
}

fn page_size(asked: Option<usize>) -> Result<usize, Refusal> {
    match asked {
        None | Some(0) => Ok(PAGE_DEFAULT),
        Some(size) if size <= PAGE_MOST => Ok(size),
        Some(size) => Err(invalid(format!(
            "a page carries 1 to {PAGE_MOST} items, not {size}"
        ))),
    }
}

fn trail_digest(text: &str) -> Result<&str, Refusal> {
    let hex = text
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid(format!("`{text}` is not a trail's digest")))?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(invalid(format!("`{text}` is not a trail's digest")));
    }
    Ok(text)
}

pub(crate) fn host_id_of(text: &str) -> Result<HostId, Refusal> {
    HostId::parse_hyphenated(text).ok_or_else(|| invalid(format!("`{text}` is not a Host's id")))
}

/// The id of the space a caller names, refused in the words a Host's is.
pub(crate) fn space_id_of(text: &str) -> Result<[u8; 16], Refusal> {
    Uuid::parse(text)
        .map(|id| *id.as_bytes())
        .ok_or_else(|| invalid(format!("`{text}` is not a Host's id")))
}

/// A space's id as a view names it.
fn plane_text(plane_id: [u8; 16]) -> String {
    Uuid::from_bytes(plane_id).to_string()
}

fn time_range(from: Option<u64>, to: Option<u64>) -> Result<(), Refusal> {
    match (from, to) {
        (Some(from), Some(to)) if from > to => Err(invalid("`from` comes after `to`")),
        _ => Ok(()),
    }
}

impl AuditPlane {
    /// Authorizes a read of `tenant`'s records, then whether this Plane answers reads.
    fn read_tenant(&self, actor: &Actor, tenant: &str) -> Result<Tenant, Refusal> {
        // Who calls is known before anything the call names is read.
        self.may_read(actor)?;
        let tenant = tenant_of(tenant)?;
        self.authorize(actor, READ, &Resource::plane_tenant(crate::PLANE, tenant))?;
        self.readable()?;
        Ok(tenant)
    }

    /// Which of a tenant's trails `actor` reads: every trail filed under it when `actor` may also
    /// read `plane/audit` itself, the platform read the Hosts' liveness asks, as the Host's trails
    /// and a Plane's name no tenant; otherwise only the trails whose resource names the tenant.
    /// A caller of type `application` is never given `plane/audit`
    /// ([`permguard_core::authz::TokenGrant::check`] refuses it every resource that names no
    /// tenant): it never reads the administrators' records (D-007).
    fn reach(&self, actor: &Actor) -> Reach {
        if self
            .authorize(actor, READ, &Resource::plane(crate::PLANE))
            .is_ok()
        {
            Reach::Filed
        } else {
            Reach::Named
        }
    }

    /// The trail `digest` of `tenant` that `actor` reaches: not found when it is another
    /// tenant's, one `actor` does not reach, or none.
    fn trail_of(&self, actor: &Actor, tenant: &Tenant, digest: &str) -> Result<Trail, Refusal> {
        let digest = trail_digest(digest)?;
        match self.store().trail(digest).map_err(crate::unavailable)? {
            Some(trail) if &trail.tenant == tenant && self.reach(actor).admits(&trail) => Ok(trail),
            _ => Err(not_found(format!("no trail `{digest}` of the tenant"))),
        }
    }

    /// The tenant's trails, each with its Host, space, class, resource, digest, last sequence and
    /// checkpoint.
    pub fn trails(
        &self,
        actor: &Actor,
        tenant: &str,
        page_size_asked: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<TrailsPage, Refusal> {
        let tenant = self.read_tenant(actor, tenant)?;
        let size = page_size(page_size_asked)?;
        let after = page_token
            .filter(|token| !token.is_empty())
            .map(trail_digest)
            .transpose()?;
        let mut trails = self
            .store()
            .trails(&tenant, self.reach(actor), after, size + 1)
            .map_err(crate::unavailable)?;
        let next = if trails.len() > size {
            trails.truncate(size);
            trails.last().map(Trail::digest).unwrap_or_default()
        } else {
            String::new()
        };
        Ok(TrailsPage {
            trails: trails.iter().map(TrailView::of).collect(),
            next_page_token: next,
        })
    }

    /// One page of the trail `trail` of `tenant`, in order: `zone` keeps the records that name
    /// it, a view that does not verify alone.
    pub fn trail_records(
        &self,
        actor: &Actor,
        tenant: &str,
        trail: &str,
        args: &RecordsArgs,
    ) -> Result<RecordPage, Refusal> {
        let tenant = self.read_tenant(actor, tenant)?;
        let trail = self.trail_of(actor, &tenant, trail)?;
        let limit = page_size(args.limit)?;
        time_range(args.from, args.to)?;
        let mut from_seq = match args.cursor.as_deref().filter(|cursor| !cursor.is_empty()) {
            Some(cursor) => cursor
                .parse::<u64>()
                .map_err(|_| invalid(format!("`{cursor}` is not a cursor of this trail")))?,
            None => trail.first_seq,
        };
        // A record names the zone of its trail's resource: a zone other than the trail's keeps none.
        if args
            .zone
            .as_ref()
            .is_some_and(|zone| trail.zone.as_ref() != Some(zone))
        {
            return Ok(RecordPage {
                records: Vec::new(),
                next_cursor: String::new(),
            });
        }
        let query = Query {
            from: args.from,
            to: args.to,
            ..Query::default()
        };
        let mut records = Vec::new();
        let mut next_cursor = String::new();
        // Records out of the time range are skipped, a batch read at a time, until the page fills.
        while records.len() < limit && from_seq <= trail.last_seq {
            let read = self
                .store()
                .records(&trail.digest(), from_seq, PAGE_MOST)
                .map_err(crate::unavailable)?;
            let Some(last) = read.last().map(|record| record.seq) else {
                break;
            };
            for record in read {
                if records.len() == limit {
                    next_cursor = record.seq.to_string();
                    break;
                }
                if query.admits_time(record.at) {
                    records.push(RecordView::of(&trail, &record));
                }
            }
            if !next_cursor.is_empty() {
                break;
            }
            from_seq = last + 1;
        }
        if next_cursor.is_empty() && records.len() == limit && from_seq <= trail.last_seq {
            next_cursor = from_seq.to_string();
        }
        Ok(RecordPage {
            records,
            next_cursor,
        })
    }

    /// The whole trail `trail` of `tenant` with its checkpoints, which verifies on its own.
    pub fn export(&self, actor: &Actor, tenant: &str, trail: &str) -> Result<TrailExport, Refusal> {
        let tenant = self.read_tenant(actor, tenant)?;
        let trail = self.trail_of(actor, &tenant, trail)?;
        self.export_of(&trail)
    }

    /// `trail` whole, with its checkpoints.
    pub(crate) fn export_of(&self, trail: &Trail) -> Result<TrailExport, Refusal> {
        let digest = trail.digest();
        let records = self
            .store()
            .records(&digest, trail.first_seq, usize::MAX)
            .map_err(crate::unavailable)?;
        let seals = self.store().seals(&digest).map_err(crate::unavailable)?;
        Ok(TrailExport {
            trail: TrailView::of(trail),
            records: records
                .iter()
                .map(|record| RecordView::of(trail, record))
                .collect(),
            checkpoints: seals
                .iter()
                .map(|seal| CheckpointView {
                    envelope: seal.encoded(),
                })
                .collect(),
        })
    }

    /// The records of every trail of `tenant` that match, by time, then trail and sequence.
    pub fn query(
        &self,
        actor: &Actor,
        tenant: &str,
        args: &QueryArgs,
    ) -> Result<RecordPage, Refusal> {
        let tenant = self.read_tenant(actor, tenant)?;
        let limit = page_size(args.limit)?;
        time_range(args.from, args.to)?;
        let class = match args.class.as_deref() {
            Some(class) if crate::trail::CLASSES.contains(&class) => Some(class.to_owned()),
            Some(class) => return Err(invalid(format!("`{class}` is not a class of trail"))),
            None => None,
        };
        let query = Query {
            host_id: args.host_id.as_deref().map(host_id_of).transpose()?,
            plane_id: args.space.as_deref().map(space_id_of).transpose()?,
            zone: args.zone.clone(),
            class,
            from: args.from,
            to: args.to,
        };
        let after = args
            .cursor
            .as_deref()
            .filter(|cursor| !cursor.is_empty())
            .map(|cursor| {
                let mut parts = cursor.splitn(3, '/');
                let (Some(at), Some(trail), Some(seq)) = (parts.next(), parts.next(), parts.next())
                else {
                    return Err(invalid(format!("`{cursor}` is not a cursor of this query")));
                };
                Ok(Position {
                    at: at.parse().map_err(|_| {
                        invalid(format!("`{cursor}` is not a cursor of this query"))
                    })?,
                    trail: trail_digest(trail)?.to_owned(),
                    seq: seq.parse().map_err(|_| {
                        invalid(format!("`{cursor}` is not a cursor of this query"))
                    })?,
                })
            })
            .transpose()?;
        let mut found = self
            .store()
            .query(
                &tenant,
                self.reach(actor),
                &query,
                after.as_ref(),
                limit + 1,
            )
            .map_err(crate::unavailable)?;
        let next_cursor = if found.len() > limit {
            found.truncate(limit);
            found
                .last()
                .map(|(trail, record)| format!("{}/{}/{}", record.at, trail.digest(), record.seq))
                .unwrap_or_default()
        } else {
            String::new()
        };
        Ok(RecordPage {
            records: found
                .iter()
                .map(|(trail, record)| RecordView::of(trail, record))
                .collect(),
            next_cursor,
        })
    }

    /// The Host `host_id` as the reads of Hosts show it.
    fn host_view(
        &self,
        host_id: &HostId,
        last_contact: u64,
        now: u64,
    ) -> Result<HostView, Refusal> {
        let trails = self
            .store()
            .host_trails(host_id)
            .map_err(crate::unavailable)?;
        let stated = self.store().stated(host_id).map_err(crate::unavailable)?;
        let evidence = self.evidence(host_id)?;
        Ok(HostView {
            host_id: host_id.hyphenated(),
            state: liveness(self.settings(), last_contact, now).to_owned(),
            last_contact: to_rfc3339(i64::try_from(last_contact).unwrap_or(i64::MAX)),
            trails: trails.iter().map(TrailView::of).collect(),
            gaps: evidence.gaps.into_iter().map(|(_, gap)| gap).collect(),
            forks: evidence.forks.into_iter().map(|(_, fork)| fork).collect(),
            behind: self.behind(host_id, &trails, stated.as_ref())?,
            audit_rollback: Self::rolled_back(host_id, stated.as_ref()),
            stated: spaces_stated(stated.as_ref())
                .into_iter()
                .map(|(plane_id, at)| StatedView {
                    plane_id: plane_id.map(plane_text),
                    stated_at: rfc3339(at),
                })
                .collect(),
        })
    }

    /// The gaps and the forks the quarantine keeps of `host_id`, each in the trail of the space
    /// that shipped it. One whose entry names no space, kept before entries did, is of a trail no
    /// list shows, so whoever judges a space by it counts it.
    fn evidence(&self, host_id: &HostId) -> Result<Evidence, Refusal> {
        let digest_of = |space: Option<[u8; 16]>, name: String| {
            TrailKey {
                host_id: *host_id,
                plane_id: space.filter(|space| space != PlaneId::HOST.as_bytes()),
                name,
            }
            .digest()
        };
        let mut evidence = Evidence::default();
        for entry in self
            .store()
            .quarantined(host_id)
            .map_err(crate::unavailable)?
        {
            match entry.reason {
                Reason::Fork {
                    trail,
                    space,
                    at_seq,
                    record: _,
                } => {
                    let fork = ForkView {
                        trail: digest_of(space, trail),
                        at_seq,
                        batch: entry.digest.clone(),
                    };
                    evidence.forks.push((space, fork));
                }
                Reason::Gap {
                    trail,
                    space,
                    from_seq,
                    to_seq,
                    to_record,
                    through,
                } => {
                    let (through_seq, through_record) = through.unzip();
                    let gap = GapView {
                        trail: digest_of(space, trail),
                        from_seq,
                        to_seq,
                        to_record,
                        through_seq,
                        through_record,
                    };
                    evidence.gaps.push((space, gap));
                }
                Reason::Unverified { .. } => {}
            }
        }
        // Each store lists its quarantine in an order of its own: the answer has one.
        evidence.gaps.sort_by(|(_, a), (_, b)| {
            let order = |gap: &GapView| {
                let records = (gap.to_record.clone(), gap.through_record.clone());
                (gap.trail.clone(), gap.from_seq, gap.to_seq, records)
            };
            order(a).cmp(&order(b))
        });
        evidence.forks.sort_by(|(_, a), (_, b)| {
            (&a.trail, a.at_seq, &a.batch).cmp(&(&b.trail, b.at_seq, &b.batch))
        });
        Ok(evidence)
    }

    /// What this Audit Plane shows missing of the trails of `host_id`'s space `space`, `trails`
    /// being what is kept of the Host: the [`HostView`]'s own, of that space alone, with each gap
    /// and fork that may be of it.
    pub(crate) fn completeness(
        &self,
        host_id: &HostId,
        space: &[u8; 16],
        trails: &[Trail],
    ) -> Result<Completeness, Refusal> {
        let stated = self.store().stated(host_id).map_err(crate::unavailable)?;
        let named = Some(plane_text(*space));
        let evidence = self.evidence(host_id)?;
        let mut behind = self.behind(host_id, trails, stated.as_ref())?;
        behind.retain(|behind| behind.plane_id == named);
        let mut audit_rollback = Self::rolled_back(host_id, stated.as_ref());
        audit_rollback.retain(|rolled| rolled.plane_id == named);
        Ok(Completeness {
            gaps: that_may_be_of(evidence.gaps, space),
            forks: that_may_be_of(evidence.forks, space),
            behind,
            audit_rollback,
            stated_at: spaces_stated(stated.as_ref())
                .get(&Some(*space))
                .map(|at| rfc3339(*at)),
        })
    }

    /// The trails `host_id` reported in `stated` this Audit Plane keeping less of than it
    /// acknowledged.
    fn rolled_back(host_id: &HostId, stated: Option<&Stated>) -> Vec<RollbackView> {
        let Some(stated) = stated else {
            return Vec::new();
        };
        stated
            .audit_rollback
            .iter()
            .map(|rolled| {
                let key = TrailKey {
                    host_id: *host_id,
                    plane_id: rolled.plane_id,
                    name: rolled.trail.clone(),
                };
                RollbackView {
                    trail: key.digest(),
                    plane_id: rolled.plane_id.map(plane_text),
                    class: key.class().to_owned(),
                    resource: key.resource().to_owned(),
                    acknowledged: rolled.acknowledged,
                    kept: rolled.kept,
                    stated_at: rfc3339(rolled.at.unwrap_or(stated.at)),
                }
            })
            .collect()
    }

    /// The trails of `host_id` that `stated` states beyond `trails`, what this Audit Plane keeps of
    /// it: a last record past the last kept or another than the one kept at its sequence, a last
    /// checkpoint not the last kept, or one the Host could not read.
    fn behind(
        &self,
        host_id: &HostId,
        trails: &[Trail],
        stated: Option<&Stated>,
    ) -> Result<Vec<BehindView>, Refusal> {
        let Some(stated) = stated else {
            return Ok(Vec::new());
        };
        let mut behind = Vec::new();
        for head in &stated.heads {
            let key = TrailKey {
                host_id: *host_id,
                plane_id: head.plane_id,
                name: head.trail.clone(),
            };
            let digest = key.digest();
            let kept = trails.iter().find(|trail| trail.digest() == digest);
            let kept_last_seq = kept.map(|trail| trail.last_seq);
            if !head.unreadable && self.holds(head, kept).map_err(crate::unavailable)? {
                continue;
            }
            behind.push(BehindView {
                trail: digest,
                plane_id: head.plane_id.map(plane_text),
                class: key.class().to_owned(),
                resource: key.resource().to_owned(),
                host_last_seq: head.last_seq,
                host_last_record: head.last_record.clone(),
                host_checkpoint: head.checkpoint.clone(),
                kept_last_seq,
                stated_at: rfc3339(head.at.unwrap_or(stated.at)),
                unreadable: head.unreadable,
            });
        }
        Ok(behind)
    }

    /// Whether `kept`, what this Audit Plane keeps of the trail `head` states, holds its last record
    /// and ends with its last checkpoint. A record stated without its digest is told by its position alone.
    fn holds(&self, head: &StatedHead, kept: Option<&Trail>) -> Result<bool, StoreError> {
        let Some(kept) = kept else {
            return Ok(head.last_seq.is_none() && head.checkpoint.is_none());
        };
        if let Some(last_seq) = head.last_seq {
            let held = match &head.last_record {
                None => last_seq <= kept.last_seq,
                Some(stated) if last_seq == kept.last_seq => *stated == kept.last_record,
                Some(stated) => self
                    .store()
                    .record(&kept.digest(), last_seq)?
                    .is_some_and(|record| record.digest == *stated),
            };
            if !held {
                return Ok(false);
            }
        }
        Ok(head.checkpoint.is_none() || head.checkpoint == kept.last_seal)
    }

    /// Each Host that ships here: its trails, last contact, state, gaps and forks; a platform read.
    pub fn hosts(
        &self,
        actor: &Actor,
        page_size_asked: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<HostsPage, Refusal> {
        self.may_read(actor)?;
        let size = page_size(page_size_asked)?;
        let after = page_token
            .filter(|token| !token.is_empty())
            .map(host_id_of)
            .transpose()?;
        self.authorize(actor, READ, &Resource::plane(crate::PLANE))?;
        self.readable()?;
        let mut contacts = self
            .store()
            .contacts(after.as_ref(), size + 1)
            .map_err(crate::unavailable)?;
        let next = if contacts.len() > size {
            contacts.truncate(size);
            contacts
                .last()
                .map(|(host_id, _)| host_id.hyphenated())
                .unwrap_or_default()
        } else {
            String::new()
        };
        let now = self.now();
        let hosts = contacts
            .iter()
            .map(|(host_id, at)| self.host_view(host_id, *at, now))
            .collect::<Result<_, _>>()?;
        Ok(HostsPage {
            hosts,
            next_page_token: next,
        })
    }

    /// One Host that ships here.
    pub fn host(&self, actor: &Actor, host_id: &str) -> Result<HostView, Refusal> {
        self.may_read(actor)?;
        let host_id = host_id_of(host_id)?;
        self.authorize(actor, READ, &Resource::plane(crate::PLANE))?;
        self.readable()?;
        let found = self
            .store()
            .contact_of(&host_id)
            .map_err(crate::unavailable)?;
        match found {
            Some(at) => self.host_view(&host_id, at, self.now()),
            None => Err(not_found(format!(
                "no Host {} ships here",
                host_id.hyphenated()
            ))),
        }
    }
}
