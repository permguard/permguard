// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `policy.mirror` task's messages (WP-7.12): how a member pulls over the Host task transport.
//!
//! A task message names the read and the ledger, and carries that read's own NOTP body; the answer
//! is that read's NOTP answer, unchanged. The Host authorized the task session for its resource,
//! and the Control Plane checks the ledger is under it before anything is read: the same reads, the
//! same transfer sessions and the same refusals as the public surfaces.
//!
//! ```text
//! MirrorRequest = {1 operation, 2 zone, 3 ledger, 4 body}
//!   1 get_ref         body GetRefRequest {1 ref}            answer GetRefResponse
//!   2 negotiate_pull  body NegotiatePullRequest             answer NegotiatePullResponse
//!   3 fetch_objects   body FetchObjectsRequest              answer FetchObjectsResponse
//!   4 key_ring        body empty                            answer the JWKS document
//!   5 list_ledgers    zone and ledger empty; body empty, or answer ListLedgersAnswer (WP-7.2a)
//!                     ListLedgersRequest (BUG-0192)
//!
//! ListLedgersRequest = {1 held: [{1 zone_id, 2 ledger_id}], ? 2 after: {1 zone_id, 2 ledger_id},
//!                       ? 3 round: Round}
//! Round              = {1 data_plane, 2 plane_id, ? 3 expire_after,
//!                       4 fences: [{1 tenant, 2 generation, 3 cleaned}]}
//! ListLedgersAnswer  = {1 ledgers: [{1 zone_id, 2 zone_name, 3 ledger_id, 4 ledger_name,
//!                       5 tenant}], 2 complete, ? 3 deleted: [{1 zone_id, 2 ledger_id}],
//!                       ? 4 fences: [{1 tenant, 2 state, 3 generation}]}
//! ```
//!
//! A round's first listing carries what its replica reports (`req1-iam-community.md`, Tenants):
//! the Data Plane it is a replica of and its space, the `dataPlane.mirrors.expire_after` it runs
//! with in seconds, and for each tenant whose fence it holds the generation and, under
//! `deleting`, whether it cleaned the tenant up; its answer carries the fence of every tenant the
//! session reaches that was ever fenced, its state and its generation. Each ledger names its
//! zone's tenant.
//!
//! A listing is answered in pages (BUG-0446, BUG-0448): each holds at most
//! [`MAX_LISTED_LEDGERS`] ledgers and what one task answer carries, and `complete` false says more
//! follow. The member asks the next page with `after`, the ids of the last ledger it was given; a
//! coordinator that predates paging refuses `after`, and its listing stays the first page.
//!
//! A listing asked with a [`ListLedgersRequest`] names the ledgers the member mirrors under the
//! task, and its answer carries `deleted`: those among them the coordinator deleted, from their
//! tombstones (BUG-0192). Asked with an empty body, as a member that predates it asks, the answer
//! carries no `deleted`, so that member's closed decoder reads it; a coordinator that predates it
//! refuses a body, and the member asks again without one.

use permguard_core::fence::FenceState;
use permguard_core::identifier::{LedgerId, Tenant, ZoneId};
use permguard_objects::cbor::{self, Value};

use crate::codec::*;

/// The read a `policy.mirror` message asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorOperation {
    GetRef,
    NegotiatePull,
    FetchObjects,
    KeyRing,
    /// The ledgers under the session's resource (WP-7.2a): what a member's selectors resolve
    /// against, and what a complete listing proves absent.
    ListLedgers,
}

impl MirrorOperation {
    fn label(self) -> u64 {
        match self {
            Self::GetRef => 1,
            Self::NegotiatePull => 2,
            Self::FetchObjects => 3,
            Self::KeyRing => 4,
            Self::ListLedgers => 5,
        }
    }

    fn from_label(label: u64) -> Result<Self> {
        match label {
            1 => Ok(Self::GetRef),
            2 => Ok(Self::NegotiatePull),
            3 => Ok(Self::FetchObjects),
            4 => Ok(Self::KeyRing),
            5 => Ok(Self::ListLedgers),
            _ => Err(WireError::Schema("a mirror operation is 1 to 5")),
        }
    }
}

/// One `policy.mirror` task message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorRequest {
    pub operation: MirrorOperation,
    /// The zone id.
    pub zone: String,
    /// The ledger id.
    pub ledger: String,
    /// The operation's own NOTP message; empty for the key ring.
    pub body: Vec<u8>,
}

impl MirrorRequest {
    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(cbor::encode(&map(vec![
            (1, uint_value(self.operation.label())?),
            (2, Value::Text(self.zone.clone())),
            (3, Value::Text(self.ledger.clone())),
            (4, Value::Bytes(self.body.clone())),
        ]))?)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let value = cbor::decode_canonical(input)?;
        let pairs = closed(&value, &[1, 2, 3, 4])?;
        let request = Self {
            operation: MirrorOperation::from_label(uint(need(pairs, 1)?)?)?,
            zone: text(need(pairs, 2)?)?,
            ledger: text(need(pairs, 3)?)?,
            body: bytes(need(pairs, 4)?)?,
        };
        if request.operation == MirrorOperation::KeyRing && !request.body.is_empty() {
            return Err(WireError::Schema(
                "the key ring is asked with an empty body",
            ));
        }
        if request.operation == MirrorOperation::ListLedgers {
            if !(request.zone.is_empty() && request.ledger.is_empty()) {
                return Err(WireError::Schema(
                    "the ledgers are listed with an empty zone and ledger",
                ));
            }
            if !request.body.is_empty() {
                ListLedgersRequest::decode(&request.body)?;
            }
        }
        Ok(request)
    }
}

/// The most ledgers one listing names: beyond it the listing says it is not complete.
pub const MAX_LISTED_LEDGERS: usize = 4096;

/// One ledger by its ids alone: what a member mirrors, and what a coordinator deleted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LedgerIds {
    pub zone_id: ZoneId,
    pub ledger_id: LedgerId,
}

fn zone_id(value: &Value) -> Result<ZoneId> {
    ZoneId::parse(&text(value)?).ok_or(WireError::Schema(
        "a zone's id is a UUID in lower case, with hyphens",
    ))
}

fn ledger_id(value: &Value) -> Result<LedgerId> {
    LedgerId::parse(&text(value)?).ok_or(WireError::Schema(
        "a ledger's id is a UUID in lower case, with hyphens",
    ))
}

fn ids_value(ids: &[LedgerIds]) -> Value {
    Value::Array(
        ids.iter()
            .map(|ids| {
                map(vec![
                    (1, Value::Text(ids.zone_id.to_string())),
                    (2, Value::Text(ids.ledger_id.to_string())),
                ])
            })
            .collect(),
    )
}

fn ids_of(value: &Value) -> Result<Vec<LedgerIds>> {
    let Value::Array(items) = value else {
        return Err(WireError::Schema("the ledger ids are an array"));
    };
    if items.len() > MAX_LISTED_LEDGERS {
        return Err(WireError::Schema("a listing names at most 4096 ledgers"));
    }
    let ids = items
        .iter()
        .map(|item| {
            let pairs = closed(item, &[1, 2])?;
            Ok(LedgerIds {
                zone_id: zone_id(need(pairs, 1)?)?,
                ledger_id: ledger_id(need(pairs, 2)?)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(WireError::Schema(
            "the ledger ids are sorted by zone and ledger id, each once",
        ));
    }
    Ok(ids)
}

/// The most tenants one round acknowledges, and one listing fences.
pub const MAX_FENCES: usize = 4096;

/// What a replica reports in the first listing of its mirror round: who it is, the bound its
/// mirrors expire after, and the fences it holds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Round {
    /// The Data Plane's identifier.
    pub data_plane: String,
    /// The replica's space on its Host.
    pub plane_id: String,
    /// `dataPlane.mirrors.expire_after`, in seconds; absent when it runs with none.
    pub expire_after: Option<u64>,
    /// Per tenant, sorted, each once: the generation of the fence it holds, and whether, under
    /// `deleting`, it removed every mirror and directory of the tenant.
    pub fences: Vec<Acknowledged>,
}

/// A replica's acknowledgement of a tenant's fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acknowledged {
    pub tenant: Tenant,
    pub generation: u64,
    pub cleaned: bool,
}

/// A tenant's fence as a listing carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirroredFence {
    pub tenant: Tenant,
    pub state: FenceState,
    pub generation: u64,
}

fn tenant(value: &Value) -> Result<Tenant> {
    Tenant::parse(&text(value)?).ok_or(WireError::Schema(
        "a tenant is `platform` or an Account ID, exactly 16 decimal digits, the first not `0`",
    ))
}

fn bounded<T>(
    value: &Value,
    what: &'static str,
    read: impl Fn(&Value) -> Result<T>,
) -> Result<Vec<T>> {
    let Value::Array(items) = value else {
        return Err(WireError::Schema(what));
    };
    if items.len() > MAX_FENCES {
        return Err(WireError::Schema("at most 4096 fences"));
    }
    items.iter().map(read).collect()
}

impl Round {
    fn value(&self) -> Result<Value> {
        let fences = self
            .fences
            .iter()
            .map(|fence| {
                Ok(map(vec![
                    (1, Value::Text(fence.tenant.to_string())),
                    (2, uint_value(fence.generation)?),
                    (3, Value::Bool(fence.cleaned)),
                ]))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut pairs = vec![
            (1, Value::Text(self.data_plane.clone())),
            (2, Value::Text(self.plane_id.clone())),
        ];
        if let Some(expire_after) = self.expire_after {
            pairs.push((3, uint_value(expire_after)?));
        }
        pairs.push((4, Value::Array(fences)));
        Ok(map(pairs))
    }

    fn read(value: &Value) -> Result<Self> {
        let pairs = closed(value, &[1, 2, 3, 4])?;
        let fences = bounded(need(pairs, 4)?, "a round's fences are an array", |item| {
            let pairs = closed(item, &[1, 2, 3])?;
            let Value::Bool(cleaned) = need(pairs, 3)? else {
                return Err(WireError::Schema("`cleaned` is a boolean"));
            };
            Ok(Acknowledged {
                tenant: tenant(need(pairs, 1)?)?,
                generation: uint(need(pairs, 2)?)?,
                cleaned: *cleaned,
            })
        })?;
        if fences
            .windows(2)
            .any(|pair| pair[0].tenant >= pair[1].tenant)
        {
            return Err(WireError::Schema(
                "a round's fences are sorted by tenant, each once",
            ));
        }
        Ok(Self {
            data_plane: text(need(pairs, 1)?)?,
            plane_id: text(need(pairs, 2)?)?,
            expire_after: field(pairs, 3).map(uint).transpose()?,
            fences,
        })
    }
}

/// The body of a `list_ledgers` that asks which of the ledgers the member mirrors were deleted
/// (BUG-0192): their ids, sorted, each once, at most [`MAX_LISTED_LEDGERS`]; and, for a page past
/// the first, the ids of the last ledger the previous page named (BUG-0446, BUG-0448). The first
/// page of a round carries the replica's [`Round`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListLedgersRequest {
    pub held: Vec<LedgerIds>,
    pub after: Option<LedgerIds>,
    pub round: Option<Round>,
}

impl ListLedgersRequest {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut pairs = vec![(1, ids_value(&self.held))];
        // Absent from a first page, so a coordinator that predates paging reads it.
        if let Some(after) = &self.after {
            pairs.push((
                2,
                map(vec![
                    (1, Value::Text(after.zone_id.to_string())),
                    (2, Value::Text(after.ledger_id.to_string())),
                ]),
            ));
        }
        if let Some(round) = &self.round {
            pairs.push((3, round.value()?));
        }
        Ok(cbor::encode(&map(pairs))?)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let value = cbor::decode_canonical(input)?;
        let pairs = closed(&value, &[1, 2, 3])?;
        let after = field(pairs, 2)
            .map(|after| {
                let pairs = closed(after, &[1, 2])?;
                Ok::<_, WireError>(LedgerIds {
                    zone_id: zone_id(need(pairs, 1)?)?,
                    ledger_id: ledger_id(need(pairs, 2)?)?,
                })
            })
            .transpose()?;
        Ok(Self {
            held: ids_of(need(pairs, 1)?)?,
            after,
            round: field(pairs, 3).map(Round::read).transpose()?,
        })
    }
}

/// One ledger a listing names, by its ids and its current names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedLedger {
    pub zone_id: ZoneId,
    pub zone_name: String,
    pub ledger_id: LedgerId,
    pub ledger_name: String,
    /// The tenant of the ledger's zone.
    pub tenant: Tenant,
}

/// The answer to `list_ledgers` (WP-7.2a): every ledger under the session's resource, sorted by
/// `(zone_id, ledger_id)`, and whether that is all of them. An incomplete listing proves nothing
/// absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListLedgersAnswer {
    pub ledgers: Vec<ListedLedger>,
    pub complete: bool,
    /// The ledgers the request named that the coordinator deleted, when the request named any:
    /// absent from an answer to an empty body (BUG-0192).
    pub deleted: Option<Vec<LedgerIds>>,
    /// The fence of every tenant the session reaches that was ever fenced, sorted by tenant, when
    /// the request carried a round.
    pub fences: Option<Vec<MirroredFence>>,
}

impl ListLedgersAnswer {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let ledgers = self
            .ledgers
            .iter()
            .map(|ledger| {
                map(vec![
                    (1, Value::Text(ledger.zone_id.to_string())),
                    (2, Value::Text(ledger.zone_name.clone())),
                    (3, Value::Text(ledger.ledger_id.to_string())),
                    (4, Value::Text(ledger.ledger_name.clone())),
                    (5, Value::Text(ledger.tenant.to_string())),
                ])
            })
            .collect();
        let mut pairs = vec![(1, Value::Array(ledgers)), (2, Value::Bool(self.complete))];
        if let Some(deleted) = &self.deleted {
            pairs.push((3, ids_value(deleted)));
        }
        if let Some(fences) = &self.fences {
            let fences = fences
                .iter()
                .map(|fence| {
                    Ok(map(vec![
                        (1, Value::Text(fence.tenant.to_string())),
                        (2, Value::Text(fence.state.as_str().to_owned())),
                        (3, uint_value(fence.generation)?),
                    ]))
                })
                .collect::<Result<Vec<_>>>()?;
            pairs.push((4, Value::Array(fences)));
        }
        Ok(cbor::encode(&map(pairs))?)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let value = cbor::decode_canonical(input)?;
        let pairs = closed(&value, &[1, 2, 3, 4])?;
        let Value::Array(items) = need(pairs, 1)? else {
            return Err(WireError::Schema("the ledgers are an array"));
        };
        if items.len() > MAX_LISTED_LEDGERS {
            return Err(WireError::Schema("a listing names at most 4096 ledgers"));
        }
        let ledgers = items
            .iter()
            .map(|item| {
                let pairs = closed(item, &[1, 2, 3, 4, 5])?;
                Ok(ListedLedger {
                    zone_id: zone_id(need(pairs, 1)?)?,
                    zone_name: text(need(pairs, 2)?)?,
                    ledger_id: ledger_id(need(pairs, 3)?)?,
                    ledger_name: text(need(pairs, 4)?)?,
                    tenant: tenant(need(pairs, 5)?)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if ledgers.windows(2).any(|pair| {
            (pair[0].zone_id, pair[0].ledger_id) >= (pair[1].zone_id, pair[1].ledger_id)
        }) {
            return Err(WireError::Schema(
                "the ledgers are sorted by zone and ledger id, each once",
            ));
        }
        let Value::Bool(complete) = need(pairs, 2)? else {
            return Err(WireError::Schema("`complete` is a boolean"));
        };
        let deleted = field(pairs, 3).map(ids_of).transpose()?;
        let fences = field(pairs, 4)
            .map(|fences| {
                let fences = bounded(fences, "a listing's fences are an array", |item| {
                    let pairs = closed(item, &[1, 2, 3])?;
                    Ok(MirroredFence {
                        tenant: tenant(need(pairs, 1)?)?,
                        state: FenceState::parse(&text(need(pairs, 2)?)?).ok_or(
                            WireError::Schema("a fence is `open`, `suspended` or `deleting`"),
                        )?,
                        generation: uint(need(pairs, 3)?)?,
                    })
                })?;
                if fences
                    .windows(2)
                    .any(|pair| pair[0].tenant >= pair[1].tenant)
                {
                    return Err(WireError::Schema(
                        "a listing's fences are sorted by tenant, each once",
                    ));
                }
                Ok(fences)
            })
            .transpose()?;
        Ok(Self {
            ledgers,
            complete: *complete,
            deleted,
            fences,
        })
    }
}
