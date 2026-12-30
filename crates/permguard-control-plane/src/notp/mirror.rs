// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `policy.mirror` task handler (WP-7.12): a member pulls over the Host task transport through
//! the same NOTP read facade the public surfaces call.
//!
//! The Host authorized the task session: its membership is active, its task names the resource
//! and the session's lease the resource it reads under. Here the ledger a message names is
//! resolved and must lie under that resource before anything is read. The member's transfer
//! sessions are bound to its membership, so one member cannot name another's transfer.
//!
//! The listing is where a round meets the tenants' fences (`req1-iam-community.md`, Tenants): it
//! is always served, records the member's replica a participant of every tenant the session
//! reaches with what it acknowledged, and carries those tenants' fences. A read of a ledger of a
//! tenant whose fence does not serve it is refused `tenant_fenced`.

use std::sync::Arc;

use std::collections::BTreeSet;

use permguard_core::authz::{Resource, Selector};
use permguard_core::fence::FencedCall;
use permguard_core::identifier::{LedgerId, Tenant, ZoneId};
use permguard_core::{ApiError, codes};
use permguard_host::membership::task::{TaskContext, TaskHandler};
use permguard_host::session::Refusal;
use permguard_notp::{
    FetchObjectsRequest, GetRefRequest, LedgerIds, ListLedgersAnswer, ListLedgersRequest,
    ListedLedger, MAX_LISTED_LEDGERS, MirrorOperation, MirrorRequest, NegotiatePullRequest,
};

use super::NotpFacade;

/// The contract version this handler speaks.
pub const VERSION: u64 = 1;

/// Serves `policy.mirror` reads from the facade.
pub struct Mirror {
    pub facade: Arc<NotpFacade>,
}

fn refused(error: ApiError) -> Refusal {
    Refusal {
        code: error.code(),
        reason: error.to_string(),
    }
}

fn rejected(reason: impl Into<String>) -> Refusal {
    Refusal {
        code: codes::notp::BODY_REJECTED,
        reason: reason.into(),
    }
}

impl TaskHandler for Mirror {
    fn handle(&self, context: &TaskContext, body: &[u8]) -> Result<Vec<u8>, Refusal> {
        let request = MirrorRequest::decode(body)
            .map_err(|error| rejected(format!("not a policy.mirror message: {error}")))?;
        // The ledger is under the resource the session reads, named by its ids, before the
        // catalog is asked anything: a member reads what its task names, and learns nothing of
        // what lies beside it.
        let session = Resource::parse(&context.resource)
            .map_err(|error| rejected(format!("the session's resource: {error}")))?;
        // What the session reads: below its resource only where the task's signed selector reaches
        // below it (WP-7.2a); an exact selector reads exactly its own resource.
        let reading = if context.selector.covers_descendants() {
            Selector::under(session.clone())
        } else {
            Selector::exactly(session.clone())
        };
        // The listing (WP-7.2a): every ledger the session reads, by id, and nothing beside it, a
        // page at a time (BUG-0446, BUG-0448).
        if request.operation == MirrorOperation::ListLedgers {
            let asked = if request.body.is_empty() {
                None
            } else {
                Some(
                    ListLedgersRequest::decode(&request.body)
                        .map_err(|error| rejected(format!("a listing: {error}")))?,
                )
            };
            let (held, after) = match &asked {
                Some(asked) => (Some(asked.held.as_slice()), asked.after.as_ref()),
                None => (None, None),
            };
            let round = asked.as_ref().and_then(|asked| asked.round.as_ref());
            return self
                .listed(&session, &reading, held, after, answer_bound(context))
                .and_then(|mut answer| {
                    if let Some(round) = round {
                        answer.fences = Some(self.round(context, &session, round, &answer)?);
                    }
                    Ok(answer)
                })
                .and_then(|answer| {
                    answer.encode().map_err(|error| Refusal {
                        code: codes::notp::NOTP_FAILED,
                        reason: format!("encoding the listing: {error}"),
                    })
                });
        }
        let forbidden = || Refusal {
            code: codes::common::FORBIDDEN,
            reason: format!(
                "the ledger {}/{} is not under the session's resource {}",
                request.zone, request.ledger, context.resource
            ),
        };
        // The zone's tenant names the ledger's resource, the one the session names when it
        // names one: a zone this Control Plane does not hold in it is out of the session's reach,
        // as any ledger outside it.
        let Some(zone_id) = ZoneId::parse(&request.zone) else {
            return Err(forbidden());
        };
        let zone = permguard_core::catalog::Selector::Id(zone_id);
        let held = match session.tenant() {
            Some(tenant) => self.facade.catalog.get_zone(tenant, &zone),
            // A session over the whole Plane reaches the tenants its resource covers.
            None => crate::catalog::gate::zone_in_its_tenant(
                self.facade.catalog.as_ref(),
                &zone,
                &|tenant| reading.contains(&Resource::plane_tenant(crate::PLANE, tenant)),
            ),
        };
        let Ok(held) = held else {
            return Err(forbidden());
        };
        // The ledger by the text asked: a name is refused below, once it resolved to an id.
        if !reading.contains(&Resource::Ledger {
            plane: crate::PLANE.to_owned(),
            tenant: held.tenant,
            zone_id: request.zone.clone(),
            ledger_id: request.ledger.clone(),
        }) {
            return Err(forbidden());
        }
        // A member is a workload: a fence other than `open` serves it no read of the tenant.
        if request.operation != MirrorOperation::KeyRing
            && let Err(refusal) = self.facade.fences.check(
                held.tenant,
                FencedCall::Read {
                    administration: false,
                },
            )
        {
            return Err(fenced(refusal));
        }
        let (zone, ledger) = self
            .facade
            .ledger_ids(held.tenant, &request.zone, &request.ledger)
            .map_err(refused)?;
        if (zone, Some(ledger)) != (zone_id, LedgerId::parse(&request.ledger)) {
            // A name that resolves to an id: the message names ledgers by id only.
            return Err(forbidden());
        }
        let (zone, ledger) = (request.zone.as_str(), request.ledger.as_str());
        let caller = format!(
            "membership:{}",
            permguard_core::encoding::hex(&context.membership_id)
        );
        let encoded = |result: Result<Vec<u8>, permguard_notp::WireError>| {
            result.map_err(|error| Refusal {
                code: codes::notp::NOTP_FAILED,
                reason: format!("encoding the answer: {error}"),
            })
        };
        match request.operation {
            MirrorOperation::GetRef => {
                let asked = GetRefRequest::decode(&request.body)
                    .map_err(|error| rejected(format!("a ref read: {error}")))?;
                encoded(
                    self.facade
                        .get_ref_as(&caller, held.tenant, zone, ledger, &asked.r#ref)
                        .map_err(refused)?
                        .encode(),
                )
            }
            MirrorOperation::NegotiatePull => {
                let asked = NegotiatePullRequest::decode(&request.body)
                    .map_err(|error| rejected(format!("a pull negotiation: {error}")))?;
                encoded(
                    self.facade
                        .negotiate_pull_as(&caller, held.tenant, zone, ledger, &asked)
                        .map_err(refused)?
                        .encode(),
                )
            }
            // The objects that fit one task answer; the member asks the rest again (BUG-0443).
            MirrorOperation::FetchObjects => {
                let asked = FetchObjectsRequest::decode(&request.body)
                    .map_err(|error| rejected(format!("a fetch: {error}")))?;
                encoded(
                    self.facade
                        .fetch_as(
                            &caller,
                            held.tenant,
                            zone,
                            ledger,
                            &asked,
                            Some(answer_bound(context)),
                        )
                        .map_err(refused)?
                        .encode(),
                )
            }
            MirrorOperation::KeyRing => self.facade.keyring().map_err(refused),
            // Answered above, before any ledger is resolved.
            MirrorOperation::ListLedgers => Err(rejected("a listing names no ledger")),
        }
    }
}

/// The refusal a task answers for a fence that does not serve the read.
fn fenced(refusal: permguard_core::Refusal) -> Refusal {
    match refusal {
        permguard_core::Refusal::Denied(denial) => Refusal {
            code: denial.code(),
            reason: denial.message().to_owned(),
        },
        permguard_core::Refusal::Api(error) | permguard_core::Refusal::Conflict { error, .. } => {
            refused(error)
        }
    }
}

/// The tenant the session's resource names, when it names one, and whether the resource is the
/// whole Plane, which reaches every tenant.
fn session_tenant(session: &Resource) -> (Option<Tenant>, bool) {
    (session.tenant(), matches!(session, Resource::Plane { .. }))
}

impl Mirror {
    /// One round of the member's replica: recorded a participant of every tenant the session
    /// reaches, a zone of it listed, the tenant its resource names, or, for a session over the
    /// whole Plane, every tenant ever fenced here; its acknowledgements and its `expire_after`
    /// kept; and the fences of those tenants answered.
    fn round(
        &self,
        context: &TaskContext,
        session: &Resource,
        round: &permguard_notp::Round,
        listed: &ListLedgersAnswer,
    ) -> Result<Vec<permguard_notp::MirroredFence>, Refusal> {
        let (named, whole) = session_tenant(session);
        let mut tenants: BTreeSet<Tenant> =
            listed.ledgers.iter().map(|ledger| ledger.tenant).collect();
        tenants.extend(named);
        if whole {
            tenants.extend(
                self.facade
                    .fences
                    .store
                    .list()
                    .map_err(|detail| Refusal {
                        code: codes::common::UNAVAILABLE,
                        reason: format!("the fences could not be read: {detail}"),
                    })?
                    .into_iter()
                    .map(|record| record.tenant),
            );
        }
        // A replica acknowledges only a tenant the session reaches.
        let acknowledged = round
            .fences
            .iter()
            .filter(|fence| whole || named == Some(fence.tenant) || tenants.contains(&fence.tenant))
            .map(|fence| (fence.tenant, fence.generation, fence.cleaned))
            .collect::<Vec<_>>();
        tenants.extend(acknowledged.iter().map(|(tenant, _, _)| *tenant));
        let report = crate::fences::Report {
            data_plane: round.data_plane.clone(),
            plane_id: round.plane_id.clone(),
            expire_after: round.expire_after,
            acknowledged,
        };
        let fences = self
            .facade
            .fences
            .round(context.member, &report, &tenants)
            .map_err(|detail| Refusal {
                code: codes::common::UNAVAILABLE,
                reason: format!("the round could not be recorded: {detail}"),
            })?;
        Ok(fences
            .into_iter()
            .map(|fence| permguard_notp::MirroredFence {
                tenant: fence.tenant,
                state: fence.state,
                generation: fence.generation,
            })
            .collect())
    }

    /// The ledgers `under` covers past `after`, sorted by `(zone_id, ledger_id)`: as many as one
    /// page holds within `budget` bytes, `complete` false when more follow. When the member named
    /// the ledgers it `held`, the answer names those among them this Control Plane deleted, from
    /// their tombstones or their zone's, and only under `under`: a member learns nothing of a
    /// ledger outside its task (BUG-0192).
    fn listed(
        &self,
        session: &Resource,
        under: &Selector,
        held: Option<&[LedgerIds]>,
        after: Option<&LedgerIds>,
        budget: usize,
    ) -> Result<ListLedgersAnswer, Refusal> {
        let catalog = &self.facade.catalog;
        let unread = |error| refused(crate::catalog::api_error(error));
        // The tenant the session names, or, for a session over the whole Plane, each tenant in
        // turn: never a read of a tenant the session does not reach.
        let tenants = match session.tenant() {
            Some(tenant) => vec![tenant],
            None => catalog.tenants().map_err(unread)?,
        };
        let mut zones = Vec::new();
        for tenant in &tenants {
            zones.extend(catalog.list_zones(*tenant).map_err(unread)?);
        }
        zones.sort_by_key(|a| a.id);
        let mut ledgers = Vec::new();
        for zone in zones {
            for ledger in catalog
                .list_ledgers(zone.tenant, &permguard_core::catalog::Selector::Id(zone.id))
                .map_err(unread)?
            {
                let past = after
                    .is_none_or(|after| (zone.id, ledger.id) > (after.zone_id, after.ledger_id));
                if past
                    && under.contains(&crate::catalog::ledger_resource(
                        zone.tenant,
                        zone.id,
                        ledger.id,
                    ))
                {
                    ledgers.push(ListedLedger {
                        zone_id: zone.id,
                        zone_name: zone.name.clone(),
                        ledger_id: ledger.id,
                        ledger_name: ledger.name,
                        tenant: zone.tenant,
                    });
                }
            }
        }
        let mut deleted = None;
        if let Some(held) = held {
            // A deleted zone keeps no tenant: a held ledger is checked under the tenant the
            // session names, the only one it reaches, or under any for a session over the whole
            // Plane, which reaches every tenant.
            let tenant = session_tenant(session).0.unwrap_or(Tenant::Platform);
            let mut gone_ledgers = Vec::new();
            for ids in held {
                if !under.contains(&crate::catalog::ledger_resource(
                    tenant,
                    ids.zone_id,
                    ids.ledger_id,
                )) {
                    continue;
                }
                let mut gone = false;
                for tenant in &tenants {
                    gone |= catalog
                        .ledger_tombstone(*tenant, ids.zone_id, ids.ledger_id)
                        .map_err(unread)?
                        .is_some()
                        || catalog
                            .zone_tombstone(*tenant, ids.zone_id)
                            .map_err(unread)?
                            .is_some();
                }
                if gone {
                    gone_ledgers.push(ids.clone());
                }
            }
            deleted = Some(gone_ledgers);
        }
        let taken: usize = deleted.iter().flatten().map(ids_bytes).sum();
        let mut answer = bounded(ledgers, budget.saturating_sub(taken));
        answer.deleted = deleted;
        Ok(answer)
    }
}

/// What one answer of this task may carry besides its own framing: the task's signed bound, never
/// more than a task message takes (BUG-0443).
fn answer_bound(context: &TaskContext) -> usize {
    /// The answer's own map and fields around what it carries.
    const ENVELOPE: usize = 64;
    usize::try_from(context.limits.max_body_bytes)
        .unwrap_or(usize::MAX)
        .min(permguard_host::membership::record::MAX_BODY_BYTES)
        .saturating_sub(ENVELOPE)
}

/// What one ledger adds to a listing at most: its four texts, each with the longest CBOR head a
/// name takes, and its map's head and labels.
fn listed_bytes(ledger: &ListedLedger) -> usize {
    ledger.zone_id.to_string().len()
        + ledger.zone_name.len()
        + ledger.ledger_id.to_string().len()
        + ledger.ledger_name.len()
        + ledger.tenant.to_string().len()
        + 29
}

/// What one ledger's ids add to a listing's `deleted` at most.
fn ids_bytes(ids: &LedgerIds) -> usize {
    ids.zone_id.to_string().len() + ids.ledger_id.to_string().len() + 13
}

/// `ledgers` as a page: sorted by `(zone_id, ledger_id)`, the first ones up to
/// `MAX_LISTED_LEDGERS` and within `budget` bytes (BUG-0446), and `complete` only when nothing
/// was left out.
fn bounded(mut ledgers: Vec<ListedLedger>, budget: usize) -> ListLedgersAnswer {
    ledgers.sort_by(|left, right| {
        (&left.zone_id, &left.ledger_id).cmp(&(&right.zone_id, &right.ledger_id))
    });
    let mut taken = 0usize;
    let fits = ledgers
        .iter()
        .take(MAX_LISTED_LEDGERS)
        .take_while(|ledger| {
            taken += listed_bytes(ledger);
            taken <= budget
        })
        .count();
    let complete = fits == ledgers.len();
    ledgers.truncate(fits);
    ListLedgersAnswer {
        ledgers,
        complete,
        deleted: None,
        fences: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger(at: usize) -> ListedLedger {
        ListedLedger {
            zone_id: ZoneId::from_bytes([0xe0; 16]),
            zone_name: "acme".to_owned(),
            ledger_id: LedgerId::from_bytes((at as u128).to_be_bytes()),
            ledger_name: format!("ledger-{at}"),
            tenant: Tenant::Platform,
        }
    }

    /// WP-7.2a: a listing up to the bound is complete; one past it keeps the first ones, sorted,
    /// and says it is not.
    #[test]
    fn a_listing_past_its_bound_keeps_the_first_and_says_it_is_not_complete() {
        let full = bounded(
            (0..MAX_LISTED_LEDGERS).rev().map(ledger).collect(),
            usize::MAX,
        );
        assert!(full.complete);
        assert_eq!(full.ledgers.len(), MAX_LISTED_LEDGERS);
        assert_eq!(full.ledgers[0], ledger(0), "sorted");

        let past = bounded(
            (0..=MAX_LISTED_LEDGERS).rev().map(ledger).collect(),
            usize::MAX,
        );
        assert!(!past.complete);
        assert_eq!(past.ledgers.len(), MAX_LISTED_LEDGERS);
        assert_eq!(
            past.ledgers.last(),
            Some(&ledger(MAX_LISTED_LEDGERS - 1)),
            "the first ones are kept"
        );
    }
    /// BUG-0446: a page holds what its budget carries, encoded, and says more follow.
    #[test]
    fn a_page_holds_what_its_budget_carries() {
        let long = |at: usize| ListedLedger {
            zone_id: ZoneId::from_bytes((at as u128).to_be_bytes()),
            zone_name: "z".repeat(63),
            ledger_id: LedgerId::from_bytes((at as u128).to_be_bytes()),
            ledger_name: "l".repeat(63),
            tenant: Tenant::Platform,
        };
        let budget = 64 * 1024;
        let page = bounded((0..MAX_LISTED_LEDGERS).map(long).collect(), budget);
        assert!(!page.complete);
        assert!(!page.ledgers.is_empty());
        let encoded = page.encode().expect("it encodes");
        assert!(encoded.len() <= budget, "{} over {budget}", encoded.len());
        let taken: usize = page.ledgers.iter().map(listed_bytes).sum();
        assert!(
            taken <= budget && taken + listed_bytes(&long(0)) > budget,
            "{taken}"
        );
    }
}
