// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `policy.mirror` task handler (WP-7.12): a member pulls over the Host task transport through
//! the same NOTP read facade the public surfaces call.
//!
//! The Host authorized the task session: its membership is active, its task names the resource
//! and the session's lease the resource it reads under. Here the ledger a message names is
//! resolved and must lie under that resource before anything is read. The member's transfer
//! sessions are bound to its membership, so one member cannot name another's transfer.

use std::sync::Arc;

use permguard_core::authz::{Resource, Selector};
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
            Selector::under(session)
        } else {
            Selector::exactly(session)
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
            return self
                .listed(&reading, held, after, answer_bound(context))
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
        if !reading.contains(&Resource::ledger(
            crate::PLANE,
            permguard_core::identifier::Tenant::Application,
            &request.zone,
            &request.ledger,
        )) {
            return Err(forbidden());
        }
        let (zone, ledger) = self
            .facade
            .ledger_ids(&request.zone, &request.ledger)
            .map_err(refused)?;
        if (zone.as_str(), ledger.as_str()) != (request.zone.as_str(), request.ledger.as_str()) {
            // A name that resolves to an id: the message names ledgers by id only.
            return Err(forbidden());
        }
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
                        .get_ref_as(&caller, &zone, &ledger, &asked.r#ref)
                        .map_err(refused)?
                        .encode(),
                )
            }
            MirrorOperation::NegotiatePull => {
                let asked = NegotiatePullRequest::decode(&request.body)
                    .map_err(|error| rejected(format!("a pull negotiation: {error}")))?;
                encoded(
                    self.facade
                        .negotiate_pull_as(&caller, &zone, &ledger, &asked)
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
                        .fetch_as(&caller, &zone, &ledger, &asked, Some(answer_bound(context)))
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

impl Mirror {
    /// The ledgers `under` covers past `after`, sorted by `(zone_id, ledger_id)`: as many as one
    /// page holds within `budget` bytes, `complete` false when more follow. When the member named
    /// the ledgers it `held`, the answer names those among them this Control Plane deleted, from
    /// their tombstones or their zone's, and only under `under`: a member learns nothing of a
    /// ledger outside its task (BUG-0192).
    fn listed(
        &self,
        under: &Selector,
        held: Option<&[LedgerIds]>,
        after: Option<&LedgerIds>,
        budget: usize,
    ) -> Result<ListLedgersAnswer, Refusal> {
        let catalog = &self.facade.catalog;
        let mut ledgers = Vec::new();
        for zone in catalog
            .list_zones()
            .map_err(|error| refused(crate::catalog::api_error(error)))?
        {
            for ledger in catalog
                .list_ledgers(&permguard_core::catalog::Selector::Id(zone.id.clone()))
                .map_err(|error| refused(crate::catalog::api_error(error)))?
            {
                let past = after.is_none_or(|after| {
                    (zone.id.as_str(), ledger.id.as_str())
                        > (after.zone_id.as_str(), after.ledger_id.as_str())
                });
                if past
                    && under.contains(&Resource::ledger(
                        crate::PLANE,
                        permguard_core::identifier::Tenant::Application,
                        &zone.id,
                        &ledger.id,
                    ))
                {
                    ledgers.push(ListedLedger {
                        zone_id: zone.id.clone(),
                        zone_name: zone.name.clone(),
                        ledger_id: ledger.id,
                        ledger_name: ledger.name,
                    });
                }
            }
        }
        let mut deleted = None;
        if let Some(held) = held {
            let mut gone_ledgers = Vec::new();
            for ids in held {
                if !under.contains(&Resource::ledger(
                    crate::PLANE,
                    permguard_core::identifier::Tenant::Application,
                    &ids.zone_id,
                    &ids.ledger_id,
                )) {
                    continue;
                }
                let gone = catalog
                    .ledger_tombstone(&ids.zone_id, &ids.ledger_id)
                    .map_err(|error| refused(crate::catalog::api_error(error)))?
                    .is_some()
                    || catalog
                        .zone_tombstone(&ids.zone_id)
                        .map_err(|error| refused(crate::catalog::api_error(error)))?
                        .is_some();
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
    ledger.zone_id.len()
        + ledger.zone_name.len()
        + ledger.ledger_id.len()
        + ledger.ledger_name.len()
        + 25
}

/// What one ledger's ids add to a listing's `deleted` at most.
fn ids_bytes(ids: &LedgerIds) -> usize {
    ids.zone_id.len() + ids.ledger_id.len() + 13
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger(at: usize) -> ListedLedger {
        ListedLedger {
            zone_id: "zone".to_owned(),
            zone_name: "acme".to_owned(),
            ledger_id: format!("{at:06}"),
            ledger_name: format!("ledger-{at}"),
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
            zone_id: format!("{at:036}"),
            zone_name: "z".repeat(63),
            ledger_id: format!("{at:036}"),
            ledger_name: "l".repeat(63),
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
