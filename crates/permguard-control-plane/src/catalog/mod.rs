// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The catalog domain: zones and ledgers, one file each, two transports around them.
//!
//! The layering is the point of the layout, and every future domain should copy it:
//!
//! | file | owns | knows about |
//! | --- | --- | --- |
//! | [`zones`] / [`ledgers`] | the domain: what an operation *means*, auditing it, its errors | the [`Catalog`] contract — no axum, no tonic |
//! | `http`, in `permguard-control-plane-server` | routes and extraction | the domain modules and its `wire` |
//! | `grpc`, in `permguard-control-plane-server` | the tonic service impl | the same two |
//!
//! Both transports are deliberately too thin to be wrong: extract, call the domain, shape the
//! answer. Everything that could disagree between HTTP and gRPC — semantics, uniqueness, audit,
//! error taxonomy — lives below them, written once.

/// How much of a listing one answer carries.
///
/// `None` for both is the whole listing — the shape a synchronizing mirror
/// needs, and what every caller asked for before pagination existed. Naming
/// either narrows it: a page is 0-based, a size is clamped to
/// [`MAX_PAGE_SIZE`] so no caller can turn a listing into a memory test.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ListWindow {
    pub page: Option<u32>,
    pub size: Option<u32>,
}

/// The most entries one page may carry, whatever a caller asks for.
pub(crate) const MAX_PAGE_SIZE: u32 = 1_000;

/// The default page size, when a caller asked for a page and said nothing
/// about its size.
pub(crate) const DEFAULT_PAGE_SIZE: u32 = 100;

impl ListWindow {
    /// A window from wire inputs: an absent field is "not asked". Page 0 is
    /// the first page, so it is kept; a size of 0 is no size, so it is not.
    pub fn of(page: Option<u32>, size: Option<u32>) -> Self {
        Self {
            page,
            size: size.filter(|size| *size > 0),
        }
    }

    /// Applies the window to an already deterministically ordered listing.
    ///
    /// One function, used by HTTP and gRPC both, so the two transports cannot
    /// come to disagree about what page 3 holds.
    pub fn apply<T>(self, items: Vec<T>) -> Vec<T> {
        if self.page.is_none() && self.size.is_none() {
            return items;
        }
        let size = self
            .size
            .unwrap_or(DEFAULT_PAGE_SIZE)
            .clamp(1, MAX_PAGE_SIZE) as usize;
        let page = self.page.unwrap_or(0) as usize;

        items
            .into_iter()
            .skip(page.saturating_mul(size))
            .take(size)
            .collect()
    }
}

/// One page of a management list (`req1-iam-community.md`, Management APIs, List): at most
/// `page_size` items, 100 when absent and 1 000 at most, those after `page_token`, the key of the
/// last item of the page before, in the order of their keys. Keyed, not counted: an item added or
/// removed between two pages never shifts another out of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Page<'a> {
    pub page_size: Option<u32>,
    pub page_token: Option<&'a str>,
}

impl Page<'_> {
    /// The page of `items` keyed by `key`, and the token of the next page, empty on the last; a
    /// `page_size` of 0 or above 1 000 is refused `invalid_argument`.
    pub fn apply<T>(
        self,
        mut items: Vec<T>,
        key: impl Fn(&T) -> String,
    ) -> Result<(Vec<T>, String), Refusal> {
        let size = self.page_size.unwrap_or(DEFAULT_PAGE_SIZE);
        if size == 0 || size > MAX_PAGE_SIZE {
            return Err(ApiError::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                format!("`page_size` is 1 to {MAX_PAGE_SIZE}, {DEFAULT_PAGE_SIZE} when absent"),
            )
            .into());
        }
        items.sort_by_key(|item| key(item));
        if let Some(after) = self.page_token.filter(|token| !token.is_empty()) {
            items.retain(|item| key(item).as_str() > after);
        }
        let size = size as usize;
        let next = if items.len() > size {
            items.truncate(size);
            items.last().map(&key).unwrap_or_default()
        } else {
            String::new()
        };
        Ok((items, next))
    }
}

#[cfg(test)]
mod page_tests {
    use super::Page;

    fn page(size: Option<u32>, token: Option<&str>) -> (Vec<u32>, String) {
        Page {
            page_size: size,
            page_token: token,
        }
        .apply((1..=250).rev().collect(), |item| format!("{item:04}"))
        .unwrap_or_else(|_| panic!("a page of {size:?}"))
    }

    /// ARCH-006, Management APIs: 100 by default, at most 1 000, after the token, in key order;
    /// the last page answers no token.
    #[test]
    fn arch_006_a_list_is_paged_by_key_100_by_default_and_1000_at_most() {
        let (first, token) = page(None, None);
        assert_eq!(first.len(), 100);
        assert_eq!((first[0], token.as_str()), (1, "0100"));
        let (second, token) = page(Some(150), Some(&token));
        assert_eq!((second[0], second.len(), token.as_str()), (101, 150, ""));
        assert_eq!(page(Some(1_000), None).0.len(), 250);
        for refused in [0, 1_001] {
            assert!(
                Page {
                    page_size: Some(refused),
                    page_token: None
                }
                .apply(vec![1], |item: &i32| item.to_string())
                .is_err(),
                "{refused}"
            );
        }
    }
}

#[cfg(test)]
mod window_tests {
    use super::ListWindow;

    #[test]
    fn no_window_is_the_whole_listing() {
        assert_eq!(
            ListWindow::of(None, None).apply(vec![1, 2, 3]),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn pages_count_from_zero_and_partition_the_listing_without_overlap() {
        let items: Vec<u32> = (1..=7).collect();
        let page = |page: u32| ListWindow::of(Some(page), Some(3)).apply(items.clone());
        assert_eq!(page(0), vec![1, 2, 3]);
        assert_eq!(page(1), vec![4, 5, 6]);
        assert_eq!(page(2), vec![7]);
        assert_eq!(page(3), Vec::<u32>::new());
    }

    #[test]
    fn a_size_alone_is_the_first_page_and_a_page_alone_gets_the_default_size() {
        assert_eq!(
            ListWindow::of(None, Some(2)).apply(vec![1, 2, 3]),
            vec![1, 2]
        );
        let many: Vec<u32> = (0..250).collect();
        assert_eq!(
            ListWindow::of(Some(1), None).apply(many)[0],
            100,
            "page 1 of the default size is the second hundred"
        );
    }

    #[test]
    fn a_size_of_zero_is_no_size() {
        // The wire cannot refuse it, so it reads as "not asked": the default size applies.
        let many: Vec<u32> = (0..250).collect();
        assert_eq!(ListWindow::of(Some(1), Some(0)).apply(many)[0], 100);
    }
}

pub mod archives;
pub mod contract;
pub mod exports;
pub mod files;
pub mod gate;
pub mod imports;
pub mod ledgers;
pub mod postgres;
pub mod serving;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;
#[cfg(test)]
mod tenants;
pub mod zones;

pub use contract::{
    Catalog, CatalogError, Exported, ReplayedZone, TenantTombstone, Write, WriteFence,
    validate_name,
};

use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{LedgerId, Uuid, ZoneId};
use std::sync::Arc;

use permguard_core::catalog::{CatalogId, Selector};
use permguard_core::fence::FencedCall;
use permguard_core::metrics::labels;
use permguard_core::metrics::{Metric, Metrics};
use permguard_core::{ApiError, Disclosure, ErrorClass, Ledger, Refusal, Subject, Zone, codes};

/// Administrative operations answered — `action` is the audit action name
/// (a fixed set of compile-time literals), `outcome` `ok` or `refused`.
const OPERATIONS: Metric = Metric::counter(
    "permguard_catalog_operations_total",
    "Catalog operations answered, by action and outcome.",
);

/// How many zones the catalog currently holds.
const ZONES: Metric = Metric::gauge("permguard_catalog_zones", "Zones the catalog holds.");

/// How many ledgers it holds, across every zone.
const LEDGERS: Metric = Metric::gauge(
    "permguard_catalog_ledgers",
    "Ledgers the catalog holds, across every zone.",
);

/// What every catalog operation runs with: the store, the trail, and the disclosure posture.
#[derive(Clone)]
pub struct CatalogFacade {
    pub catalog: Arc<dyn Catalog>,
    pub recorder: Option<crate::handles::Audit>,
    pub disclosure: Disclosure,
    /// Whether refused operations go on the trail too — `audit.refusals`, off by default.
    pub audit_refusals: bool,
    /// Where the numbers go; a handle that may hold nothing, costing a branch.
    pub metrics: Metrics,
    /// The Host's authorization, which every catalog operation decides with before it looks
    /// anything up (WP-2.4).
    pub authorization: Arc<permguard_host::composition::Authorization>,
    /// This plane's handles, through which the Host tells the members serving a ledger
    /// (WP-4.4); `None` when no Host registered the plane.
    pub host: Option<Arc<permguard_host::composition::Registration>>,
    /// The Host's security-mutation transaction every catalog mutation runs in (WP-7.3a); `None`
    /// when the Host composes none, and then every mutation is refused `unavailable`.
    pub mutations: Option<permguard_host::composition::MutationHandle>,
    /// What exports a zone or a ledger (WP-7.10); `None` when the Host composes no
    /// `host.operations` signer, and then every export is refused `unavailable`.
    pub exports: Option<Arc<exports::Exports>>,
    /// Every ledger's store, from which a re-homed ledger its re-home has not filled is told
    /// (BUG-0390); `None` in a composition that holds no ledger, where none can be.
    pub ledgers: Option<Arc<dyn crate::store::Ledgers>>,
    /// The tenants' fences, read at every call about a tenant (`req1-iam-community.md`, Tenants).
    pub fences: Arc<crate::fences::Fences>,
    /// What tells whether the Audit Plane witnessed a change of this space (`witnessed` under
    /// `regulated`); `None` when the Host composes no shipper, and then nothing is witnessed.
    pub witness: Option<permguard_host::audit::witness::SpaceWitness>,
    /// The Control Plane's store pool, every catalog call a transport makes runs in
    /// ([`crate::handles::store_pool`]).
    pub pool: permguard_host::blocking::Blocking,
}

/// The domain of the catalog's mutations (WP-7.3a): what recovery asks of zones and ledgers.
pub const CATALOG_DOMAIN: &str = "catalog";

/// One catalog mutation: its operation, the phased audit action the transaction writes, the
/// plain action its refusal is recorded under, the operation the change, and so a repeat of it,
/// is authorized under, and what it is to its tenant's fence, held to where it commits.
#[derive(Debug, Clone, Copy)]
pub struct Mutation {
    pub operation: &'static str,
    pub action: &'static str,
    pub refused: &'static str,
    pub authorized: &'static str,
    pub fenced: FencedCall,
    /// A zone's change, a security mutation recorded whole (Restore and clone); `None` for a
    /// ledger's.
    pub zone: Option<ZoneChange>,
}

/// A change of a zone, as its security record names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneChange {
    Created,
    Renamed,
    Deleted,
}

pub(crate) const ZONE_CREATE: Mutation = Mutation {
    operation: "catalog.zone.create",
    action: "catalog.zone.created",
    refused: "zone.create.refused",
    authorized: permguard_core::authz::operations::ZONES_WRITE,
    fenced: FencedCall::Other,
    zone: Some(ZoneChange::Created),
};
pub(crate) const ZONE_RENAME: Mutation = Mutation {
    operation: "catalog.zone.rename",
    action: "catalog.zone.renamed",
    refused: "zone.rename.refused",
    authorized: permguard_core::authz::operations::ZONES_WRITE,
    fenced: FencedCall::Other,
    zone: Some(ZoneChange::Renamed),
};
pub(crate) const ZONE_DELETE: Mutation = Mutation {
    operation: "catalog.zone.delete",
    action: "catalog.zone.deleted",
    refused: "zone.delete.refused",
    authorized: permguard_core::authz::operations::ZONES_WRITE,
    // A step of a tenant's deletion, which a fence `deleting` serves.
    fenced: FencedCall::Deletion,
    zone: Some(ZoneChange::Deleted),
};
/// A ledger a re-home creates: journalled as a ledger's creation, authorized as the import that
/// makes it, under `zones.write` on its zone (with `policy.push`, checked by the import first).
pub(crate) const REHOME_LEDGER: Mutation = Mutation {
    authorized: permguard_core::authz::operations::ZONES_WRITE,
    ..LEDGER_CREATE
};
pub(crate) const LEDGER_CREATE: Mutation = Mutation {
    operation: "catalog.ledger.create",
    action: "catalog.ledger.created",
    refused: "ledger.create.refused",
    authorized: permguard_core::authz::operations::CATALOG_WRITE,
    fenced: FencedCall::Other,
    zone: None,
};
pub(crate) const LEDGER_RENAME: Mutation = Mutation {
    operation: "catalog.ledger.rename",
    action: "catalog.ledger.renamed",
    refused: "ledger.rename.refused",
    authorized: permguard_core::authz::operations::CATALOG_WRITE,
    fenced: FencedCall::Other,
    zone: None,
};
pub(crate) const LEDGER_DELETE: Mutation = Mutation {
    operation: "catalog.ledger.delete",
    action: "catalog.ledger.deleted",
    refused: "ledger.delete.refused",
    authorized: permguard_core::authz::operations::CATALOG_WRITE,
    // A step of a tenant's deletion, which a fence `deleting` serves.
    fenced: FencedCall::Deletion,
    zone: None,
};
pub(crate) const LEDGER_ARCHIVE: Mutation = Mutation {
    operation: "catalog.ledger.archive",
    action: "catalog.ledger.archived",
    refused: "ledger.archive.refused",
    authorized: permguard_core::authz::operations::CATALOG_WRITE,
    fenced: FencedCall::Other,
    zone: None,
};
pub(crate) const LEDGER_RESTORE: Mutation = Mutation {
    operation: "catalog.ledger.restore",
    action: "catalog.ledger.restored",
    refused: "ledger.restore.refused",
    authorized: permguard_core::authz::operations::CATALOG_WRITE,
    fenced: FencedCall::Other,
    zone: None,
};

/// What a caller asks of one catalog mutation (WP-7.3a): its idempotency key, and the request as
/// it was sent, the selectors as given and the body, its canonical body; the name a create or a
/// rename gives, validated before any intent.
pub struct Change<'a> {
    pub idempotency: &'a Idempotency,
    /// The tenant the call names, under which a repeat is authorized again.
    pub tenant: permguard_core::identifier::Tenant,
    pub request: serde_json::Value,
    pub name: Option<&'a str>,
    /// The part of a request that makes several changes, a re-home's ledger by its index: the
    /// journal keys it apart from the request's own key ([`part_key`]).
    pub part: Option<usize>,
}

/// The key one part of a request is kept under: a digest of the request's key and the part's
/// index, printable and bounded as every key is, so a part never answers for the request itself
/// (BUG-0349).
fn part_key(key: &str, part: usize) -> String {
    let digest = permguard_objects::digest::Digest::compute(format!("{key}\n{part}").as_bytes());
    format!("part-{digest}")
}

impl Change<'_> {
    /// The idempotency this change is kept under: the request's, or for a part its own key.
    fn keyed(&self) -> Idempotency {
        match self.part {
            None => self.idempotency.clone(),
            Some(part) => self.idempotency.derived(|key| part_key(key, part)),
        }
    }
}

/// The intent target of a catalog operation (WP-7.3a): a record by its tenant and ids, or, for a
/// create whose id the store mints inside the operation, the place it is created in, so no zone
/// or ledger name reaches the trail (after the review). The tenant is in every target, since a
/// catalog reads a record only in its tenant.
pub mod target {
    use permguard_core::identifier::{LedgerId, Tenant, ZoneId};

    pub fn zone(tenant: Tenant, id: ZoneId) -> String {
        format!("zone/{tenant}/{id}")
    }
    pub fn ledger(tenant: Tenant, zone_id: ZoneId, id: LedgerId) -> String {
        format!("ledger/{tenant}/{zone_id}/{id}")
    }
    pub(crate) fn new_zone(tenant: Tenant) -> String {
        format!("zone-new/{tenant}")
    }
    pub(crate) fn new_ledger(tenant: Tenant, zone_id: ZoneId) -> String {
        format!("ledger-new/{tenant}/{zone_id}")
    }
}

/// The tenant a target names, when it is one.
fn target_tenant(text: &str) -> Result<permguard_core::identifier::Tenant, CatalogError> {
    permguard_core::identifier::Tenant::parse(text).ok_or_else(|| unnamed(text))
}

/// The zone's or the ledger's id a target names, when it is one.
fn target_id<I: CatalogId>(text: &str) -> Result<I, CatalogError> {
    Uuid::parse(text)
        .map(I::from_uuid)
        .ok_or_else(|| unnamed(text))
}

/// A record a catalog mutation answers: its revision, the target that names it, and how to read
/// it again by that target.
pub trait Record: Sized {
    fn revision(&self) -> u64;
    /// The target that names it, a record of `tenant`.
    fn target(&self, tenant: permguard_core::identifier::Tenant) -> String;
    fn at(catalog: &dyn Catalog, target: &str) -> Result<Self, CatalogError>;

    /// The zone it is, when it is one: what a zone's security record carries.
    fn zone(&self) -> Option<&Zone> {
        None
    }

    /// The answer of a change recovery committed, the operation `operation_id`, read again by its
    /// target.
    fn reconciled(
        catalog: &dyn Catalog,
        target: &str,
        _operation_id: &str,
    ) -> Result<Self, CatalogError> {
        Self::at(catalog, target)
    }
}

/// A catalog change as it committed: the operation that made it, which correlates its answer with
/// the audit and the logs (Management APIs), and the record it answers. A retry learns both.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Committed<T> {
    pub operation_id: String,
    pub value: T,
}

impl<T> Committed<T> {
    /// `value` as the write `write` committed it.
    pub fn of(write: &crate::catalog::Write<'_>, value: T) -> Self {
        Self {
            operation_id: write.operation.unwrap_or_default().to_owned(),
            value,
        }
    }
}

impl<T: Record> Record for Committed<T> {
    fn revision(&self) -> u64 {
        self.value.revision()
    }
    fn zone(&self) -> Option<&Zone> {
        self.value.zone()
    }
    fn target(&self, tenant: permguard_core::identifier::Tenant) -> String {
        self.value.target(tenant)
    }
    fn at(catalog: &dyn Catalog, target: &str) -> Result<Self, CatalogError> {
        Self::reconciled(catalog, target, "")
    }
    fn reconciled(
        catalog: &dyn Catalog,
        target: &str,
        operation_id: &str,
    ) -> Result<Self, CatalogError> {
        Ok(Self {
            operation_id: operation_id.to_owned(),
            value: T::at(catalog, target)?,
        })
    }
}

/// The record a target names that `target` does not: a malformed or foreign one.
fn unnamed(target: &str) -> CatalogError {
    CatalogError::backend(format!("the operation's target `{target}` names no record"))
}

impl Record for permguard_core::Zone {
    fn revision(&self) -> u64 {
        self.revision
    }
    fn zone(&self) -> Option<&Zone> {
        Some(self)
    }
    fn target(&self, _tenant: permguard_core::identifier::Tenant) -> String {
        target::zone(self.tenant, self.id)
    }
    fn at(catalog: &dyn Catalog, at: &str) -> Result<Self, CatalogError> {
        match at.split('/').collect::<Vec<_>>().as_slice() {
            ["zone", tenant, id] => {
                catalog.get_zone(target_tenant(tenant)?, &Selector::Id(target_id(id)?))
            }
            _ => Err(unnamed(at)),
        }
    }
}

impl Record for permguard_core::Ledger {
    fn revision(&self) -> u64 {
        self.revision
    }
    fn target(&self, tenant: permguard_core::identifier::Tenant) -> String {
        target::ledger(tenant, self.zone_id, self.id)
    }
    fn at(catalog: &dyn Catalog, at: &str) -> Result<Self, CatalogError> {
        match at.split('/').collect::<Vec<_>>().as_slice() {
            ["ledger", tenant, zone, id] => catalog.get_ledger(
                target_tenant(tenant)?,
                &Selector::Id(target_id(zone)?),
                &Selector::Id(target_id(id)?),
            ),
            _ => Err(unnamed(at)),
        }
    }
}

/// The catalog as the mutation transaction's domain: an operation shows when the record its
/// target names was last written by it, at the record's revision; a create's, when a record of
/// the place it names was; a delete's, when the record is gone and its tombstone names the
/// operation (WP-7.3b).
///
/// Only the last writer is kept: a create whose answer was lost and whose record another change
/// wrote before the next start reads as failed there, although it applied, and its retry is
/// refused as the name being taken (after the review, a recorded limit).
pub struct CatalogDomain {
    pub catalog: Arc<dyn Catalog>,
}

impl permguard_host::operations::mutation::Domain for CatalogDomain {
    fn name(&self) -> &'static str {
        CATALOG_DOMAIN
    }

    fn observe(
        &self,
        operation_id: &permguard_host_core::ids::OperationId,
        target: Option<&str>,
    ) -> Result<Option<permguard_host::operations::mutation::Observed>, String> {
        let Some(target) = target else {
            return Ok(None);
        };
        let operation = operation_id.to_string();
        let written = |revision: u64, by: Option<&str>, at: String| {
            (by == Some(operation.as_str())).then_some(
                permguard_host::operations::mutation::Observed {
                    revision,
                    target: Some(at),
                },
            )
        };
        // A catalog that does not read is not a catalog that holds no trace of the operation:
        // only `NotFound` is an answer, and any other error stops the recovery.
        let unread = |error: CatalogError| error.to_string();
        Ok(match target.split('/').collect::<Vec<_>>().as_slice() {
            ["zone", tenant, id] => match permguard_core::Zone::at(self.catalog.as_ref(), target) {
                Ok(zone) => written(
                    zone.revision,
                    zone.operation.as_deref(),
                    zone.target(zone.tenant),
                ),
                Err(CatalogError::NotFound { .. }) => self
                    .catalog
                    .zone_tombstone(
                        target_tenant(tenant).map_err(unread)?,
                        target_id(id).map_err(unread)?,
                    )
                    .map_err(unread)?
                    .and_then(|gone| {
                        written(gone.revision, gone.operation.as_deref(), target.to_owned())
                    }),
                Err(error) => return Err(unread(error)),
            },
            // A tenant's deletion (`gc tenant run`): its tombstone, when this operation wrote it.
            ["tenant", tenant] => match permguard_core::identifier::Tenant::parse(tenant) {
                Some(tenant) => self
                    .catalog
                    .tenant_tombstone(tenant)
                    .map_err(unread)?
                    .and_then(|gone| {
                        written(
                            gone.generation,
                            gone.operation.as_deref(),
                            target.to_owned(),
                        )
                    }),
                None => None,
            },
            ["zone-new", tenant] => self
                .catalog
                .list_zones(target_tenant(tenant).map_err(unread)?)
                .map_err(unread)?
                .into_iter()
                .find_map(|zone| {
                    written(
                        zone.revision,
                        zone.operation.as_deref(),
                        zone.target(zone.tenant),
                    )
                }),
            ["ledger", tenant, zone, id] => {
                let tenant = target_tenant(tenant).map_err(unread)?;
                match permguard_core::Ledger::at(self.catalog.as_ref(), target) {
                    Ok(ledger) => written(
                        ledger.revision,
                        ledger.operation.as_deref(),
                        ledger.target(tenant),
                    ),
                    Err(CatalogError::NotFound { .. }) => self
                        .catalog
                        .ledger_tombstone(
                            tenant,
                            target_id(zone).map_err(unread)?,
                            target_id(id).map_err(unread)?,
                        )
                        .map_err(unread)?
                        .and_then(|gone| {
                            written(gone.revision, gone.operation.as_deref(), target.to_owned())
                        }),
                    Err(error) => return Err(unread(error)),
                }
            }
            // A zone that is gone holds no ledger the operation created: an answer, as above.
            ["ledger-new", tenant, zone] => {
                let tenant = target_tenant(tenant).map_err(unread)?;
                let zone = target_id(zone).map_err(unread)?;
                match self.catalog.list_ledgers(tenant, &Selector::Id(zone)) {
                    Ok(ledgers) => ledgers.into_iter().find_map(|ledger| {
                        written(
                            ledger.revision,
                            ledger.operation.as_deref(),
                            ledger.target(tenant),
                        )
                    }),
                    Err(CatalogError::NotFound { .. }) => None,
                    Err(error) => return Err(unread(error)),
                }
            }
            _ => None,
        })
    }
}

/// `mutations` once the catalog operations a crash left open are resolved against `catalog`,
/// before the catalog takes a change; `None`, and every change refused `unavailable`, when the
/// recovery fails.
pub fn recovered(
    mutations: permguard_host::composition::MutationHandle,
    catalog: &Arc<dyn Catalog>,
) -> Option<permguard_host::composition::MutationHandle> {
    let domain = CatalogDomain {
        catalog: Arc::clone(catalog),
    };
    match mutations.recover(&domain) {
        Ok(_) => Some(mutations),
        Err(error) => {
            tracing::error!(
                event.name = "catalog.mutations_unrecovered",
                component = crate::COMPONENT,
                error = %error,
                "the catalog takes no change: the mutations a crash left open could not be resolved"
            );
            None
        }
    }
}

pub use crate::fences::tenant_of;
pub use gate::{ZoneRef, ledger_resource, plane_resource, zone_resource};

/// The resource of a record a change of `tenant` named by its target ([`target`]): a zone, or a
/// ledger in one; anything else, the Plane.
fn target_resource(
    tenant: permguard_core::identifier::Tenant,
    target: &str,
) -> permguard_core::authz::Resource {
    match target.split('/').collect::<Vec<_>>().as_slice() {
        ["zone", _, zone] => ZoneId::parse(zone).map(|zone| zone_resource(tenant, zone)),
        ["ledger", _, zone, ledger] => ZoneId::parse(zone)
            .zip(LedgerId::parse(ledger))
            .map(|(zone, ledger)| ledger_resource(tenant, zone, ledger)),
        _ => None,
    }
    .unwrap_or_else(plane_resource)
}

impl CatalogFacade {
    /// Runs `call` over this facade to its end on a thread of the Control Plane's store pool
    /// (`req5-startup-and-lab-robustness.md`, P1): every store call of a catalog call, on a disk,
    /// PostgreSQL or S3, blocks that thread and never an async worker, and its statements end with
    /// the request. A full pool refuses it at once, `overloaded` (503), as the surface's own budget
    /// does, rather than queue it behind work it cannot bound.
    pub async fn pooled<T, F, Fut>(&self, call: F) -> Result<T, Refusal>
    where
        F: FnOnce(CatalogFacade) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T, Refusal>>,
        T: Send + 'static,
    {
        let facade = self.clone();
        self.pool
            .run_to_end(&[], move || call(facade))
            .await
            .unwrap_or_else(|refused| Err(refused.refusal(crate::COMPONENT).into()))
    }

    /// `ledger` as `GetLedger` and `ListLedgers` answer it: without the operation that wrote it,
    /// and `import_incomplete` when its re-home has not filled it (BUG-0390), from one read of its
    /// roots. A store that cannot answer fails the read, never reads as a filled ledger.
    pub(crate) fn answered(
        &self,
        tenant: permguard_core::identifier::Tenant,
        ledger: Ledger,
    ) -> Result<Ledger, Refusal> {
        let mut ledger = ledger.public();
        if let Some(ledgers) = &self.ledgers {
            let store = ledgers.ledger(tenant, ledger.zone_id, ledger.id);
            ledger.import_incomplete =
                imports::incomplete(store.as_ref(), &ledger).map_err(|error| {
                    ApiError::new(
                        ErrorClass::Internal,
                        codes::common::INTERNAL,
                        format!("reading the ledger's roots: {error}"),
                    )
                })?;
        }
        Ok(ledger)
    }

    /// The transaction and the start of one catalog mutation: refused before anything when the
    /// request id is empty or the Host composes no transaction. The request is bound to the
    /// operation and to the request as sent, so a retry is recognised before anything is
    /// resolved.
    fn begin(
        &self,
        actor: &permguard_core::authz::Actor,
        mutation: Mutation,
        change: &Change<'_>,
        target: Option<String>,
    ) -> Result<
        (
            &permguard_host::composition::MutationHandle,
            permguard_host::operations::mutation::Begin,
        ),
        Refusal,
    > {
        use permguard_host::operations::journal::{Initiator, RequestKey};

        let Some(mutations) = &self.mutations else {
            return Err(ApiError::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                "the Host composes no mutation transaction, so the catalog takes no change",
            )
            .into());
        };
        let principal = actor.principal()?;
        let request = RequestKey::of(&change.keyed(), mutation.operation, &change.request)?;
        Ok((
            mutations,
            permguard_host::operations::mutation::Begin {
                domain: CATALOG_DOMAIN,
                operation: mutation.operation,
                action: mutation.action,
                initiator: Initiator::of(&principal),
                request,
                target,
            },
        ))
    }

    /// The answer a retry of `change` learns, before the caller resolves anything a first
    /// attempt may have renamed or deleted (after the review): `None` when the window holds
    /// none. The caller has passed the admission check on the plane, and the window is keyed by
    /// its own principal, so only its own earlier answer is ever handed back.
    pub async fn replayed<T>(
        &self,
        actor: &permguard_core::authz::Actor,
        mutation: Mutation,
        change: &Change<'_>,
    ) -> Result<Option<T>, Refusal>
    where
        T: Record + serde::de::DeserializeOwned,
    {
        use permguard_host::operations::mutation::Outcome;

        let (mutations, begin) = self.begin(actor, mutation, change, None)?;
        let answered = match mutations.replayed::<T, CatalogError>(&begin) {
            Ok(None) => return Ok(None),
            Ok(Some(Outcome::Applied(value) | Outcome::Replayed(value))) => value,
            Ok(Some(Outcome::Reconciled {
                operation_id,
                target,
                ..
            })) => T::reconciled(
                self.catalog.as_ref(),
                target.as_deref().unwrap_or_default(),
                &operation_id.to_string(),
            )
            .map_err(catalog_refusal)?,
            Err(error) => return Err(self.failed(mutation, error).await),
        };
        // A repeat is authorized again before its first answer is returned (Management APIs,
        // Retry): on the record that answer names, as the change itself was.
        self.authorize(
            actor,
            mutation.authorized,
            &target_resource(change.tenant, &answered.target(change.tenant)),
        )?;
        Ok(Some(answered))
    }

    /// Runs one catalog mutation in the Host's security-mutation transaction (WP-7.3a): its
    /// intent, the store's write carrying the operation id, its commit and phased audit records.
    /// A retry under the same idempotency key with the same request learns the first answer; the
    /// same key with another request is `idempotency_conflict`. A name is validated before the intent;
    /// `apply` writes, held to the revision the caller expects.
    pub async fn mutate<T>(
        &self,
        actor: &permguard_core::authz::Actor,
        mutation: Mutation,
        change: Change<'_>,
        target: String,
        mut apply: impl FnMut(&crate::catalog::Write<'_>) -> Result<T, CatalogError>,
    ) -> Result<T, Refusal>
    where
        T: Record + serde::Serialize + serde::de::DeserializeOwned,
    {
        use permguard_host::operations::mutation::{Applied, Failure, Outcome};

        let (mutations, begin) = self.begin(actor, mutation, &change, Some(target))?;
        let outcome = mutations.run_checked(
            begin,
            || change.name.map_or(Ok(()), crate::catalog::validate_name),
            |applying| {
                // Every change under `zones.write` is a security mutation: it takes the next
                // number of the space's `security_seq` (Restore and clone).
                if mutation.authorized == permguard_core::authz::operations::ZONES_WRITE {
                    mutations
                        .security_seq(applying)
                        .map_err(|detail| Failure::Refused(CatalogError::Unavailable { detail }))?;
                }
                // Held from its read to the write's commit: no change of the fence commits in
                // between (Tenants). Refused, nothing is written.
                let _fence = self
                    .fences
                    .hold(change.tenant, mutation.fenced)
                    .map_err(Failure::Refused)?;
                let operation_id = applying.operation_id().to_string();
                match apply(&crate::catalog::Write {
                    expected_revision: None,
                    operation: Some(&operation_id),
                    provenance: None,
                    // Held where it commits to the fence its gate read (Tenants).
                    fence: Some(crate::catalog::WriteFence {
                        tenant: change.tenant,
                        call: mutation.fenced,
                    }),
                }) {
                    Ok(value) => {
                        // A zone's change recorded whole with its number, which reconcile replays.
                        if let (Some(kind), Some(zone)) = (mutation.zone, value.zone()) {
                            self.record_zone(mutations, applying, actor, kind, zone)
                                .map_err(|detail| {
                                    Failure::Indeterminate(CatalogError::Unavailable { detail })
                                })?;
                        }
                        Ok(Applied {
                            revision: value.revision(),
                            target: Some(value.target(change.tenant)),
                            value,
                        })
                    }
                    // A write that failed may have landed: recovery asks the record. One the
                    // storage refused before writing did not, and is closed as failed (BUG-0345).
                    Err(
                        error @ (CatalogError::Backend { .. } | CatalogError::Unavailable { .. }),
                    ) => Err(Failure::Indeterminate(error)),
                    Err(error) => Err(Failure::Refused(error)),
                }
            },
        );
        match outcome {
            Ok(Outcome::Applied(value) | Outcome::Replayed(value)) => {
                self.metrics.count(
                    &OPERATIONS,
                    &[(labels::ACTION, mutation.action), (labels::OUTCOME, "ok")],
                );
                self.refresh_holdings();
                Ok(value)
            }
            Ok(Outcome::Reconciled {
                operation_id,
                target,
                ..
            }) => T::reconciled(
                self.catalog.as_ref(),
                target.as_deref().unwrap_or_default(),
                &operation_id.to_string(),
            )
            .map_err(catalog_refusal),
            Err(error) => Err(self.failed(mutation, error).await),
        }
    }

    /// Records the change `kind` of `zone`, a security mutation, whole: the zone as a creation or
    /// a rename left it, the tombstone a deletion left.
    fn record_zone(
        &self,
        mutations: &permguard_host::composition::MutationHandle,
        applying: &permguard_host::operations::mutation::Applying<'_>,
        actor: &permguard_core::authz::Actor,
        kind: ZoneChange,
        zone: &Zone,
    ) -> Result<(), String> {
        use crate::catalog::ReplayedZone;

        let change = match kind {
            ZoneChange::Created => ReplayedZone::Created(zone.clone()),
            ZoneChange::Renamed => ReplayedZone::Renamed(zone.clone()),
            ZoneChange::Deleted => ReplayedZone::Deleted(
                self.catalog
                    .zone_tombstone(zone.tenant, zone.id)
                    .map_err(|error| error.to_string())?
                    .ok_or_else(|| "the zone deleted left no tombstone".to_owned())?,
            ),
        };
        let principal = actor
            .principal()
            .map_err(|refusal| format!("{refusal:?}"))?;
        let name = principal.to_string();
        crate::security::record(
            mutations,
            applying,
            Subject::Principal(&name),
            crate::security::zone_change(&change),
            &crate::security::Mutation::Zone(change),
        )
    }

    /// The refusal a transaction's error answers.
    async fn failed(
        &self,
        mutation: Mutation,
        error: permguard_host::operations::mutation::MutationError<CatalogError>,
    ) -> Refusal {
        use permguard_host::operations::mutation::MutationError;

        match error {
            MutationError::Refused(error) => self.refused(mutation.refused, error).await,
            MutationError::IdempotencyConflict(detail) => ApiError::new(
                ErrorClass::Conflict,
                codes::iam::IDEMPOTENCY_CONFLICT,
                detail,
            )
            .into(),
            // The same change in flight (BUG-0169): retried once the first has answered, it
            // learns that answer.
            MutationError::InFlight(detail) => ApiError::new(
                ErrorClass::Unavailable,
                codes::host::REQUEST_IN_FLIGHT,
                detail,
            )
            .into(),
            MutationError::AuditUnavailable(detail) => ApiError::new(
                ErrorClass::Unavailable,
                codes::host::AUDIT_UNAVAILABLE,
                "the change was not made: its audit record could not be written",
            )
            .with_internal(detail)
            .into(),
            MutationError::Unrecorded(detail) => crate::unrecorded(detail).into(),
            MutationError::Indeterminate(error) => crate::unrecorded(error).into(),
            MutationError::Unavailable(detail) => ApiError::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                "the catalog's mutation journal could not be written: nothing was changed",
            )
            .with_internal(detail)
            .into(),
            // A backup barrier (WP-7.8): the same request succeeds once the backup ends.
            MutationError::Quiesced(detail) => ApiError::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                format!("{detail}; nothing was changed"),
            )
            .into(),
        }
    }

    /// Whether `actor` may do `operation` on exactly `resource`.
    pub fn authorize(
        &self,
        actor: &permguard_core::authz::Actor,
        operation: &str,
        resource: &permguard_core::authz::Resource,
    ) -> Result<(), Refusal> {
        self.authorization
            .authorize(actor, operation, resource)
            .map_err(Into::into)
    }

    /// The gate every call of this catalog passes: the call's resource checked before the zone is
    /// read ([`gate`]).
    fn gate(&self) -> gate::Gate<'_> {
        gate::Gate {
            authorization: &self.authorization,
            catalog: self.catalog.as_ref(),
            fences: &self.fences,
            step: gate::Step::Ordinary,
        }
    }

    /// The zone `zone` names, by id or by name, once `actor` is authorized for `operation` on it.
    pub(crate) fn resolve_zone(
        &self,
        actor: &permguard_core::authz::Actor,
        operation: &str,
        zone: ZoneRef<'_>,
    ) -> Result<Zone, Refusal> {
        self.gate().zone(actor, operation, zone, gate::Reach::Zone)
    }

    /// [`Self::resolve_zone`] for the zone's deletion, a step of a tenant's deletion sequence,
    /// which a fence `deleting` serves.
    pub(crate) fn resolve_zone_for_deletion(
        &self,
        actor: &permguard_core::authz::Actor,
        operation: &str,
        zone: ZoneRef<'_>,
    ) -> Result<Zone, Refusal> {
        gate::Gate {
            step: gate::Step::Deletion,
            ..self.gate()
        }
        .zone(actor, operation, zone, gate::Reach::Zone)
    }

    /// [`Self::resolve_ledger`] for the ledger's deletion, a step of a tenant's deletion sequence.
    pub(crate) fn resolve_ledger_for_deletion(
        &self,
        actor: &permguard_core::authz::Actor,
        operation: &str,
        zone: ZoneRef<'_>,
        ledger: &str,
    ) -> Result<(Zone, Ledger), Refusal> {
        gate::Gate {
            step: gate::Step::Deletion,
            ..self.gate()
        }
        .ledger(actor, operation, zone, ledger)
    }

    /// The zone `zone` names, once `actor` is authorized for `operation` on something in it, to
    /// list its ledgers: the zone itself need not be granted, a grant on one of its ledgers is
    /// enough to name it. A listing, which `deleting` serves as a step of the deletion sequence.
    pub(crate) fn resolve_zone_for_children(
        &self,
        actor: &permguard_core::authz::Actor,
        operation: &str,
        zone: ZoneRef<'_>,
    ) -> Result<Zone, Refusal> {
        gate::Gate {
            step: gate::Step::Listing,
            ..self.gate()
        }
        .zone(actor, operation, zone, gate::Reach::Within)
    }

    /// [`Self::resolve_zone`] for a get of the zone, its names and ids: a listing, which `deleting`
    /// serves as a step of the deletion sequence.
    pub(crate) fn resolve_zone_listed(
        &self,
        actor: &permguard_core::authz::Actor,
        operation: &str,
        zone: ZoneRef<'_>,
    ) -> Result<Zone, Refusal> {
        gate::Gate {
            step: gate::Step::Listing,
            ..self.gate()
        }
        .zone(actor, operation, zone, gate::Reach::Zone)
    }

    /// [`Self::resolve_ledger`] for a get of the ledger, its names and ids: a listing, which
    /// `deleting` serves as a step of the deletion sequence.
    pub(crate) fn resolve_ledger_listed(
        &self,
        actor: &permguard_core::authz::Actor,
        operation: &str,
        zone: ZoneRef<'_>,
        ledger: &str,
    ) -> Result<(Zone, Ledger), Refusal> {
        gate::Gate {
            step: gate::Step::Listing,
            ..self.gate()
        }
        .ledger(actor, operation, zone, ledger)
    }

    /// The zone and the ledger they name, by id or by name, once `actor` is authorized for
    /// `operation` on that ledger exactly.
    pub(crate) fn resolve_ledger(
        &self,
        actor: &permguard_core::authz::Actor,
        operation: &str,
        zone: ZoneRef<'_>,
        ledger: &str,
    ) -> Result<(Zone, Ledger), Refusal> {
        self.gate().ledger(actor, operation, zone, ledger)
    }
}

impl CatalogFacade {
    /// The `witnessed` of a change this facade just committed (`req1-iam-community.md` Restore and
    /// clone, `regulated`): `true` only once the Audit Plane, on another Host, acknowledged it;
    /// waited for off the caller's task, at most `permguard_host::audit::witness::BOUND`.
    pub async fn witnessed(&self) -> bool {
        let Some(witness) = self.witness.clone() else {
            return false;
        };
        tokio::task::spawn_blocking(move || witness.witnessed())
            .await
            .unwrap_or(false)
    }

    /// Sets the holdings gauges from what the catalog actually holds — read
    /// back rather than incremented, so the gauges cannot drift from disk.
    /// Called at composition and after every mutation, so its cost is the
    /// backend's one count, never a read per zone (BUG-0484).
    pub fn refresh_holdings(&self) {
        if !self.metrics.is_recording() {
            return;
        }
        let Ok((zones, ledgers)) = self.catalog.holdings() else {
            return;
        };
        self.metrics.set(&ZONES, &[], zones as f64);
        self.metrics.set(&LEDGERS, &[], ledgers as f64);
    }

    /// Records one administrative action against the trail, when the build keeps one.
    ///
    /// A failed record does not undo the mutation, which is already the fact, and is not answered
    /// as a success either: the caller is told `mutation_unrecorded` and reads the state before it
    /// retries (owner decision of 2026-10-07). `TODO(WP-17)`: the catalog's mutations become
    /// operations of the Host's security-mutation transaction (WP-3.6).
    pub async fn record(&self, action: &'static str, target: &str) -> Result<(), ApiError> {
        // Every record is a mutation that happened: count it and refresh the
        // holdings gauges here, the one place all mutations pass through.
        // A refusal put on the trail (`audit.refusals`) arrives here too,
        // already counted by `refused` — skip it or it counts twice.
        if !action.ends_with(".refused") {
            self.metrics.count(
                &OPERATIONS,
                &[(labels::ACTION, action), (labels::OUTCOME, "ok")],
            );
            self.refresh_holdings();
        }

        let Some(recorder) = &self.recorder else {
            return Ok(());
        };

        recorder
            .record_on(action, Subject::System("control-plane"), target)
            .await
            .map_err(|error| {
                tracing::error!(
                    event.name = "catalog.audit_failed",
                    component = "control-plane",
                    action = action,
                    error = %error,
                    "the catalog change was made and its audit record was not"
                );
                crate::unrecorded(error)
            })
    }
}

impl CatalogFacade {
    /// Settles one refused operation: maps the error, and — when the deployment asked for denied
    /// attempts on the record — writes `<operation>.refused` to the trail first.
    ///
    /// Only the caller-caused classes are trail material even then: an `internal` failure is a
    /// fault of ours, already in the operational log at full fidelity, and a trail entry saying
    /// "we broke" attests to nothing about anybody's conduct.
    pub async fn refused(&self, operation: &'static str, error: CatalogError) -> Refusal {
        self.metrics.count(
            &OPERATIONS,
            &[(labels::ACTION, operation), (labels::OUTCOME, "refused")],
        );
        let refusal = catalog_refusal(error);

        if let Refusal::Api(error) = &refusal
            && self.audit_refusals
            && matches!(
                error.class(),
                ErrorClass::Validation | ErrorClass::Conflict | ErrorClass::NotFound
            )
        {
            // A refusal changed nothing: its record failing is said in the log, not answered.
            let _ = self.record(operation, error.code()).await;
        }

        refusal
    }
}

/// Translates the catalog's vocabulary into the API's — the one place the two meet.
///
/// The safe sentence and the internal detail are separated here: what the store said about paths
/// and files is operator material, attached as internal detail and disclosed only where the
/// deployment allows it. A write the tenant's fence did not serve where it committed is refused as
/// the fence refuses every call it does not serve, `tenant_fenced`.
pub(crate) fn catalog_refusal(error: CatalogError) -> Refusal {
    let error = match &error {
        CatalogError::Fenced(fenced) => return fenced.refusal().into(),
        CatalogError::NotFound { kind, selector } => ApiError::new(
            ErrorClass::NotFound,
            codes::common::NOT_FOUND,
            format!("no {kind} answers to `{selector}`"),
        ),
        CatalogError::NameTaken { name, scope } => ApiError::new(
            ErrorClass::Conflict,
            codes::catalog::NAME_TAKEN,
            format!("the name `{name}` is already taken in {scope}"),
        ),
        // A deleted tenant's tombstone refuses every new zone of it (Tenants on the volume).
        CatalogError::TenantDeleted { tenant } => ApiError::new(
            ErrorClass::Conflict,
            codes::iam::TENANT_DELETED,
            format!(
                "the tenant `{tenant}` was deleted on this Control Plane: no zone is created \
                 under it again"
            ),
        ),
        CatalogError::TenantHoldsZones { tenant, zones } => ApiError::new(
            ErrorClass::Conflict,
            codes::iam::DELETION_INCOMPLETE,
            format!("the tenant `{tenant}` still holds {zones} zone(s): delete them first"),
        ),
        CatalogError::NotEmpty { zone, ledgers } => ApiError::new(
            ErrorClass::Conflict,
            codes::catalog::ZONE_NOT_EMPTY,
            format!("the zone `{zone}` still holds {ledgers} ledger(s): delete them first"),
        ),
        CatalogError::InvalidName { name, detail } => ApiError::new(
            ErrorClass::Validation,
            codes::catalog::INVALID_NAME,
            format!("`{name}` is not a name this catalog accepts: {detail}"),
        ),
        CatalogError::RevisionConflict {
            kind,
            selector,
            current,
        } => ApiError::new(
            ErrorClass::Conflict,
            codes::catalog::REVISION_CONFLICT,
            format!(
                "the {kind} `{selector}` is at revision {current}, not the one this change \
                 expected: read it again and retry"
            ),
        ),
        // Refused before anything was written (BUG-0345): a retry once space returns is served.
        CatalogError::Refused { detail } => ApiError::new(
            ErrorClass::Unavailable,
            codes::common::UNAVAILABLE,
            "the catalog's storage refused the write, below its floor or past its quota: nothing \
             was changed",
        )
        .with_internal(detail.clone()),
        // The database did not answer (BUG-0452): a retry later is served.
        CatalogError::Unavailable { detail } => ApiError::new(
            ErrorClass::Unavailable,
            codes::common::UNAVAILABLE,
            "the catalog store does not answer: retrying later is reasonable",
        )
        .with_internal(detail.clone()),
        CatalogError::Backend { detail } => {
            // The generic sentence is the wire's; the detail — which may name paths — is the log's.
            ApiError::new(
                ErrorClass::Internal,
                codes::catalog::CATALOG_FAILED,
                "the catalog store failed",
            )
            .with_internal(detail.clone())
        }
    };
    error.into()
}

/// [`catalog_refusal`] for a read, answered as an API error: a read holds no fence, so the
/// catalog never refuses one as fenced, and a store that did failed its contract.
pub(crate) fn api_error(error: CatalogError) -> ApiError {
    match catalog_refusal(error) {
        Refusal::Api(error) | Refusal::Conflict { error, .. } => error,
        Refusal::Denied(denial) => ApiError::new(
            ErrorClass::Internal,
            codes::catalog::CATALOG_FAILED,
            "the catalog store failed",
        )
        .with_internal(denial.to_string()),
    }
}

#[cfg(test)]
mod recovery_tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use crate::catalog::Catalog;
    use crate::catalog::files::FileCatalog;
    use permguard_core::Selector;
    use permguard_host::operations::mutation::Domain as _;
    use permguard_host_core::ids::OperationId;

    use super::CatalogDomain;

    /// A ledger's creation left open in a zone that was deleted since: the zone holds no trace of
    /// it, which is an answer. Recovery records the creation failed and goes on; it does not stop
    /// at every start for a zone that will never read.
    #[test]
    fn a_creation_left_open_in_a_zone_that_is_gone_is_answered_not_applied() {
        let root = std::env::temp_dir().join(format!(
            "permguard-catalog-recovery-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let catalog: Arc<dyn Catalog> = Arc::new(FileCatalog::new(root.join("zones")));
        let zone = catalog
            .create_zone("delivery", permguard_core::identifier::Tenant::Platform)
            .expect("a zone");
        let domain = CatalogDomain {
            catalog: Arc::clone(&catalog),
        };
        let operation = OperationId::from_bytes([7; 16]);
        let target = format!("ledger-new/{}", zone.id);
        assert_eq!(
            domain.observe(&operation, Some(&target)),
            Ok(None),
            "a zone that holds no ledger of the operation"
        );
        catalog
            .delete_zone(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(zone.id),
            )
            .expect("deleted");
        assert_eq!(
            domain.observe(&operation, Some(&target)),
            Ok(None),
            "a zone that is gone is an answer, never a catalog that does not read"
        );
    }
}
