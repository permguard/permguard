// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The contract of the catalog: what keeps zones and ledgers, on whatever backend, what a write of it
//! is held to, and every way it can refuse.

use std::fmt;

use permguard_core::catalog::{Ledger, LedgerState, Provenance, Selector, Tombstone, Zone};
use permguard_core::identifier::{LedgerId, Tenant, ZoneId};
use serde::{Deserialize, Serialize};

/// The contract for keeping zones and ledgers.
///
/// Synchronous on purpose: every operation is a handful of small files, and the callers that need
/// async wrap it the way they wrap every other blocking collaborator. Implementations must make
/// each method atomic against concurrent callers — creating two zones with one name from two
/// threads must fail for exactly one of them.
///
/// Every zone is of one tenant, and every call that names a zone names its tenant: a catalog
/// keeps each tenant's zones apart and reads only that tenant's (`req1-iam-community.md`, Tenants
/// on the volume), so a zone of another tenant is, to that call, a zone that does not exist.
pub trait Catalog: Send + Sync {
    /// Names the implementation, for records.
    fn name(&self) -> &'static str;

    /// Creates a zone of `tenant`. Fails with [`CatalogError::NameTaken`] when the name exists.
    fn create_zone(&self, name: &str, tenant: Tenant) -> Result<Zone, CatalogError> {
        self.create_zone_with(name, tenant, &Write::default())
    }

    /// Creates a zone of `tenant`, held to `write` (WP-7.3a). Which tenant may hold a zone is the
    /// Control Plane's to check; the store keeps the one it is given.
    fn create_zone_with(
        &self,
        name: &str,
        tenant: Tenant,
        write: &Write<'_>,
    ) -> Result<Zone, CatalogError>;

    /// The tenants this catalog holds a zone of, each once: what a listing across tenants walks,
    /// one tenant at a time.
    fn tenants(&self) -> Result<Vec<Tenant>, CatalogError>;

    /// Lists `tenant`'s zones, ordered by creation.
    fn list_zones(&self, tenant: Tenant) -> Result<Vec<Zone>, CatalogError>;

    /// Lists every tenant's zones, by their creation time: one tenant's listing for each tenant
    /// the catalog holds, never a read across them.
    fn all_zones(&self) -> Result<Vec<Zone>, CatalogError> {
        let mut zones = Vec::new();
        for tenant in self.tenants()? {
            zones.extend(self.list_zones(tenant)?);
        }
        zones.sort_by_key(|zone| (zone.created_at, zone.id));
        Ok(zones)
    }

    /// Returns `tenant`'s zone a selector refers to.
    fn get_zone(&self, tenant: Tenant, zone: &Selector<ZoneId>) -> Result<Zone, CatalogError>;

    /// Renames a zone. The id never changes; that is what it is for.
    fn rename_zone(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        name: &str,
    ) -> Result<Zone, CatalogError> {
        self.rename_zone_with(tenant, zone, name, &Write::default())
    }

    /// Renames a zone, held to `write` (WP-7.3a).
    fn rename_zone_with(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        name: &str,
        write: &Write<'_>,
    ) -> Result<Zone, CatalogError>;

    /// Deletes a zone. Fails with [`CatalogError::NotEmpty`] while it still holds ledgers:
    /// deleting a tenant's containers should never be a side effect of a one-line command.
    fn delete_zone(&self, tenant: Tenant, zone: &Selector<ZoneId>) -> Result<Zone, CatalogError> {
        self.delete_zone_with(tenant, zone, &Write::default())
    }

    /// Deletes a zone, held to `write` (WP-7.3a).
    fn delete_zone_with(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        write: &Write<'_>,
    ) -> Result<Zone, CatalogError>;

    /// Creates a ledger inside a zone.
    fn create_ledger(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        name: &str,
    ) -> Result<Ledger, CatalogError> {
        self.create_ledger_with(tenant, zone, name, &Write::default())
    }

    /// Creates a ledger inside a zone, held to `write` (WP-7.3a).
    fn create_ledger_with(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        name: &str,
        write: &Write<'_>,
    ) -> Result<Ledger, CatalogError>;

    /// Lists a zone's ledgers, ordered by creation.
    fn list_ledgers(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
    ) -> Result<Vec<Ledger>, CatalogError>;

    /// How many zones and ledgers the catalog holds: what the holdings gauges report after every
    /// change. By default each zone's ledgers are listed, which a local catalog answers from its
    /// directories; a backend that pays a round trip per zone counts in one (BUG-0484).
    fn holdings(&self) -> Result<(usize, usize), CatalogError> {
        let zones = self.all_zones()?;
        let mut ledgers = 0;
        for zone in &zones {
            ledgers += self
                .list_ledgers(zone.tenant, &Selector::Id(zone.id))?
                .len();
        }
        Ok((zones.len(), ledgers))
    }

    /// Returns the ledger a selector refers to, inside a zone.
    fn get_ledger(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        ledger: &Selector<LedgerId>,
    ) -> Result<Ledger, CatalogError>;

    /// Renames a ledger within its zone.
    fn rename_ledger(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        ledger: &Selector<LedgerId>,
        name: &str,
    ) -> Result<Ledger, CatalogError> {
        self.rename_ledger_with(tenant, zone, ledger, name, &Write::default())
    }

    /// Renames a ledger within its zone, held to `write` (WP-7.3a).
    fn rename_ledger_with(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        ledger: &Selector<LedgerId>,
        name: &str,
        write: &Write<'_>,
    ) -> Result<Ledger, CatalogError>;

    /// Deletes a ledger.
    fn delete_ledger(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        ledger: &Selector<LedgerId>,
    ) -> Result<Ledger, CatalogError> {
        self.delete_ledger_with(tenant, zone, ledger, &Write::default())
    }

    /// Deletes a ledger, held to `write` (WP-7.3a): its tombstone is written and the id is never
    /// minted again, and what the ledger holds stays on disk (WP-7.3b).
    fn delete_ledger_with(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        ledger: &Selector<LedgerId>,
        write: &Write<'_>,
    ) -> Result<Ledger, CatalogError>;

    /// The tombstone `tenant`'s deleted zone left, by its id (WP-7.3b); `None` for an id never
    /// deleted.
    fn zone_tombstone(
        &self,
        tenant: Tenant,
        zone_id: ZoneId,
    ) -> Result<Option<Tombstone>, CatalogError> {
        let _ = (tenant, zone_id);
        Ok(None)
    }

    /// The tombstone a deleted ledger of `tenant` left, by its ids (WP-7.3b).
    fn ledger_tombstone(
        &self,
        tenant: Tenant,
        zone_id: ZoneId,
        ledger_id: LedgerId,
    ) -> Result<Option<Tombstone>, CatalogError> {
        let _ = (tenant, zone_id, ledger_id);
        Ok(None)
    }

    /// The tombstones of `tenant`'s deleted zones: what its deletion removes the ledgers of.
    fn zone_tombstones(&self, tenant: Tenant) -> Result<Vec<Tombstone>, CatalogError> {
        let _ = tenant;
        Ok(Vec::new())
    }

    /// The tombstone a deleted tenant left (Tenants on the volume); `None` for a tenant never
    /// deleted on this Control Plane.
    fn tenant_tombstone(&self, tenant: Tenant) -> Result<Option<TenantTombstone>, CatalogError> {
        let _ = tenant;
        Ok(None)
    }

    /// Deletes `tombstone.tenant`, held to `write`: its tombstone is kept, in the mutation domain
    /// of the zones and never under the tenant's own records, and from then no zone is created
    /// under it. Refused [`CatalogError::TenantHoldsZones`] while the catalog holds a zone of it;
    /// a tenant already deleted is answered with the tombstone it holds, nothing written.
    fn delete_tenant_with(
        &self,
        tombstone: &TenantTombstone,
        write: &Write<'_>,
    ) -> Result<TenantTombstone, CatalogError> {
        let _ = (tombstone, write);
        Err(CatalogError::backend(
            "this catalog keeps no tenant's deletion",
        ))
    }

    /// Removes every record the catalog keeps of `tenant` but its tombstone, once the tenant is
    /// deleted: the tombstones of its zones and ledgers and the marks of their names
    /// (`req1-iam-community.md`, Tenants on the volume, step 6). Refused unless the tenant's
    /// tombstone is kept; a catalog that keeps them in the tenant's directory removes them with it.
    fn remove_tenant(&self, tenant: Tenant) -> Result<(), CatalogError> {
        let _ = tenant;
        Err(CatalogError::backend(
            "this catalog keeps no tenant's deletion",
        ))
    }

    /// Writes `change` back, a zone's change `restore reconcile` replays, with the operation
    /// `write` names: each write states the result, so a replay run again leaves the same
    /// catalog. A creation of a zone this catalog holds, or whose tombstone it holds, writes
    /// nothing; a rename of a zone deleted since writes nothing; a deletion tombstones the zone
    /// and every ledger it still holds. Refused when the change contradicts the catalog: a name
    /// another zone holds, or a zone neither held nor deleted. By default a catalog replays none.
    fn replay_zone(&self, change: &ReplayedZone, write: &Write<'_>) -> Result<(), CatalogError> {
        let _ = (change, write);
        Err(CatalogError::backend("this catalog replays no zone"))
    }

    /// Archives or restores a ledger, held to `write` (WP-7.3b). A ledger already in `state` is
    /// answered as it stands: nothing is written and its revision does not move (BUG-0147).
    fn set_ledger_state_with(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        ledger: &Selector<LedgerId>,
        state: LedgerState,
        write: &Write<'_>,
    ) -> Result<Ledger, CatalogError>;
}

/// What a mutation of the catalog is held to (WP-7.3a): the revision it expects the record at,
/// refused as [`CatalogError::RevisionConflict`] otherwise, the WP-3.6 operation that writes it,
/// kept in the record for recovery, and the tenant's fence it must be served by where it commits.
/// The default holds it to nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Write<'a> {
    pub expected_revision: Option<u64>,
    pub operation: Option<&'a str>,
    /// For a create: the provenance of a re-homed ledger (WP-7.10).
    pub provenance: Option<&'a Provenance>,
    /// The fence the write is held to, refused as [`CatalogError::Fenced`] otherwise.
    pub fence: Option<WriteFence>,
}

/// The tenant's fence a catalog write is held to where it commits (`req1-iam-community.md`,
/// Tenants): the tenant it writes and what it is to a fence. A backend whose fences share its
/// transactions, `postgresql-s3`, reads the fence in the write's own and holds it there until the
/// write commits, so a write served under one state never commits after a change of it; on a
/// volume the Control Plane holds the fence around the write instead (`FenceStore::hold_for_write`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteFence {
    pub tenant: Tenant,
    pub call: permguard_core::fence::FencedCall,
}

impl Write<'_> {
    /// Whether a record at `revision` is the one this write expects.
    pub fn admits(&self, revision: u64) -> bool {
        self.expected_revision
            .is_none_or(|expected| expected == revision)
    }
}

/// What a deleted tenant leaves in a Control Plane's catalog (`req1-iam-community.md`, Tenants on
/// the volume): written by `gc tenant run`, a security mutation, it refuses every zone created
/// under the tenant from then (`tenant_deleted`) and keeps the fence's last generation and every
/// participant replica's record, cleaned, or excluded with its barrier, who stated it and when,
/// never under the tenant's own directories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantTombstone {
    pub tenant: Tenant,
    pub deleted_at: u64,
    /// The fence's last generation.
    pub generation: u64,
    /// The fence's record of every participant, whole, in the JSON the Control Plane keeps it in.
    pub participants: String,
    /// The operation that deleted it, for recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
}

/// A zone's change as `restore reconcile` writes it back into a stopped catalog
/// (`req1-iam-community.md` Restore and clone): a creation as an empty zone, a rename as the
/// zone it left, a deletion as a deletion, its ledgers with it. What a ledger holds is the
/// storage's recovery point, never reconciled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayedZone {
    /// The zone as its creation left it: its id, name, tenant and times.
    Created(Zone),
    /// The zone as its rename left it.
    Renamed(Zone),
    /// The tombstone its deletion left.
    Deleted(Tombstone),
}

/// Everything a catalog holds, each record as it was written: what an import carries to another
/// backend at rest (iteration 03, WP-27.6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Exported {
    /// The zones, in the order they are listed.
    pub zones: Vec<Zone>,
    /// The ledgers, each zone's in the order they are listed.
    pub ledgers: Vec<Ledger>,
    /// What every deleted zone and ledger left.
    pub tombstones: Vec<Tombstone>,
    /// The highest revision each zone name reached, by tenant: a zone's name is its tenant's.
    pub zone_names: std::collections::BTreeMap<Tenant, std::collections::BTreeMap<String, u64>>,
    /// The highest revision each ledger name reached, by the id of its zone.
    pub ledger_names: std::collections::BTreeMap<ZoneId, std::collections::BTreeMap<String, u64>>,
    /// The highest revision each path `<zone name>/<ledger name>` reached, by tenant.
    pub ledger_paths: std::collections::BTreeMap<Tenant, std::collections::BTreeMap<String, u64>>,
}

/// Checks that `name` is a name this catalog accepts, and says exactly what is wrong when not.
pub fn validate_name(name: &str) -> Result<(), CatalogError> {
    permguard_core::catalog::validate_name(name).map_err(|detail| CatalogError::InvalidName {
        name: name.to_owned(),
        detail,
    })
}

/// Every way the catalog can refuse, each one an answer a caller can act on.
#[derive(Debug)]
pub enum CatalogError {
    /// The name is already someone else's, in the scope where names are unique.
    NameTaken { name: String, scope: String },
    /// Nothing answers to this reference.
    NotFound {
        kind: &'static str,
        selector: String,
    },
    /// The zone still holds ledgers, and deleting them must be asked for one by one.
    NotEmpty { zone: String, ledgers: usize },
    /// The name breaks the rules names keep.
    InvalidName { name: String, detail: String },
    /// The record is at another revision than the mutation expected: nothing was applied
    /// (WP-7.3a).
    RevisionConflict {
        kind: &'static str,
        selector: String,
        current: u64,
    },
    /// The store refused the write before making it, below its storage floor or past its quota:
    /// nothing of the change was made (BUG-0345).
    Refused { detail: String },
    /// The store did not answer, or not in time: a retry later is reasonable. A write it did not
    /// answer may have been kept all the same (BUG-0452).
    Unavailable { detail: String },
    /// The tenant's fence, read where the write commits, does not serve it: nothing was written.
    Fenced(permguard_core::fence::Fenced),
    /// The tenant was deleted on this Control Plane: its tombstone refuses every new zone of it.
    TenantDeleted { tenant: Tenant },
    /// The tenant still holds zones, which its deletion waits for.
    TenantHoldsZones { tenant: Tenant, zones: usize },
    /// The store itself failed.
    Backend { detail: String },
}

impl CatalogError {
    /// Builds a backend failure from anything that can describe itself.
    pub fn backend(detail: impl fmt::Display) -> Self {
        Self::Backend {
            detail: detail.to_string(),
        }
    }
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NameTaken { name, scope } => {
                write!(f, "the name `{name}` is already taken in {scope}")
            }
            Self::NotFound { kind, selector } => {
                write!(f, "no {kind} answers to `{selector}`")
            }
            Self::NotEmpty { zone, ledgers } => write!(
                f,
                "the zone `{zone}` still holds {ledgers} ledger(s): delete them first"
            ),
            Self::InvalidName { name, detail } => {
                write!(f, "`{name}` is not a name this catalog accepts: {detail}")
            }
            Self::RevisionConflict {
                kind,
                selector,
                current,
            } => write!(
                f,
                "the {kind} `{selector}` is at revision {current}, not the one this change \
                 expected: read it again and retry"
            ),
            Self::Refused { detail } => write!(
                f,
                "the catalog's storage refused the write, so nothing was changed: {detail}"
            ),
            Self::Unavailable { detail } => {
                write!(f, "the catalog store does not answer: {detail}")
            }
            Self::Fenced(fenced) => write!(
                f,
                "the tenant `{}` is fenced `{}`: it serves no such write of it",
                fenced.tenant, fenced.state
            ),
            Self::TenantDeleted { tenant } => write!(
                f,
                "the tenant `{tenant}` was deleted on this Control Plane: no zone is created \
                 under it again"
            ),
            Self::TenantHoldsZones { tenant, zones } => write!(
                f,
                "the tenant `{tenant}` still holds {zones} zone(s): delete them first"
            ),
            Self::Backend { detail } => write!(f, "the catalog store failed: {detail}"),
        }
    }
}

impl std::error::Error for CatalogError {}
