// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Zones and the ledgers inside them: what they are, and the contract for keeping them.
//!
//! A **zone** is the isolation boundary — the tenant. A **ledger** is a named container inside a
//! zone; what a ledger *holds* is deliberately not decided here yet, so its record carries identity
//! and nothing else. Both are identified two ways, and the distinction is load-bearing:
//!
//! * the **id** is a GUID, minted by the store, permanent, and what other records should reference;
//! * the **name** is for people and command lines, unique in its scope — zone names across the
//!   deployment, ledger names within their zone — and free to change without anything dangling.
//!
//! # Why names are this strict
//!
//! `a-z`, `0-9`, `-` and `_`; a letter first, an alphanumeric last, three to sixty-three long.
//! Every one of those characters is unreserved in RFC 3986, so a name travels through a URL path,
//! a query string or a header with no encoding, ever — and what you read in a log is byte-for-byte
//! what was typed. Uppercase is refused rather than folded: a name that silently changes under
//! somebody's hands is worse than an error. A name shaped like a GUID is refused too, because
//! anything accepting "name or id" must never have to guess which one it was handed.

#[cfg(any(test, feature = "test-support"))]
pub mod suite;

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::identifier::{HostId, LedgerId, Tenant, Uuid, ZoneId, host_id};

/// The shortest and longest a name may be.
const NAME_SHORTEST: usize = 3;
const NAME_LONGEST: usize = 63;

/// One zone, as every interface answers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone {
    /// The permanent identity, a GUID minted at creation.
    pub id: ZoneId,
    /// The human name, unique across the deployment, free to change.
    pub name: String,
    /// The tenant the zone belongs to, given at its creation and never changed: `platform`
    /// unless an Account ID was named (`req1-iam-community.md`, Partitions and tenants, Data has a
    /// tenant). Always written: a record that names none is refused, never read as anyone's.
    pub tenant: Tenant,
    /// When it was created, seconds since the Unix epoch.
    pub created_at: u64,
    /// When it last changed.
    pub updated_at: u64,
    /// The record's revision, 1 at creation and one more at each mutation: what a mutation's
    /// `expected_revision` is compared with (WP-7.3a). A record written before reads as 1.
    #[serde(default = "first_revision")]
    pub revision: u64,
    /// The WP-3.6 operation that last wrote the record, what recovery reads (WP-7.3a). Kept by
    /// the store, never answered on the wire: see [`Zone::public`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
}

impl Zone {
    /// The record as every interface answers it: without the operation that wrote it.
    #[must_use]
    pub fn public(mut self) -> Self {
        self.operation = None;
        self
    }
}

/// One ledger, inside one zone.
///
/// Identity only, on purpose: what a ledger holds is a design still being made, and a field shipped
/// now is a field to be compatible with forever.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    /// The permanent identity, a GUID minted at creation.
    pub id: LedgerId,
    /// The zone this ledger belongs to, by id.
    pub zone_id: ZoneId,
    /// The human name, unique within the zone.
    pub name: String,
    /// The ref this ledger considers its default line, `main` unless said
    /// otherwise. A reference, never a copy: the head digest lives only in
    /// the ledger's own `refs/<name>`, and anything showing a head reads it
    /// through the ref — one source of truth, no second head to drift.
    #[serde(default = "default_ref")]
    pub default_ref: String,
    /// When it was created, seconds since the Unix epoch.
    pub created_at: u64,
    /// When it last changed.
    pub updated_at: u64,
    /// The record's revision, as [`Zone::revision`].
    #[serde(default = "first_revision")]
    pub revision: u64,
    /// The WP-3.6 operation that last wrote the record, as [`Zone::operation`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// Whether the ledger takes pushes (WP-7.3b): a record written before reads as active.
    #[serde(default)]
    pub state: LedgerState,
    /// Where a re-homed ledger came from (WP-7.10): the export it was imported from, recorded at
    /// its creation and never changed. Absent on a ledger created here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    /// Whether the re-home that created the ledger has not filled it yet (BUG-0390): a head its
    /// provenance names is not kept as a root, the last thing a re-home writes. Told by the
    /// Control Plane from the ledger's store when it answers the record, never kept by a catalog,
    /// which reads every record as `false`; answered only when `true`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub import_incomplete: bool,
}

/// The export a re-homed ledger was imported from (WP-7.10): its genesis names the source, never
/// the source's authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// `sha256:` over the export manifest's COSE_Sign1 bytes.
    pub manifest_digest: String,
    /// The source Host, 32 lowercase hex characters.
    #[serde(with = "host_id::hex")]
    pub source_host_id: HostId,
    pub source_zone_id: ZoneId,
    pub source_ledger_id: LedgerId,
    /// When the source exported it, seconds since the Unix epoch.
    pub exported_at: u64,
    /// The source's refs and the heads they named, which the ledger keeps as roots (BUG-0185): a
    /// checkout of the ledger before its first push starts from the head of its ref, and that
    /// push continues the imported history. Empty on a ledger re-homed before they were recorded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heads: Vec<ImportedHead>,
}

/// One ref of a re-homed ledger's source and the head it named at the export (BUG-0185).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedHead {
    #[serde(rename = "ref")]
    pub r#ref: String,
    /// The head commit, `sha256:` and 64 lowercase hex characters.
    pub head: String,
}

/// A ledger's state (WP-7.3b, owner decision of 2026-10-21): an archived ledger stays readable,
/// pulled and mirrored, and refuses a push.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LedgerState {
    #[default]
    Active,
    Archived,
}

impl LedgerState {
    /// The name the wire carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Archived => "archived",
        }
    }
}

impl Ledger {
    /// The record as every interface answers it: without the operation that wrote it.
    #[must_use]
    pub fn public(mut self) -> Self {
        self.operation = None;
        self
    }
}

/// What a deleted zone or ledger leaves (WP-7.3b, owner decision of 2026-10-21): its id, never
/// minted again, the name it had, when it went, the revision it was deleted at, and the WP-3.6
/// operation that deleted it, for recovery. Never on the wire in 7.3b.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    /// The id of the zone, or of the ledger where `zone_id` names its zone.
    pub id: Uuid,
    /// The zone a deleted ledger belonged to; absent for a zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<ZoneId>,
    pub name: String,
    pub deleted_at: u64,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// The tenant a deleted zone or ledger was of, what `gc tenant` removes with it; always
    /// written, a tombstone that names none refused.
    pub tenant: Tenant,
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

/// The revision a record is born at, and one written before revisions existed reads as.
pub const FIRST_REVISION: u64 = 1;

fn first_revision() -> u64 {
    FIRST_REVISION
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
    pub call: crate::fence::FencedCall,
}

impl Write<'_> {
    /// Whether a record at `revision` is the one this write expects.
    pub fn admits(&self, revision: u64) -> bool {
        self.expected_revision
            .is_none_or(|expected| expected == revision)
    }
}

/// The ref a ledger starts life pointing at, and one written before refs were named reads as.
pub const DEFAULT_REF: &str = "main";

fn default_ref() -> String {
    DEFAULT_REF.to_owned()
}

/// The id of what a catalog holds, a zone or a ledger: what a [`Selector`] of that kind refers by.
pub trait CatalogId: Copy + fmt::Display {
    /// The id `uuid` is.
    fn from_uuid(uuid: Uuid) -> Self;
}

impl CatalogId for ZoneId {
    fn from_uuid(uuid: Uuid) -> Self {
        Self::from_uuid(uuid)
    }
}

impl CatalogId for LedgerId {
    fn from_uuid(uuid: Uuid) -> Self {
        Self::from_uuid(uuid)
    }
}

/// A zone (`Selector<ZoneId>`) or a ledger (`Selector<LedgerId>`) as somebody referred to it: by
/// id, or by name.
///
/// Parsing is what keeps "name or id" unambiguous: a GUID-shaped value is an id, everything else is
/// a name — and names shaped like GUIDs cannot be created, so the rule never guesses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector<I> {
    /// Referred to by its GUID.
    Id(I),
    /// Referred to by its name.
    Name(String),
}

impl<I: CatalogId> Selector<I> {
    /// Reads a reference the way every interface does. An id is read in either case, and is one
    /// id: what a [`Uuid`] reads is the lower case alone.
    pub fn parse(value: &str) -> Self {
        let value = value.trim();

        match is_guid_shaped(value)
            .then(|| Uuid::parse(&value.to_ascii_lowercase()))
            .flatten()
        {
            Some(uuid) => Self::Id(I::from_uuid(uuid)),
            None => Self::Name(value.to_owned()),
        }
    }
}

/// What was written, for an error message that quotes it back.
impl<I: fmt::Display> fmt::Display for Selector<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(id) => id.fmt(f),
            Self::Name(name) => f.write_str(name),
        }
    }
}

/// Checks that `name` is a name this catalog accepts, and says exactly what is wrong when not.
pub fn validate_name(name: &str) -> Result<(), CatalogError> {
    let refused = |detail: &str| {
        Err(CatalogError::InvalidName {
            name: name.to_owned(),
            detail: detail.to_owned(),
        })
    };

    if name.len() < NAME_SHORTEST || name.len() > NAME_LONGEST {
        return refused(&format!(
            "it must be between {NAME_SHORTEST} and {NAME_LONGEST} characters"
        ));
    }

    if !name.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
    }) {
        // Named precisely: the most common mistake is an uppercase letter, and "invalid character"
        // sends someone hunting for a symbol that is not there.
        if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return refused("uppercase is refused rather than converted: use lowercase");
        }

        return refused("only a-z, 0-9, `-` and `_` are accepted");
    }

    if !name.as_bytes()[0].is_ascii_lowercase() {
        return refused("it must start with a letter");
    }

    let last = name.as_bytes()[name.len() - 1];
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return refused("it must end with a letter or a digit");
    }

    if is_guid_shaped(name) {
        return refused("it is shaped like an id, and a name must never be mistakable for one");
    }

    Ok(())
}

/// Whether `value` has the 8-4-4-4-12 hexadecimal shape of a GUID, in either case.
pub fn is_guid_shaped(value: &str) -> bool {
    Uuid::parse(&value.to_ascii_lowercase()).is_some()
}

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
    Fenced(crate::fence::Fenced),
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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn test_what_a_name_may_be() {
        for good in ["abc", "delivery-authz", "zone_2", "a1", "a-b_c9"] {
            if good.len() >= NAME_SHORTEST {
                assert!(validate_name(good).is_ok(), "refused {good:?}");
            }
        }

        for (bad, why) in [
            ("ab", "too short"),
            (&"a".repeat(64), "too long"),
            ("Pharma", "uppercase"),
            ("has space", "space"),
            ("caffè", "non-ascii"),
            ("-abc", "starts with dash"),
            ("1abc", "starts with digit"),
            ("abc-", "ends with dash"),
            ("abc_", "ends with underscore"),
            ("a.b.c", "dot"),
            ("a/b", "slash"),
            ("00000000-0000-7000-8000-000000000000", "guid-shaped"),
        ] {
            assert!(validate_name(bad).is_err(), "accepted {why}: {bad:?}");
        }
    }

    #[test]
    fn test_a_reference_is_an_id_or_a_name_and_never_a_guess() {
        let id = ZoneId::parse("0198f2a0-1234-7abc-8def-0123456789ab").expect("a zone's id");
        assert_eq!(
            Selector::<ZoneId>::parse("0198f2a0-1234-7abc-8def-0123456789ab"),
            Selector::Id(id)
        );
        // Ids are compared case-insensitively by lowering at the door.
        assert_eq!(
            Selector::<ZoneId>::parse("0198F2A0-1234-7ABC-8DEF-0123456789AB"),
            Selector::Id(id)
        );
        assert_eq!(
            Selector::<ZoneId>::parse("delivery-authz"),
            Selector::Name("delivery-authz".to_owned())
        );
        // 36 characters but not hex in the right places: a name.
        assert_eq!(
            Selector::<ZoneId>::parse("zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"),
            Selector::Name("zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz".to_owned())
        );
    }
}
