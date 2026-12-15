// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The catalog on the local filesystem: directories named by GUID, indexes that are plain JSON,
//! each tenant's apart from every other's (`req1-iam-community.md`, Tenants on the volume).
//!
//! ```text
//! <root>/tenants/<tenant>/zones.json      what zones the tenant holds — its "database" of zones
//! <root>/tenants/<tenant>/zones/<zone-id>/ledgers.json
//!                                         what ledgers that zone holds
//! <root>/tenants/<tenant>/zones/<zone-id>/ledgers/<ledger-id>/
//!                                         the ledger's own directory, where its objects and refs
//!                                         live; a delete leaves it as it is (WP-7.3b)
//! <root>/tenants/<tenant>/tombstones/zones/<zone-id>.json
//!                                         what a deleted zone left
//! <root>/tenants/<tenant>/zones/<zone-id>/tombstones/<ledger-id>.json
//!                                         what a deleted ledger left
//! <root>/tombstones/tenants/<tenant>.json what a deleted tenant left, never under its directory
//! ```
//!
//! `<root>` is the Plane's data in its space, `spaces/<plane_id>/data/`. A read for a tenant opens
//! that tenant's directory alone, and a listing across tenants walks one tenant's directory after
//! another; deleting a tenant removes its directory whole and keeps its tombstone.
//!
//! # Deletion
//!
//! A delete writes the tombstone first and takes the record out of its index second, so every id
//! that is gone has a tombstone; a tombstone whose id is still indexed is what an interrupted
//! delete left, and the next delete of that record replaces it. A record is deleted when its index
//! does not hold it. Nothing a deleted zone or ledger held is removed: its directory stays for
//! the garbage collection to sweep after retention (WP-7.12), and an id that has a tombstone is
//! never minted again.
//!
//! # How consistency is kept, and what is deliberately not locked
//!
//! Reads never lock. Every index is replaced by writing a sibling and renaming it, so a reader gets
//! the old file or the new one and never half of either — the same discipline `ring.json` already
//! uses. What has to be serialised is the read-check-write of a mutation: two threads creating the
//! name `delivery` must not both find it absent. So mutations take a mutex, and the mutex is scoped to
//! what the mutation can actually damage:
//!
//! * zone mutations share one lock, because zone names are unique across the deployment;
//! * each zone's ledger mutations share a lock *of that zone's own*, because ledger names are unique
//!   only inside it — ledgers in two zones are created in parallel, and neither waits.
//!
//! Where an operation spans both — deleting a zone must prove it holds no ledgers — the zone lock is
//! taken first and the ledger lock second, always in that order, and the facts are re-read after
//! acquiring: the check and the act happen under the same locks or they prove nothing.
//!
//! Two *processes* maintaining one volume is the same question `ring.json` answers the same way:
//! this store has one maintaining process, and a deployment that wants replicas points them at a
//! catalog backed by something that arbitrates.
//!
//! # Ids
//!
//! UUIDv7: the first 48 bits are the creation time in milliseconds, the rest is random. Listing by
//! id is listing by age, which is why the indexes need no ordering of their own.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use permguard_host::storage::write::replace_bytes;
use permguard_host::storage::{Dir, StorageError};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use permguard_core::catalog::{
    Catalog, CatalogError, Exported, FIRST_REVISION, Ledger, LedgerState, ReplayedZone, Selector,
    Tombstone, Write, Zone, is_guid_shaped, validate_name,
};
use permguard_core::identifier::Tenant;

/// What the zone index file is called, beside the zone directories it describes.
const ZONES_FILE: &str = "zones.json";

/// What each zone's ledger index is called, inside the zone's directory.
const LEDGERS_FILE: &str = "ledgers.json";

/// Beside an index, the highest revision each name reached while some record held it
/// (BUG-0146): the zones' names at the catalog's root, a zone's ledgers' names in its directory.
const NAMES_FILE: &str = "names.json";

/// The highest revision a ledger reached under each full path, `<zone name>/<ledger name>`, kept
/// at the root: a zone deleted and recreated, or renamed away and its name reused, starts with
/// no marks of its own, and a ledger created there under an old path must still start above
/// every revision a change addressed to that path could carry (BUG-0146).
const LEDGER_PATHS_FILE: &str = "ledger-paths.json";

/// Where a ledger's own contents will live, under its zone.
const LEDGERS_DIRECTORY: &str = "ledgers";

/// Where tombstones live, at the root for zones and in each zone for its ledgers.
const TOMBSTONES_DIRECTORY: &str = "tombstones";

/// How many ids a create mints before it gives up: one that has a tombstone is minted again.
const MINT_ATTEMPTS: usize = 8;

/// What these operations answer with.
type Result<T> = std::result::Result<T, CatalogError>;

/// The zone index, as it is written to disk.
#[derive(Debug, Serialize, Deserialize)]
struct ZoneIndex {
    /// The format this file is in, so a later version can recognise an earlier one.
    #[serde(default = "one")]
    version: u32,
    #[serde(default)]
    zones: Vec<Zone>,
}

/// The highest revision each name reached while a record held it, kept beside an index.
///
/// A record created under a name starts above it, so the revision a caller read from a record
/// that has since been deleted, or renamed away, never matches its successor under the name: a
/// change that names the record by name with that revision is a conflict, never applied to
/// another record (BUG-0146). Raised when a record leaves a name, by a rename or a delete; never
/// lowered. A separate file, so a build that predates it reads the catalog as before.
#[derive(Debug, Serialize, Deserialize)]
struct NameMarks {
    #[serde(default = "one")]
    version: u32,
    #[serde(default)]
    names: std::collections::BTreeMap<String, u64>,
}

impl Default for NameMarks {
    fn default() -> Self {
        Self {
            version: one(),
            names: std::collections::BTreeMap::new(),
        }
    }
}

/// One zone's ledger index.
#[derive(Debug, Serialize, Deserialize)]
struct LedgerIndex {
    #[serde(default = "one")]
    version: u32,
    #[serde(default)]
    ledgers: Vec<Ledger>,
}

// Not derived: a derive would zero the version, and an empty index is still format one.
impl Default for ZoneIndex {
    fn default() -> Self {
        Self {
            version: one(),
            zones: Vec::new(),
        }
    }
}

impl Default for LedgerIndex {
    fn default() -> Self {
        Self {
            version: one(),
            ledgers: Vec::new(),
        }
    }
}

fn one() -> u32 {
    1
}

pub use permguard_host::spaces::tenants::{
    TENANTS, ZONES, tenant_directory, tenants_in, zone_directory,
};

/// A catalog kept in a directory.
pub struct FileCatalog {
    root: PathBuf,
    /// Serialises zone mutations: names are unique across the deployment, and a tenant's deletion
    /// and the creation of its zones are one mutation domain, so their read-check-write is one
    /// critical section.
    zones_lock: Mutex<()>,
    /// One lock per zone, taken for that zone's ledger mutations and nothing else's.
    ledger_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl FileCatalog {
    /// Builds a catalog over `root`, the Plane's data, creating nothing until something is stored.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            zones_lock: Mutex::new(()),
            ledger_locks: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the directory the catalog lives in.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The lock for one zone's ledger mutations, made on first use.
    fn ledger_lock(&self, zone_id: &str) -> Result<Arc<Mutex<()>>> {
        let mut locks = self
            .ledger_locks
            .lock()
            .map_err(|_| CatalogError::backend("the ledger lock table is poisoned"))?;

        Ok(Arc::clone(locks.entry(zone_id.to_owned()).or_default()))
    }

    fn tenant_directory(&self, tenant: Tenant) -> PathBuf {
        tenant_directory(&self.root, tenant)
    }

    fn zones_path(&self, tenant: Tenant) -> PathBuf {
        self.tenant_directory(tenant).join(ZONES_FILE)
    }

    /// Where the tenant's zones' name marks are kept.
    fn zone_names_path(&self, tenant: Tenant) -> PathBuf {
        self.tenant_directory(tenant).join(NAMES_FILE)
    }

    /// Where a zone's ledgers' name marks are kept.
    fn ledger_names_path(&self, tenant: Tenant, zone_id: &str) -> PathBuf {
        self.zone_directory(tenant, zone_id).join(NAMES_FILE)
    }

    /// Where the tenant's ledgers' full-path marks are kept, across its zones (BUG-0146).
    fn ledger_paths_path(&self, tenant: Tenant) -> PathBuf {
        self.tenant_directory(tenant).join(LEDGER_PATHS_FILE)
    }

    /// The full path a ledger is addressed by, the key of its path mark.
    fn ledger_path_key(zone_name: &str, ledger_name: &str) -> String {
        format!("{zone_name}/{ledger_name}")
    }

    /// The revision a record created under `name` starts at: one above the highest any record
    /// reached under it, [`FIRST_REVISION`] for a name never held.
    fn first_revision_for(&self, marks: &Path, name: &str) -> Result<u64> {
        let marks: NameMarks = self.read_index(marks)?;
        Ok(marks
            .names
            .get(name)
            .map_or(FIRST_REVISION, |reached| reached.saturating_add(1)))
    }

    /// Records that a record leaves `name` at `revision`, before the change that moves it is
    /// written: a crash between the two leaves the mark higher, which is harmless.
    fn mark_name(&self, marks: &Path, name: &str, revision: u64) -> Result<()> {
        let mut held: NameMarks = self.read_index(marks)?;
        let reached = held.names.entry(name.to_owned()).or_insert(0);
        if *reached >= revision {
            return Ok(());
        }
        *reached = revision;
        self.write_index(marks, &held)
    }

    fn zone_directory(&self, tenant: Tenant, zone_id: &str) -> PathBuf {
        zone_directory(&self.root, tenant, zone_id)
    }

    fn ledgers_path(&self, tenant: Tenant, zone_id: &str) -> PathBuf {
        self.zone_directory(tenant, zone_id).join(LEDGERS_FILE)
    }

    fn ledger_directory(&self, tenant: Tenant, zone_id: &str, ledger_id: &str) -> PathBuf {
        self.zone_directory(tenant, zone_id)
            .join(LEDGERS_DIRECTORY)
            .join(ledger_id)
    }

    /// A deleted zone's tombstone; `None` for an id that is not one, which forms no path.
    fn zone_tombstone_path(&self, tenant: Tenant, zone_id: &str) -> Option<PathBuf> {
        is_guid_shaped(zone_id).then(|| {
            self.tenant_directory(tenant)
                .join(TOMBSTONES_DIRECTORY)
                .join(ZONES)
                .join(format!("{zone_id}.json"))
        })
    }

    /// A deleted ledger's tombstone; `None` for ids that are not ones.
    fn ledger_tombstone_path(
        &self,
        tenant: Tenant,
        zone_id: &str,
        ledger_id: &str,
    ) -> Option<PathBuf> {
        (is_guid_shaped(zone_id) && is_guid_shaped(ledger_id)).then(|| {
            self.zone_directory(tenant, zone_id)
                .join(TOMBSTONES_DIRECTORY)
                .join(format!("{ledger_id}.json"))
        })
    }

    /// A deleted tenant's tombstone, at the catalog's root and never under the tenant's own
    /// directory, which its deletion removes: `tombstones/tenants/<tenant>.json`.
    fn tenant_tombstone_path(&self, tenant: Tenant) -> PathBuf {
        self.root
            .join(TOMBSTONES_DIRECTORY)
            .join(TENANTS)
            .join(format!("{tenant}.json"))
    }

    /// The tenant tombstone at `path`, when there is one.
    fn read_tenant_tombstone(
        path: &Path,
    ) -> Result<Option<permguard_core::catalog::TenantTombstone>> {
        match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map(Some).map_err(|error| {
                CatalogError::backend(format!("{} is not a tombstone: {error}", path.display()))
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(CatalogError::backend(format!(
                "reading {}: {error}",
                path.display()
            ))),
        }
    }

    /// The tombstone at `path`, when there is one.
    fn read_tombstone(path: Option<PathBuf>) -> Result<Option<Tombstone>> {
        let Some(path) = path else {
            return Ok(None);
        };
        match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).map(Some).map_err(|error| {
                CatalogError::backend(format!("{} is not a tombstone: {error}", path.display()))
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(CatalogError::backend(format!(
                "reading {}: {error}",
                path.display()
            ))),
        }
    }

    /// Reads an index, treating an absent file as an empty one: a catalog nobody has written to is
    /// a catalog with nothing in it, not an error.
    fn read_index<T: Default + for<'de> Deserialize<'de>>(&self, path: &Path) -> Result<T> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(T::default());
            }
            Err(error) => {
                return Err(CatalogError::backend(format!(
                    "reading {}: {error}",
                    path.display()
                )));
            }
        };

        serde_json::from_str(&text).map_err(|error| {
            CatalogError::backend(format!(
                "{} is not a catalog index: {error}",
                path.display()
            ))
        })
    }

    /// Replaces an index, so a reader sees one whole version or the other.
    fn write_index<T: Serialize>(&self, path: &Path, index: &T) -> Result<()> {
        if let Some(directory) = path.parent() {
            fs::create_dir_all(directory).map_err(|error| {
                CatalogError::backend(format!("creating {}: {error}", directory.display()))
            })?;
        }

        let text = serde_json::to_string_pretty(index)
            .map_err(|error| CatalogError::backend(format!("describing the index: {error}")))?;
        // The storage library's replacement (WP-1.11): a flushed temporary renamed over the
        // index, the directory flushed; the bytes are the same JSON as before.
        let (directory, name) = split(path)
            .ok_or_else(|| CatalogError::backend(format!("{} names no file", path.display())))?;
        let dir = Dir::open(directory).map_err(|error| {
            CatalogError::backend(format!("opening {}: {error}", directory.display()))
        })?;
        replace_bytes(&dir, name, text.as_bytes()).map_err(|error| match error {
            // Refused by the storage gate before a byte was written (BUG-0345).
            StorageError::BelowFloor(_) | StorageError::QuotaExceeded(_) => CatalogError::Refused {
                detail: format!("replacing {}: {error}", path.display()),
            },
            error => CatalogError::backend(format!("replacing {}: {error}", path.display())),
        })
    }

    /// Writes `tombstone` at `path` and then the index without the record, so every id that is
    /// gone has one. An index the storage refused leaves the record held, so its tombstone is
    /// taken back: a tombstone beside a live record would tell a member it was deleted
    /// (BUG-0345). One that cannot be taken back leaves the outcome to recovery.
    fn bury<T: Serialize>(
        &self,
        path: &Path,
        tombstone: &Tombstone,
        index_path: &Path,
        index: &T,
    ) -> Result<()> {
        self.write_index(path, tombstone)?;
        match self.write_index(index_path, index) {
            Err(CatalogError::Refused { detail }) => {
                let taken_back = split(path)
                    .ok_or_else(|| format!("{} names no file", path.display()))
                    .and_then(|(directory, name)| {
                        let dir = Dir::open(directory).map_err(|error| error.to_string())?;
                        dir.unlink(name).map_err(|error| error.to_string())?;
                        dir.sync().map_err(|error| error.to_string())
                    });
                match taken_back {
                    Ok(()) => Err(CatalogError::Refused { detail }),
                    Err(error) => Err(CatalogError::backend(format!(
                        "{detail}; and its tombstone {} could not be taken back: {error}",
                        path.display()
                    ))),
                }
            }
            other => other,
        }
    }

    /// Finds a zone in the index, by whichever way the selector refers to it.
    fn find_zone<'a>(index: &'a ZoneIndex, zone: &Selector) -> Option<&'a Zone> {
        index.zones.iter().find(|candidate| match zone {
            Selector::Id(id) => candidate.id == *id,
            Selector::Name(name) => candidate.name == *name,
        })
    }

    fn find_ledger<'a>(index: &'a LedgerIndex, ledger: &Selector) -> Option<&'a Ledger> {
        index.ledgers.iter().find(|candidate| match ledger {
            Selector::Id(id) => candidate.id == *id,
            Selector::Name(name) => candidate.name == *name,
        })
    }

    /// The ledgers of the zone `zone_id`, renamed from `from` to `to`, leave their paths under
    /// the old name with it: a zone that takes that name later creates its ledgers above them
    /// (BUG-0146). They take the paths under the new name above every revision a ledger reached
    /// there, as a ledger created there would: a change read from a ledger deleted under that path
    /// never matches them. Written before the zone, so a crash leaves a revision only higher.
    fn move_ledger_paths(&self, tenant: Tenant, zone_id: &str, from: &str, to: &str) -> Result<()> {
        let ledger_lock = self.ledger_lock(zone_id)?;
        let _ledgers = ledger_lock
            .lock()
            .map_err(|_| CatalogError::backend("the ledger lock is poisoned"))?;
        let mut ledgers: LedgerIndex = self.read_index(&self.ledgers_path(tenant, zone_id))?;
        let mut raised = false;
        for ledger in &mut ledgers.ledgers {
            self.mark_name(
                &self.ledger_paths_path(tenant),
                &Self::ledger_path_key(from, &ledger.name),
                ledger.revision,
            )?;
            let floor = self.first_revision_for(
                &self.ledger_paths_path(tenant),
                &Self::ledger_path_key(to, &ledger.name),
            )?;
            if ledger.revision < floor {
                ledger.revision = floor;
                raised = true;
            }
        }
        if raised {
            self.write_index(&self.ledgers_path(tenant, zone_id), &ledgers)?;
        }
        Ok(())
    }

    /// `tenant`'s zone a selector refers to, or the error that says so.
    fn require_zone(&self, tenant: Tenant, zone: &Selector) -> Result<Zone> {
        let index: ZoneIndex = self.read_index(&self.zones_path(tenant))?;

        Self::find_zone(&index, zone)
            .cloned()
            .ok_or_else(|| CatalogError::NotFound {
                kind: "zone",
                selector: zone.to_string(),
            })
    }

    /// The zone of `tenant` that holds `name`: a zone's name is unique within its tenant, its
    /// owner (`req1-iam-community.md`, Management APIs), so a create and a rename read only that
    /// tenant's zones, under the zones' lock, and no tenant learns another's zone names.
    fn name_holder(&self, tenant: Tenant, name: &str) -> Result<Option<Zone>> {
        let index: ZoneIndex = self.read_index(&self.zones_path(tenant))?;
        Ok(index.zones.into_iter().find(|zone| zone.name == name))
    }
}

impl FileCatalog {
    /// Everything this catalog holds, read without writing: what an import carries to another
    /// backend (iteration 03, WP-27.6), one tenant's directory after another. A zone's directory
    /// stays when the zone is deleted, so the tombstones and the marks of its ledgers are read from
    /// every zone directory there is.
    pub fn export(&self) -> Result<Exported> {
        let listing = |path: &Path| -> Result<Vec<std::fs::DirEntry>> {
            match fs::read_dir(path) {
                Ok(entries) => entries
                    .map(|entry| {
                        entry.map_err(|error| {
                            CatalogError::backend(format!("listing {}: {error}", path.display()))
                        })
                    })
                    .collect(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
                Err(error) => Err(CatalogError::backend(format!(
                    "listing {}: {error}",
                    path.display()
                ))),
            }
        };
        let tombstones_in = |path: &Path| -> Result<Vec<Tombstone>> {
            let mut found = Vec::new();
            for entry in listing(path)? {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(id) = name.strip_suffix(".json")
                    && is_guid_shaped(id)
                    && let Some(tombstone) = Self::read_tombstone(Some(entry.path()))?
                {
                    found.push(tombstone);
                }
            }
            Ok(found)
        };
        let mut exported = Exported::default();
        let mut zones = Vec::new();
        for tenant in self.tenants()? {
            let held = self
                .read_index::<ZoneIndex>(&self.zones_path(tenant))?
                .zones;
            let tenant_root = self.tenant_directory(tenant);
            exported.tombstones.extend(tombstones_in(
                &tenant_root.join(TOMBSTONES_DIRECTORY).join(ZONES),
            )?);
            // Each tenant's marks are its own, as its names are.
            for (marks, into) in [
                (self.zone_names_path(tenant), &mut exported.zone_names),
                (self.ledger_paths_path(tenant), &mut exported.ledger_paths),
            ] {
                let names = self.read_index::<NameMarks>(&marks)?.names;
                if !names.is_empty() {
                    into.entry(tenant).or_default().extend(names);
                }
            }
            let mut directories: Vec<String> = listing(&tenant_root.join(ZONES))?
                .into_iter()
                .filter(|entry| entry.path().is_dir())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| is_guid_shaped(name))
                .collect();
            directories.sort();
            for zone_id in directories {
                let marks = self
                    .read_index::<NameMarks>(&self.ledger_names_path(tenant, &zone_id))?
                    .names;
                if !marks.is_empty() {
                    exported.ledger_names.insert(zone_id.clone(), marks);
                }
                exported.tombstones.extend(tombstones_in(
                    &self
                        .zone_directory(tenant, &zone_id)
                        .join(TOMBSTONES_DIRECTORY),
                )?);
                if held.iter().any(|zone| zone.id == zone_id) {
                    exported.ledgers.extend(
                        self.read_index::<LedgerIndex>(&self.ledgers_path(tenant, &zone_id))?
                            .ledgers,
                    );
                }
            }
            zones.extend(held);
        }
        zones.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        // The ledgers in the order their zones are listed.
        exported.ledgers.sort_by_key(|ledger| {
            zones
                .iter()
                .position(|zone| zone.id == ledger.zone_id)
                .unwrap_or(usize::MAX)
        });
        exported.zones = zones;
        Ok(exported)
    }
}

/// An id `mint` gives that `buried` does not hold: one that has a tombstone is minted again, at
/// most [`MINT_ATTEMPTS`] times (WP-7.3b).
fn fresh(
    mut mint: impl FnMut() -> Result<String>,
    buried: impl Fn(&str) -> Result<bool>,
) -> Result<String> {
    for _ in 0..MINT_ATTEMPTS {
        let id = mint()?;
        if !buried(&id)? {
            return Ok(id);
        }
    }
    Err(CatalogError::backend(
        "every id minted has a tombstone: the random source is not random",
    ))
}

/// Mints a UUIDv7: creation time first, so ids sort by age.
fn guid() -> Result<String> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis()) as u64;

    let mut bytes = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| CatalogError::backend("the system random number generator refused"))?;

    // The 48-bit timestamp, then version 7, then the RFC 9562 variant; the rest stays random.
    bytes[0] = (millis >> 40) as u8;
    bytes[1] = (millis >> 32) as u8;
    bytes[2] = (millis >> 24) as u8;
    bytes[3] = (millis >> 16) as u8;
    bytes[4] = (millis >> 8) as u8;
    bytes[5] = millis as u8;
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    let mut out = String::with_capacity(36);
    for (at, byte) in bytes.iter().enumerate() {
        if matches!(at, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }

    Ok(out)
}

impl Catalog for FileCatalog {
    fn name(&self) -> &'static str {
        "directory"
    }

    fn create_zone_with(&self, name: &str, tenant: Tenant, write: &Write<'_>) -> Result<Zone> {
        validate_name(name)?;

        let _guard = self
            .zones_lock
            .lock()
            .map_err(|_| CatalogError::backend("the zone lock is poisoned"))?;

        // A deleted tenant never comes back by a new zone (`tenant_deleted`): read under the zones'
        // lock, which its deletion takes too.
        if Self::read_tenant_tombstone(&self.tenant_tombstone_path(tenant))?.is_some() {
            return Err(CatalogError::TenantDeleted { tenant });
        }

        // Re-read inside the lock: the check and the write have to see the same world.
        if self.name_holder(tenant, name)?.is_some() {
            return Err(CatalogError::NameTaken {
                name: name.to_owned(),
                scope: format!("the zones of the tenant `{tenant}`"),
            });
        }

        let at = permguard_core::time::unix_now();
        let id = fresh(guid, |id| {
            Ok(Self::read_tombstone(self.zone_tombstone_path(tenant, id))?.is_some())
        })?;
        let revision = self.first_revision_for(&self.zone_names_path(tenant), name)?;
        let zone = Zone {
            id,
            name: name.to_owned(),
            tenant,
            created_at: at,
            updated_at: at,
            revision,
            operation: write.operation.map(str::to_owned),
        };

        // The zone's directory exists from birth, so everything that will live inside it — the
        // ledger index, the ledgers themselves — has a home whose address never changes.
        fs::create_dir_all(
            self.zone_directory(tenant, &zone.id)
                .join(LEDGERS_DIRECTORY),
        )
        .map_err(|error| CatalogError::backend(format!("creating the zone directory: {error}")))?;

        let mut index: ZoneIndex = self.read_index(&self.zones_path(tenant))?;
        index.zones.push(zone.clone());
        self.write_index(&self.zones_path(tenant), &index)?;

        Ok(zone)
    }

    fn tenants(&self) -> Result<Vec<Tenant>> {
        tenants_in(&self.root).map_err(|error| {
            CatalogError::backend(format!(
                "listing {}: {error}",
                self.root.join(TENANTS).display()
            ))
        })
    }

    fn list_zones(&self, tenant: Tenant) -> Result<Vec<Zone>> {
        Ok(self
            .read_index::<ZoneIndex>(&self.zones_path(tenant))?
            .zones)
    }

    fn get_zone(&self, tenant: Tenant, zone: &Selector) -> Result<Zone> {
        self.require_zone(tenant, zone)
    }

    fn rename_zone_with(
        &self,
        tenant: Tenant,
        zone: &Selector,
        name: &str,
        write: &Write<'_>,
    ) -> Result<Zone> {
        validate_name(name)?;

        let _guard = self
            .zones_lock
            .lock()
            .map_err(|_| CatalogError::backend("the zone lock is poisoned"))?;

        let mut index: ZoneIndex = self.read_index(&self.zones_path(tenant))?;
        // The revision first, under the lock: a change that expected another one applies nothing
        // (WP-7.3a).
        if let Some(found) = Self::find_zone(&index, zone)
            && !write.admits(found.revision)
        {
            return Err(CatalogError::RevisionConflict {
                kind: "zone",
                selector: zone.to_string(),
                current: found.revision,
            });
        }

        if self
            .name_holder(tenant, name)?
            .is_some_and(|candidate| !matches!(zone, Selector::Id(id) if *id == candidate.id))
        {
            // Renaming a zone to its own name is a no-op, not a conflict with itself.
            let is_self = Self::find_zone(&index, zone).is_some_and(|found| found.name == name);

            if !is_self {
                return Err(CatalogError::NameTaken {
                    name: name.to_owned(),
                    scope: format!("the zones of the tenant `{tenant}`"),
                });
            }
        }

        let found = index
            .zones
            .iter_mut()
            .find(|candidate| match zone {
                Selector::Id(id) => candidate.id == *id,
                Selector::Name(current) => candidate.name == *current,
            })
            .ok_or_else(|| CatalogError::NotFound {
                kind: "zone",
                selector: zone.to_string(),
            })?;

        // A rename to the name it has changes nothing: no revision, no write (BUG-0147).
        if found.name == name {
            return Ok(found.clone());
        }
        self.mark_name(&self.zone_names_path(tenant), &found.name, found.revision)?;
        self.move_ledger_paths(tenant, &found.id, &found.name, name)?;
        found.name = name.to_owned();
        found.updated_at = permguard_core::time::unix_now();
        found.revision = found.revision.max(
            self.first_revision_for(&self.zone_names_path(tenant), name)?
                .saturating_sub(1),
        ) + 1;
        found.operation = write.operation.map(str::to_owned);

        let renamed = found.clone();
        self.write_index(&self.zones_path(tenant), &index)?;

        Ok(renamed)
    }

    fn delete_zone_with(&self, tenant: Tenant, zone: &Selector, write: &Write<'_>) -> Result<Zone> {
        let _zones = self
            .zones_lock
            .lock()
            .map_err(|_| CatalogError::backend("the zone lock is poisoned"))?;

        let mut index: ZoneIndex = self.read_index(&self.zones_path(tenant))?;
        let found =
            Self::find_zone(&index, zone)
                .cloned()
                .ok_or_else(|| CatalogError::NotFound {
                    kind: "zone",
                    selector: zone.to_string(),
                })?;
        if !write.admits(found.revision) {
            return Err(CatalogError::RevisionConflict {
                kind: "zone",
                selector: zone.to_string(),
                current: found.revision,
            });
        }

        // Zone lock first, this zone's ledger lock second — the same order everywhere, which is
        // what makes holding both deadlock-free. With both held, the emptiness check is a fact.
        let ledger_lock = self.ledger_lock(&found.id)?;
        let _ledgers = ledger_lock
            .lock()
            .map_err(|_| CatalogError::backend("the ledger lock is poisoned"))?;

        let ledgers: LedgerIndex = self.read_index(&self.ledgers_path(tenant, &found.id))?;

        if !ledgers.ledgers.is_empty() {
            return Err(CatalogError::NotEmpty {
                zone: found.name.clone(),
                ledgers: ledgers.ledgers.len(),
            });
        }

        // The tombstone first, the index second: every id that is gone has one. The directory
        // stays, with whatever its deleted ledgers held (WP-7.3b).
        self.mark_name(&self.zone_names_path(tenant), &found.name, found.revision)?;
        let tombstone = Tombstone {
            id: found.id.clone(),
            zone_id: None,
            name: found.name.clone(),
            deleted_at: permguard_core::time::unix_now(),
            revision: found.revision,
            operation: write.operation.map(str::to_owned),
            tenant: found.tenant,
        };
        let path = self
            .zone_tombstone_path(tenant, &found.id)
            .ok_or_else(|| CatalogError::backend("a zone id that is not a GUID"))?;
        index.zones.retain(|candidate| candidate.id != found.id);
        self.bury(&path, &tombstone, &self.zones_path(tenant), &index)?;

        Ok(found)
    }

    fn create_ledger_with(
        &self,
        tenant: Tenant,
        zone: &Selector,
        name: &str,
        write: &Write<'_>,
    ) -> Result<Ledger> {
        validate_name(name)?;

        let owner = self.require_zone(tenant, zone)?;
        let lock = self.ledger_lock(&owner.id)?;
        let _guard = lock
            .lock()
            .map_err(|_| CatalogError::backend("the ledger lock is poisoned"))?;

        // Re-proved under the lock: a concurrent zone deletion waits on this same lock, so after
        // acquiring it the zone either still exists or this create answers NotFound instead of
        // writing into a grave.
        self.require_zone(tenant, &Selector::Id(owner.id.clone()))?;

        let mut index: LedgerIndex = self.read_index(&self.ledgers_path(tenant, &owner.id))?;

        if index.ledgers.iter().any(|ledger| ledger.name == name) {
            return Err(CatalogError::NameTaken {
                name: name.to_owned(),
                scope: format!("the zone `{}`", owner.name),
            });
        }

        let at = permguard_core::time::unix_now();
        let id = fresh(guid, |id| {
            Ok(Self::read_tombstone(self.ledger_tombstone_path(tenant, &owner.id, id))?.is_some())
        })?;
        let revision = self
            .first_revision_for(&self.ledger_names_path(tenant, &owner.id), name)?
            .max(self.first_revision_for(
                &self.ledger_paths_path(tenant),
                &Self::ledger_path_key(&owner.name, name),
            )?);
        let ledger = Ledger {
            id,
            zone_id: owner.id.clone(),
            name: name.to_owned(),
            default_ref: "main".to_owned(),
            created_at: at,
            updated_at: at,
            revision,
            operation: write.operation.map(str::to_owned),
            state: LedgerState::Active,
            provenance: write.provenance.cloned(),
            import_incomplete: false,
        };

        // Born with its own directory: the address of whatever a ledger will hold is part of
        // creating one, even while what it holds is still being designed.
        fs::create_dir_all(self.ledger_directory(tenant, &owner.id, &ledger.id)).map_err(
            |error| CatalogError::backend(format!("creating the ledger directory: {error}")),
        )?;

        index.ledgers.push(ledger.clone());
        self.write_index(&self.ledgers_path(tenant, &owner.id), &index)?;

        Ok(ledger)
    }

    fn list_ledgers(&self, tenant: Tenant, zone: &Selector) -> Result<Vec<Ledger>> {
        let owner = self.require_zone(tenant, zone)?;

        Ok(self
            .read_index::<LedgerIndex>(&self.ledgers_path(tenant, &owner.id))?
            .ledgers)
    }

    fn get_ledger(&self, tenant: Tenant, zone: &Selector, ledger: &Selector) -> Result<Ledger> {
        let owner = self.require_zone(tenant, zone)?;
        let index: LedgerIndex = self.read_index(&self.ledgers_path(tenant, &owner.id))?;

        Self::find_ledger(&index, ledger)
            .cloned()
            .ok_or_else(|| CatalogError::NotFound {
                kind: "ledger",
                selector: ledger.to_string(),
            })
    }

    fn rename_ledger_with(
        &self,
        tenant: Tenant,
        zone: &Selector,
        ledger: &Selector,
        name: &str,
        write: &Write<'_>,
    ) -> Result<Ledger> {
        validate_name(name)?;

        let owner = self.require_zone(tenant, zone)?;
        let lock = self.ledger_lock(&owner.id)?;
        let _guard = lock
            .lock()
            .map_err(|_| CatalogError::backend("the ledger lock is poisoned"))?;

        let mut index: LedgerIndex = self.read_index(&self.ledgers_path(tenant, &owner.id))?;
        if let Some(found) = Self::find_ledger(&index, ledger)
            && !write.admits(found.revision)
        {
            return Err(CatalogError::RevisionConflict {
                kind: "ledger",
                selector: ledger.to_string(),
                current: found.revision,
            });
        }
        let taken = index.ledgers.iter().any(|candidate| {
            candidate.name == name
                && !matches!(ledger, Selector::Id(id) if *id == candidate.id)
                && !matches!(ledger, Selector::Name(current) if *current == candidate.name)
        });

        if taken {
            return Err(CatalogError::NameTaken {
                name: name.to_owned(),
                scope: format!("the zone `{}`", owner.name),
            });
        }

        let found = index
            .ledgers
            .iter_mut()
            .find(|candidate| match ledger {
                Selector::Id(id) => candidate.id == *id,
                Selector::Name(current) => candidate.name == *current,
            })
            .ok_or_else(|| CatalogError::NotFound {
                kind: "ledger",
                selector: ledger.to_string(),
            })?;

        // A rename to the name it has changes nothing: no revision, no write (BUG-0147).
        if found.name == name {
            return Ok(found.clone());
        }
        let marks = self.ledger_names_path(tenant, &owner.id);
        self.mark_name(&marks, &found.name, found.revision)?;
        self.mark_name(
            &self.ledger_paths_path(tenant),
            &Self::ledger_path_key(&owner.name, &found.name),
            found.revision,
        )?;
        found.name = name.to_owned();
        found.updated_at = permguard_core::time::unix_now();
        found.revision = found
            .revision
            .max(self.first_revision_for(&marks, name)?.saturating_sub(1))
            .max(
                self.first_revision_for(
                    &self.ledger_paths_path(tenant),
                    &Self::ledger_path_key(&owner.name, name),
                )?
                .saturating_sub(1),
            )
            + 1;
        found.operation = write.operation.map(str::to_owned);

        let renamed = found.clone();
        self.write_index(&self.ledgers_path(tenant, &owner.id), &index)?;

        Ok(renamed)
    }

    fn delete_ledger_with(
        &self,
        tenant: Tenant,
        zone: &Selector,
        ledger: &Selector,
        write: &Write<'_>,
    ) -> Result<Ledger> {
        let owner = self.require_zone(tenant, zone)?;
        let lock = self.ledger_lock(&owner.id)?;
        let _guard = lock
            .lock()
            .map_err(|_| CatalogError::backend("the ledger lock is poisoned"))?;

        let mut index: LedgerIndex = self.read_index(&self.ledgers_path(tenant, &owner.id))?;
        let found =
            Self::find_ledger(&index, ledger)
                .cloned()
                .ok_or_else(|| CatalogError::NotFound {
                    kind: "ledger",
                    selector: ledger.to_string(),
                })?;
        if !write.admits(found.revision) {
            return Err(CatalogError::RevisionConflict {
                kind: "ledger",
                selector: ledger.to_string(),
                current: found.revision,
            });
        }

        // The tombstone first, the index second; the ledger's directory, its objects and refs,
        // stays for the garbage collection (WP-7.3b).
        self.mark_name(
            &self.ledger_names_path(tenant, &owner.id),
            &found.name,
            found.revision,
        )?;
        self.mark_name(
            &self.ledger_paths_path(tenant),
            &Self::ledger_path_key(&owner.name, &found.name),
            found.revision,
        )?;
        let tombstone = Tombstone {
            id: found.id.clone(),
            zone_id: Some(owner.id.clone()),
            name: found.name.clone(),
            deleted_at: permguard_core::time::unix_now(),
            revision: found.revision,
            operation: write.operation.map(str::to_owned),
            tenant: owner.tenant,
        };
        let path = self
            .ledger_tombstone_path(tenant, &owner.id, &found.id)
            .ok_or_else(|| CatalogError::backend("a ledger id that is not a GUID"))?;
        index.ledgers.retain(|candidate| candidate.id != found.id);
        self.bury(
            &path,
            &tombstone,
            &self.ledgers_path(tenant, &owner.id),
            &index,
        )?;

        Ok(found)
    }

    fn set_ledger_state_with(
        &self,
        tenant: Tenant,
        zone: &Selector,
        ledger: &Selector,
        state: LedgerState,
        write: &Write<'_>,
    ) -> Result<Ledger> {
        let owner = self.require_zone(tenant, zone)?;
        let lock = self.ledger_lock(&owner.id)?;
        let _guard = lock
            .lock()
            .map_err(|_| CatalogError::backend("the ledger lock is poisoned"))?;

        let mut index: LedgerIndex = self.read_index(&self.ledgers_path(tenant, &owner.id))?;
        let found = index
            .ledgers
            .iter_mut()
            .find(|candidate| match ledger {
                Selector::Id(id) => candidate.id == *id,
                Selector::Name(name) => candidate.name == *name,
            })
            .ok_or_else(|| CatalogError::NotFound {
                kind: "ledger",
                selector: ledger.to_string(),
            })?;
        if !write.admits(found.revision) {
            return Err(CatalogError::RevisionConflict {
                kind: "ledger",
                selector: ledger.to_string(),
                current: found.revision,
            });
        }

        // A state it is already in changes nothing: no revision, no write (BUG-0147).
        if found.state == state {
            return Ok(found.clone());
        }
        found.state = state;
        found.updated_at = permguard_core::time::unix_now();
        found.revision += 1;
        found.operation = write.operation.map(str::to_owned);

        let changed = found.clone();
        self.write_index(&self.ledgers_path(tenant, &owner.id), &index)?;

        Ok(changed)
    }

    fn zone_tombstones(&self, tenant: Tenant) -> Result<Vec<Tombstone>> {
        let directory = self
            .tenant_directory(tenant)
            .join(TOMBSTONES_DIRECTORY)
            .join(ZONES);
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(CatalogError::backend(format!(
                    "listing {}: {error}",
                    directory.display()
                )));
            }
        };
        let mut found = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| {
                CatalogError::backend(format!("listing {}: {error}", directory.display()))
            })?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(id) = name.strip_suffix(".json")
                && let Some(tombstone) = Self::read_tombstone(self.zone_tombstone_path(tenant, id))?
            {
                found.push(tombstone);
            }
        }
        found.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(found)
    }

    fn tenant_tombstone(
        &self,
        tenant: Tenant,
    ) -> Result<Option<permguard_core::catalog::TenantTombstone>> {
        Self::read_tenant_tombstone(&self.tenant_tombstone_path(tenant))
    }

    fn delete_tenant_with(
        &self,
        tombstone: &permguard_core::catalog::TenantTombstone,
        write: &Write<'_>,
    ) -> Result<permguard_core::catalog::TenantTombstone> {
        // The zones' lock: `zones create` and a tenant's deletion are one mutation domain, so a
        // zone created during the deletion stops it.
        let _guard = self
            .zones_lock
            .lock()
            .map_err(|_| CatalogError::backend("the zone lock is poisoned"))?;
        let path = self.tenant_tombstone_path(tombstone.tenant);
        if let Some(held) = Self::read_tenant_tombstone(&path)? {
            return Ok(held);
        }
        let zones = self
            .read_index::<ZoneIndex>(&self.zones_path(tombstone.tenant))?
            .zones
            .len();
        if zones > 0 {
            return Err(CatalogError::TenantHoldsZones {
                tenant: tombstone.tenant,
                zones,
            });
        }
        let kept = permguard_core::catalog::TenantTombstone {
            operation: write.operation.map(str::to_owned),
            ..tombstone.clone()
        };
        self.write_index(&path, &kept)?;
        Ok(kept)
    }

    fn remove_tenant(&self, tenant: Tenant) -> Result<()> {
        let _guard = self
            .zones_lock
            .lock()
            .map_err(|_| CatalogError::backend("the zone lock is poisoned"))?;
        if Self::read_tenant_tombstone(&self.tenant_tombstone_path(tenant))?.is_none() {
            return Err(CatalogError::backend(format!(
                "the tenant {tenant} is not deleted: nothing of it is removed"
            )));
        }
        let tenants = self.root.join(TENANTS);
        if !tenants.is_dir() {
            return Ok(());
        }
        // The tenant's directory whole: its zones' and ledgers' tombstones and marks, and what
        // the Plane keeps beside them under it, its ledgers' objects and its indexes.
        Dir::open(&tenants)
            .and_then(|dir| dir.remove_tree(&tenant.to_string()).map(|_| ()))
            .map_err(|error| {
                CatalogError::backend(format!(
                    "removing {}: {error}",
                    self.tenant_directory(tenant).display()
                ))
            })
    }

    fn replay_zone(&self, change: &ReplayedZone, write: &Write<'_>) -> Result<()> {
        let _guard = self
            .zones_lock
            .lock()
            .map_err(|_| CatalogError::backend("the zone lock is poisoned"))?;
        let (tenant, id) = match change {
            ReplayedZone::Created(zone) | ReplayedZone::Renamed(zone) => (zone.tenant, &zone.id),
            ReplayedZone::Deleted(tombstone) => (tombstone.tenant, &tombstone.id),
        };
        let mut index: ZoneIndex = self.read_index(&self.zones_path(tenant))?;
        let held = Self::find_zone(&index, &Selector::Id(id.clone())).cloned();
        let buried = Self::read_tombstone(self.zone_tombstone_path(tenant, id))?.is_some();
        let taken = |name: &str| -> Result<()> {
            match self.name_holder(tenant, name)? {
                Some(holder) if holder.id != *id => Err(CatalogError::NameTaken {
                    name: name.to_owned(),
                    scope: format!("the zones of the tenant `{tenant}`"),
                }),
                _ => Ok(()),
            }
        };
        match change {
            // An empty zone: what a ledger of it held is the storage's recovery point.
            ReplayedZone::Created(zone) => {
                if held.is_some() || buried {
                    return Ok(());
                }
                taken(&zone.name)?;
                fs::create_dir_all(self.zone_directory(tenant, id).join(LEDGERS_DIRECTORY))
                    .map_err(|error| {
                        CatalogError::backend(format!("creating the zone directory: {error}"))
                    })?;
                index.zones.push(Zone {
                    operation: write.operation.map(str::to_owned),
                    ..zone.clone()
                });
                index.zones.sort_by(|a, b| a.id.cmp(&b.id));
                self.write_index(&self.zones_path(tenant), &index)
            }
            ReplayedZone::Renamed(zone) => {
                let Some(found) = held else {
                    return if buried {
                        Ok(())
                    } else {
                        Err(CatalogError::NotFound {
                            kind: "zone",
                            selector: id.clone(),
                        })
                    };
                };
                if found.name == zone.name && found.revision >= zone.revision {
                    return Ok(());
                }
                taken(&zone.name)?;
                self.mark_name(&self.zone_names_path(tenant), &found.name, found.revision)?;
                self.move_ledger_paths(tenant, &found.id, &found.name, &zone.name)?;
                for held in &mut index.zones {
                    if held.id == *id {
                        held.name = zone.name.clone();
                        held.updated_at = zone.updated_at;
                        held.revision = held.revision.max(zone.revision);
                        held.operation = write.operation.map(str::to_owned);
                    }
                }
                self.write_index(&self.zones_path(tenant), &index)
            }
            // A deletion, its ledgers with it: each tombstoned, then the zone.
            ReplayedZone::Deleted(tombstone) => {
                let Some(found) = held else {
                    return if buried {
                        Ok(())
                    } else {
                        Err(CatalogError::NotFound {
                            kind: "zone",
                            selector: id.clone(),
                        })
                    };
                };
                let ledger_lock = self.ledger_lock(&found.id)?;
                let _ledgers = ledger_lock
                    .lock()
                    .map_err(|_| CatalogError::backend("the ledger lock is poisoned"))?;
                let ledgers: LedgerIndex =
                    self.read_index(&self.ledgers_path(tenant, &found.id))?;
                for ledger in &ledgers.ledgers {
                    self.mark_name(
                        &self.ledger_names_path(tenant, &found.id),
                        &ledger.name,
                        ledger.revision,
                    )?;
                    self.mark_name(
                        &self.ledger_paths_path(tenant),
                        &Self::ledger_path_key(&found.name, &ledger.name),
                        ledger.revision,
                    )?;
                    let path = self
                        .ledger_tombstone_path(tenant, &found.id, &ledger.id)
                        .ok_or_else(|| CatalogError::backend("a ledger id that is not a GUID"))?;
                    self.write_index(
                        &path,
                        &Tombstone {
                            id: ledger.id.clone(),
                            zone_id: Some(found.id.clone()),
                            name: ledger.name.clone(),
                            deleted_at: tombstone.deleted_at,
                            revision: ledger.revision,
                            operation: write.operation.map(str::to_owned),
                            tenant,
                        },
                    )?;
                }
                if !ledgers.ledgers.is_empty() {
                    self.write_index(
                        &self.ledgers_path(tenant, &found.id),
                        &LedgerIndex::default(),
                    )?;
                }
                self.mark_name(&self.zone_names_path(tenant), &found.name, found.revision)?;
                let path = self
                    .zone_tombstone_path(tenant, &found.id)
                    .ok_or_else(|| CatalogError::backend("a zone id that is not a GUID"))?;
                index.zones.retain(|candidate| candidate.id != found.id);
                self.bury(
                    &path,
                    &Tombstone {
                        operation: write.operation.map(str::to_owned),
                        ..tombstone.clone()
                    },
                    &self.zones_path(tenant),
                    &index,
                )
            }
        }
    }

    fn zone_tombstone(&self, tenant: Tenant, zone_id: &str) -> Result<Option<Tombstone>> {
        Self::read_tombstone(self.zone_tombstone_path(tenant, zone_id))
    }

    fn ledger_tombstone(
        &self,
        tenant: Tenant,
        zone_id: &str,
        ledger_id: &str,
    ) -> Result<Option<Tombstone>> {
        Self::read_tombstone(self.ledger_tombstone_path(tenant, zone_id, ledger_id))
    }
}

/// A path as the storage library addresses it: its directory and its file name.
fn split(path: &Path) -> Option<(&Path, &str)> {
    Some((path.parent()?, path.file_name()?.to_str()?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// WP-7.3b, owner decision of 2026-10-21: a minted id that has a tombstone is never used; it is
    /// minted again, and a source that keeps minting buried ids is a failure, never a reuse.
    #[test]
    fn a_minted_id_that_has_a_tombstone_is_never_used() {
        let buried = "01a00000-0000-7000-8000-000000000001";
        let born = "01a00000-0000-7000-8000-000000000002";
        let mut minted = vec![born.to_owned(), buried.to_owned()];
        let id =
            fresh(|| Ok(minted.pop().expect("an id")), |id| Ok(id == buried)).expect("a fresh id");
        assert_eq!(id, born);

        let always = fresh(|| Ok(buried.to_owned()), |id| Ok(id == buried));
        assert!(matches!(always, Err(CatalogError::Backend { .. })));
    }
}
