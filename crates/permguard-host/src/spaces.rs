// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's spaces and their registry (`req1-iam-community.md` Host, Configuration and runtime
//! state, Files on the volume).
//!
//! A Host runs every Plane in a space of its own, named by a plane id the Host assigns at the
//! Plane's first start and keeps for life. Which spaces a Host runs is infrastructure configuration
//! in this release: the Host reads it at start into its space registry, the one record of its
//! spaces, and every component reads its spaces from that record, never from the configuration.
//!
//! | Backend         | The registry                                                     |
//! | --------------- | ---------------------------------------------------------------- |
//! | A volume        | `host/spaces.cbor`, written at start by the one instance          |
//! | `postgresql-s3` | A table of the Host's shared state, written under the Host's lease |
//!
//! A start whose configuration names other spaces than the registry holds is refused,
//! `spaces_mismatch`, unless the instance holds the lease and only adds spaces: removing a space,
//! or changing its kind or identifier, needs every instance of the Host stopped, so two instances
//! never run different spaces. A space keeps its identifier for life: a new identifier is a new
//! space, and two spaces of one Host never hold the same identifier.
//!
//! ```text
//! <volume>/host/spaces.cbor     plane_id → kind and identifier
//! <volume>/spaces/<plane_id>/   everything of that space, named by its plane id alone
//! ```

use std::fmt;

pub mod tenants;

use permguard_core::codes::iam::SPACES_MISMATCH;
use permguard_core::identifier::{Kind, PermguardId, Tenant, Uuid};
use permguard_objects::cbor::Value;

use crate::identity::record::{Labelled, encode, uint};
use permguard_host_core::storage::volume::Volume;
use permguard_host_core::storage::{format, write};

/// The registry's file below `host/`.
pub const FILE: &str = "spaces.cbor";
/// The directory below the volume root every space keeps its files under, `spaces/<plane_id>/`.
pub const DIRECTORY: &str = permguard_host_core::areas::SPACES;
/// The directory below a space every Plane keeps its own state in, `spaces/<plane_id>/data/`.
pub const DATA: &str = "data";
/// The directory below a space its zone key roots live in, `secrets/tenants/<tenant>/`.
pub const SECRETS: &str = "secrets";
/// The directory below a Data Plane's data its mirrors' fences live in, one file per coordinator
/// (`permguard_mirror::fences::FENCES_DIRECTORY`).
pub const FENCES: &str = "fences";
/// The version of the registry's form this build writes and reads.
const VERSION: u64 = 1;

/// A space's plane id: a UUIDv7 the Host assigns at the Plane's first start.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PlaneId(Uuid);

impl PlaneId {
    /// The Host's own space, `host`, which runs no Plane: the nil UUID, which no plane id is, so
    /// its `security_seq` is apart from every Plane's.
    pub const HOST: Self = Self(Uuid::from_bytes([0; 16]));

    /// From its bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }

    /// Reads a plane id in its one spelling, a UUID in lower case with hyphens.
    pub fn parse(text: &str) -> Option<Self> {
        Uuid::parse(text).map(Self)
    }

    /// Its bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// A new plane id, minted at `unix_millis`; `None` when the OS random source refuses.
    pub fn mint(unix_millis: u64) -> Option<Self> {
        use ring::rand::SecureRandom as _;
        let mut random = [0u8; 10];
        ring::rand::SystemRandom::new().fill(&mut random).ok()?;
        Some(Self(Uuid::v7(unix_millis, random)))
    }
}

impl fmt::Display for PlaneId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for PlaneId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PlaneId({self})")
    }
}

/// One space of the Host: its plane id and the identifier its Plane is attested as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Space {
    plane_id: PlaneId,
    identifier: PermguardId,
}

impl Space {
    /// The space `plane_id`, running the Plane `identifier`; `None` when `identifier` names no
    /// Plane a space runs (Kinds): a Host, an application, a principal or Enterprise's Tenant Plane.
    pub fn new(plane_id: PlaneId, identifier: PermguardId) -> Option<Self> {
        runs_in_a_space(&identifier).then_some(Self {
            plane_id,
            identifier,
        })
    }

    /// Its plane id.
    pub fn plane_id(&self) -> PlaneId {
        self.plane_id
    }

    /// The identifier of the Plane it runs, for life.
    pub fn identifier(&self) -> &PermguardId {
        &self.identifier
    }

    /// The kind of the Plane it runs.
    pub fn kind(&self) -> Kind {
        self.identifier.kind()
    }

    /// Its directory, relative to the volume root: `spaces/<plane_id>`.
    pub fn directory(&self) -> String {
        format!("{DIRECTORY}/{}", self.plane_id)
    }
}

/// Whether `identifier` names a Plane Community runs in a space: a Plane kind under the tenant
/// `platform`, never an object of an identity pool, a Host or the Tenant Plane, which Community
/// parses and runs none of.
fn runs_in_a_space(identifier: &PermguardId) -> bool {
    identifier.tenant() == Tenant::Platform
        && matches!(
            identifier.kind(),
            Kind::PlatformPlane
                | Kind::AuthorityPlane
                | Kind::AuditPlane
                | Kind::InventoryPlane
                | Kind::ControlPlane
                | Kind::DataPlane
        )
}

/// The space registry: every space of the Host, by plane id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spaces {
    spaces: Vec<Space>,
}

impl Spaces {
    /// Every space, in plane id order.
    pub fn iter(&self) -> impl Iterator<Item = &Space> {
        self.spaces.iter()
    }

    /// Whether the registry holds no space.
    pub fn is_empty(&self) -> bool {
        self.spaces.is_empty()
    }

    /// The space running `identifier`.
    pub fn of(&self, identifier: &PermguardId) -> Option<&Space> {
        self.spaces
            .iter()
            .find(|space| space.identifier == *identifier)
    }

    /// The space `plane_id`.
    pub fn get(&self, plane_id: PlaneId) -> Option<&Space> {
        self.spaces.iter().find(|space| space.plane_id == plane_id)
    }

    /// The registry the configuration's spaces make of this one.
    ///
    /// A configured identifier the registry holds keeps its space and plane id; one it does not
    /// hold is a new space, with a plane id from `mint`. Refused, `spaces_mismatch`: two configured
    /// spaces with one identifier; a space the registry holds that the configuration no longer
    /// names, removed, or whose identifier changed, which is the same; and a new space when the
    /// instance does not hold the lease.
    pub fn reconcile(
        &self,
        configured: &[PermguardId],
        lease: Lease,
        mut mint: impl FnMut() -> Option<PlaneId>,
    ) -> Result<Reconciled, Mismatch> {
        for (at, identifier) in configured.iter().enumerate() {
            if !runs_in_a_space(identifier) {
                return Err(Mismatch::NotAPlane(identifier.to_string()));
            }
            if configured[..at].contains(identifier) {
                return Err(Mismatch::Twice(identifier.to_string()));
            }
        }
        let removed: Vec<String> = self
            .spaces
            .iter()
            .filter(|space| !configured.contains(&space.identifier))
            .map(|space| format!("{} ({})", space.identifier, space.plane_id))
            .collect();
        if !removed.is_empty() {
            return Err(Mismatch::Removed(removed));
        }
        let mut spaces = self.spaces.clone();
        let mut added = Vec::new();
        for identifier in configured {
            if self.of(identifier).is_some() {
                continue;
            }
            if lease == Lease::NotHeld {
                return Err(Mismatch::AddedWithoutLease(identifier.to_string()));
            }
            let plane_id = loop {
                let minted = mint().ok_or(Mismatch::NoRandom)?;
                if spaces.iter().all(|space| space.plane_id != minted) {
                    break minted;
                }
            };
            let space = Space {
                plane_id,
                identifier: identifier.clone(),
            };
            added.push(space.clone());
            spaces.push(space);
        }
        spaces.sort_by_key(Space::plane_id);
        Ok(Reconciled {
            spaces: Self { spaces },
            added,
        })
    }

    /// The registry as `host/spaces.cbor` holds it: deterministic CBOR.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let spaces = self
            .spaces
            .iter()
            .map(|space| {
                Value::Map(vec![
                    (
                        Value::Int(1),
                        Value::Bytes(space.plane_id.0.as_bytes().to_vec()),
                    ),
                    (Value::Int(2), Value::Text(space.kind().as_str().to_owned())),
                    (Value::Int(3), Value::Text(space.identifier.to_string())),
                ])
            })
            .collect();
        let version = uint(VERSION).map_err(|error| error.to_string())?;
        encode(vec![
            (Value::Int(1), version),
            (Value::Int(2), Value::Array(spaces)),
        ])
        .map_err(|error| error.to_string())
    }

    /// Reads a registry `encode` wrote, refusing any other form: another version, a label it does
    /// not know, a kind its identifier does not name, a plane id or an identifier held twice.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let corrupt = |error: crate::identity::record::RecordError| error.to_string();
        let mut map = Labelled::read(bytes, "the space registry").map_err(corrupt)?;
        let version = map.uint(1).map_err(corrupt)?;
        if version != VERSION {
            return Err(format!(
                "the space registry is of version {version}; this build reads version {VERSION}"
            ));
        }
        let mut spaces: Vec<Space> = Vec::new();
        for item in map.array(2).map_err(corrupt)? {
            let mut entry = Labelled::from_value(item, "a space").map_err(corrupt)?;
            let plane_id = PlaneId(Uuid::from_bytes(entry.id(1).map_err(corrupt)?));
            let kind = entry.text(2).map_err(corrupt)?;
            let text = entry.text(3).map_err(corrupt)?;
            entry.finish().map_err(corrupt)?;
            let identifier = PermguardId::parse(&text)
                .map_err(|error| format!("the space {plane_id} names `{text}`: {error}"))?;
            if identifier.kind().as_str() != kind {
                return Err(format!(
                    "the space {plane_id} is recorded as `{kind}` and names `{identifier}`"
                ));
            }
            let space = Space::new(plane_id, identifier)
                .ok_or_else(|| format!("the space {plane_id} names `{text}`, no Plane"))?;
            spaces.push(space);
        }
        map.finish().map_err(corrupt)?;
        Self::from_spaces(spaces)
    }

    /// This registry without the space `plane_id`, and that space; `None` when it holds none.
    pub fn without(&self, plane_id: PlaneId) -> Option<(Space, Self)> {
        let space = self.get(plane_id)?.clone();
        let spaces = self
            .spaces
            .iter()
            .filter(|held| held.plane_id != plane_id)
            .cloned()
            .collect();
        Some((space, Self { spaces }))
    }

    /// The registry of `spaces`, as a store that keeps them one by one reads them back: refused
    /// when it holds a plane id or an identifier twice.
    pub fn from_spaces(mut spaces: Vec<Space>) -> Result<Self, String> {
        for (at, space) in spaces.iter().enumerate() {
            if spaces[..at]
                .iter()
                .any(|held| held.plane_id == space.plane_id || held.identifier == space.identifier)
            {
                return Err(format!(
                    "the space registry holds {} or `{}` twice",
                    space.plane_id, space.identifier
                ));
            }
        }
        spaces.sort_by_key(Space::plane_id);
        Ok(Self { spaces })
    }
}

/// Whether the starting instance holds the Host's lease: on a volume the one instance under its
/// `LOCK` always does; on a shared Host, the lease holder of the moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lease {
    Held,
    NotHeld,
}

/// A registry reconciled with the configuration, and the spaces that start this time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciled {
    pub spaces: Spaces,
    pub added: Vec<Space>,
}

/// Why an instance's configuration and the Host's registry disagree: `spaces_mismatch`, a refusal
/// at start that names what differs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mismatch {
    /// The configuration names a space the registry does not hold, and this instance does not hold
    /// the lease.
    AddedWithoutLease(String),
    /// The registry holds spaces the configuration no longer names, by identifier: removed, or
    /// their identifier changed.
    Removed(Vec<String>),
    /// Two spaces of the configuration name one identifier.
    Twice(String),
    /// A space's credential names no Plane.
    NotAPlane(String),
    /// The OS random source refused a plane id.
    NoRandom,
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SPACES_MISMATCH}: ")?;
        match self {
            Self::AddedWithoutLease(identifier) => write!(
                f,
                "this instance names the space `{identifier}`, which the Host's registry does not \
                 hold, and does not hold the Host's lease: only the lease holder adds a space"
            ),
            Self::Removed(spaces) => write!(
                f,
                "the Host's registry holds {}, which this instance's configuration does not name: \
                 a space keeps its identifier for life, and removing a space or changing its \
                 identifier needs every instance of the Host stopped",
                spaces.join(", ")
            ),
            Self::Twice(identifier) => write!(
                f,
                "two spaces name `{identifier}`: one identifier is one space of a Host"
            ),
            Self::NotAPlane(identifier) => write!(
                f,
                "`{identifier}` is no Plane a space runs: a space's credential names a Plane"
            ),
            Self::NoRandom => f.write_str("the OS random source refused a plane id"),
        }
    }
}

impl std::error::Error for Mismatch {}

/// Where the space registry is kept: what both backends implement, the volume's here and
/// `postgresql-s3`'s with the Host's shared state (`permguard-postgres` `host_state`).
pub trait SpaceStore: Send + Sync {
    /// The registry, or `None` before the Host's first start.
    fn load(&self) -> Result<Option<Spaces>, String>;
    /// Replaces the registry with `spaces`, durably, before the call returns.
    fn store(&self, spaces: &Spaces) -> Result<(), String>;
    /// Whether this instance holds the Host's lease, the one under which the registry is written.
    fn lease(&self) -> Lease;
}

/// The registry of a Host on a volume: `host/spaces.cbor`, written by the one instance that holds
/// the volume's `LOCK`.
pub struct VolumeSpaces<'a> {
    volume: &'a Volume,
}

impl<'a> VolumeSpaces<'a> {
    pub fn new(volume: &'a Volume) -> Self {
        Self { volume }
    }
}

impl SpaceStore for VolumeSpaces<'_> {
    fn load(&self) -> Result<Option<Spaces>, String> {
        let body = write::read_view(self.volume.host(), FILE, format::VIEW)
            .map_err(|error| format!("reading host/{FILE}: {error}"))?;
        body.map(|body| Spaces::decode(&body).map_err(|error| format!("host/{FILE}: {error}")))
            .transpose()
    }

    fn store(&self, spaces: &Spaces) -> Result<(), String> {
        let body = spaces.encode()?;
        write::replace_view(self.volume.host(), FILE, format::VIEW, &body)
            .map_err(|error| format!("writing host/{FILE}: {error}"))
    }

    fn lease(&self) -> Lease {
        // The volume's `LOCK` is held for as long as the volume is: no other instance runs.
        Lease::Held
    }
}

/// Why the spaces could not be opened at start.
#[derive(Debug)]
pub enum OpenError {
    /// The configuration and the registry disagree.
    Mismatch(Mismatch),
    /// The registry could not be read or written.
    Store(String),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mismatch(mismatch) => mismatch.fmt(f),
            Self::Store(error) => write!(f, "the space registry: {error}"),
        }
    }
}

impl std::error::Error for OpenError {}

/// The state of the Plane `space` runs, `spaces/<plane_id>/data/` below the volume `root`, created
/// on first use, owner-only as every directory of the volume.
pub fn state_dir(
    root: &std::path::Path,
    space: &Space,
) -> Result<permguard_host_core::storage::Dir, permguard_host_core::storage::StorageError> {
    permguard_host_core::storage::Dir::open(root)?
        .subdir(DIRECTORY, true)?
        .subdir(&space.plane_id.to_string(), true)?
        .subdir(DATA, true)
}

/// Removes the directories of `tenant` the Plane of `space` keeps on the volume at `root`,
/// `data/tenants/<tenant>/` and `secrets/tenants/<tenant>/`, each whole: what deleting a tenant
/// removes of a space (`req1-iam-community.md` Tenants on the volume, steps 3 and 6); the runs its
/// stream consumers received, `streams/…/consumer/tenants/<tenant>/`, are the stream engine's to
/// remove. Answers whether anything was there.
pub fn remove_tenant(
    root: &std::path::Path,
    space: &Space,
    tenant: permguard_core::identifier::Tenant,
) -> Result<bool, permguard_host_core::storage::StorageError> {
    let space_dir = permguard_host_core::storage::Dir::open(root)?
        .subdir(DIRECTORY, true)?
        .subdir(&space.plane_id.to_string(), true)?;
    let held = space_dir.subdirs()?;
    let mut removed = false;
    for area in [DATA, SECRETS] {
        if !held.iter().any(|name| name == area) {
            continue;
        }
        let area = space_dir.subdir(area, false)?;
        if !area.subdirs()?.iter().any(|name| name == tenants::TENANTS) {
            continue;
        }
        removed |= area
            .subdir(tenants::TENANTS, false)?
            .remove_tree(&tenant.to_string())?;
    }
    Ok(removed)
}

/// Removes what the Plane of `space` keeps on the volume at `root` of the cluster it follows,
/// `data/tenants/`, `data/fences/` and `secrets/tenants/`, each whole: what a Data Plane's space
/// drops before it joins another Control Plane (`req1-iam-community.md` Moving a Data Plane to
/// another cluster, step 5); the runs its stream consumers received are the stream engine's to
/// remove. Answers whether anything was there.
pub fn remove_cluster(
    root: &std::path::Path,
    space: &Space,
) -> Result<bool, permguard_host_core::storage::StorageError> {
    let space_dir = permguard_host_core::storage::Dir::open(root)?
        .subdir(DIRECTORY, true)?
        .subdir(&space.plane_id.to_string(), true)?;
    let held = space_dir.subdirs()?;
    let mut removed = false;
    for (area, below) in [
        (DATA, tenants::TENANTS),
        (DATA, FENCES),
        (SECRETS, tenants::TENANTS),
    ] {
        if held.iter().any(|name| name == area) {
            removed |= space_dir.subdir(area, false)?.remove_tree(below)?;
        }
    }
    Ok(removed)
}

/// The space of the Plane of `kind` on the volume at `root`, as the Host's registry holds it:
/// `None` when the Host never ran such a Plane. What an offline command, run with every instance
/// stopped, finds a Plane's state through; the registry is one view, replaced whole, so reading it
/// takes no lock. A Host that runs several Planes of `kind` is refused: which one is the command's
/// to name, never this function's to guess.
pub fn space_at(root: &std::path::Path, kind: Kind) -> Result<Option<Space>, String> {
    let host = root.join(permguard_host_core::storage::volume::HOST);
    if !host.is_dir() {
        return Ok(None);
    }
    let dir = permguard_host_core::storage::Dir::open(&host).map_err(|error| error.to_string())?;
    let Some(body) = write::read_view(&dir, FILE, format::VIEW)
        .map_err(|error| format!("reading host/{FILE}: {error}"))?
    else {
        return Ok(None);
    };
    let spaces = Spaces::decode(&body).map_err(|error| format!("host/{FILE}: {error}"))?;
    let mut of_kind = spaces.iter().filter(|space| space.kind() == kind);
    let space = of_kind.next().cloned();
    if of_kind.next().is_some() {
        return Err(format!(
            "this Host runs several Planes of the kind `{}`, each in a space of its own: \
             name the one this command is about",
            kind.as_str()
        ));
    }
    Ok(space)
}

/// A name of a space's own, `<name>/<plane_id>`: what a Host claims by name for a Plane, its key
/// among the Planes it runs and a mutation domain, given per plane id once it runs several Planes
/// of one kind, so two of them never claim one name (`req1-iam-community.md` Host Space
/// Capabilities, Today and target). Made once per process and kept for its life, as the static
/// names it stands beside are.
pub fn qualified(name: &str, plane_id: PlaneId) -> &'static str {
    static NAMES: std::sync::Mutex<std::collections::BTreeSet<&'static str>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let wanted = format!("{name}/{plane_id}");
    let mut names = NAMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(held) = names.get(wanted.as_str()) {
        return held;
    }
    let made: &'static str = Box::leak(wanted.into_boxed_str());
    names.insert(made);
    made
}

/// The plane id a [`qualified`] name ends with; `None` for a name of no space.
pub fn qualified_space(name: &str) -> Option<PlaneId> {
    let (_, plane_id) = name.rsplit_once('/')?;
    PlaneId::parse(plane_id)
}

/// Where the state of the Plane of `kind` is on the volume at `root`, `spaces/<plane_id>/data/`:
/// [`space_at`]'s directory.
pub fn state_at(root: &std::path::Path, kind: Kind) -> Result<Option<std::path::PathBuf>, String> {
    Ok(space_at(root, kind)?.map(|space| root.join(space.directory()).join(DATA)))
}

/// A space's `security_seq` (`req1-iam-community.md` Restore and clone): each security mutation of
/// the space takes the next number in its own operation, raised by the Host's mutation engine in
/// that operation, never a database sequence, and its records carry it.
#[derive(Clone)]
pub struct SecurityCounter {
    engine: std::sync::Arc<dyn crate::operations::mutation::Engine>,
    space: PlaneId,
}

impl SecurityCounter {
    pub fn new(
        engine: std::sync::Arc<dyn crate::operations::mutation::Engine>,
        space: PlaneId,
    ) -> Self {
        Self { engine, space }
    }

    /// The space it numbers.
    pub fn space(&self) -> PlaneId {
        self.space
    }

    /// The number the operation `applying` names takes, the same each time it asks: `None` on an
    /// engine that keeps no counter.
    pub fn next(
        &self,
        applying: &crate::operations::mutation::Applying<'_>,
    ) -> Result<Option<permguard_core::security::SecuritySeq>, String> {
        self.engine.security_seq(applying, &self.space)
    }
}

impl fmt::Debug for SecurityCounter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecurityCounter({})", self.space)
    }
}

/// Opens the Host's spaces at start: reads the registry from `store`, reconciles it with the
/// identifiers of the Planes the configuration runs, and writes it back when spaces were added,
/// before any Plane opens its state.
pub fn open(
    store: &dyn SpaceStore,
    configured: &[PermguardId],
    unix_millis: u64,
) -> Result<Reconciled, OpenError> {
    // The lease first, then the registry: an instance that holds it reads the registry no other
    // instance is adding to.
    let lease = store.lease();
    let held = store.load().map_err(OpenError::Store)?.unwrap_or_default();
    let reconciled = held
        .reconcile(configured, lease, || PlaneId::mint(unix_millis))
        .map_err(OpenError::Mismatch)?;
    if !reconciled.added.is_empty() {
        store.store(&reconciled.spaces).map_err(OpenError::Store)?;
    }
    Ok(reconciled)
}

/// The mutation domain of the space registry's offline changes.
pub const DOMAIN: &str = "spaces";
/// The operation that removes a space.
pub const REMOVE: &str = "spaces.remove";
/// The audit action of a space removed, the operation's outcome.
pub const AUDIT_REMOVED: &str = "host.spaces.removed";

/// Removes the space `plane_id` (`req1-iam-community.md` Configuration and runtime state: `permguard
/// host spaces remove`), offline, with every instance of the Host stopped and the caller holding
/// the volume's `LOCK` or the Host's lease, which `store` writes under: one operation of `engine`,
/// a security mutation of the Host's own space, numbered and recorded whole
/// ([`crate::restore::host::Mutation::SpaceRemoved`]), then `data` removes the space's files or
/// rows and the registry is written without it. A crash after its data went and before the
/// registry was written leaves the space named and empty, and the same command removes it again.
/// Answers the space removed; refused when the registry holds no space `plane_id`, or the Host's
/// own.
pub fn remove(
    engine: &dyn crate::operations::mutation::Engine,
    store: &dyn SpaceStore,
    plane_id: PlaneId,
    initiator: &str,
    data: &dyn Fn(&Space) -> Result<(), String>,
) -> Result<Space, crate::operations::mutation::MutationError<String>> {
    use crate::operations::journal::Initiator;
    use crate::operations::mutation::{Applied, Begin, Failure, MutationError, Outcome};

    if store.lease() == Lease::NotHeld {
        return Err(MutationError::Refused(
            "another instance holds the Host's lease: a space is removed with every instance of \
             the Host stopped"
                .to_owned(),
        ));
    }
    let held = store
        .load()
        .map_err(MutationError::Refused)?
        .unwrap_or_default();
    let (space, rest) = held.without(plane_id).ok_or_else(|| {
        MutationError::Refused(format!("the Host's registry holds no space {plane_id}"))
    })?;
    let outcome = crate::operations::mutation::run_checked_on(
        engine,
        Begin {
            domain: DOMAIN,
            operation: REMOVE,
            action: AUDIT_REMOVED,
            initiator: Initiator::System(initiator.to_owned()),
            request: None,
            target: Some(space.identifier.to_string()),
        },
        || Ok(()),
        |applying| {
            // A security mutation of the Host's own space: it takes the next number of its
            // `security_seq`, and its record carries the space whole (Restore and clone).
            if let Some(seq) = engine
                .security_seq(applying, &PlaneId::HOST)
                .map_err(Failure::Refused)?
            {
                crate::restore::host::record(
                    engine,
                    applying,
                    permguard_core::Subject::System(initiator),
                    seq,
                    &crate::restore::host::Mutation::SpaceRemoved {
                        plane_id: space.plane_id.to_string(),
                        identifier: space.identifier.to_string(),
                    },
                )
                .map_err(Failure::Indeterminate)?;
            }
            data(&space).map_err(Failure::Indeterminate)?;
            store.store(&rest).map_err(Failure::Indeterminate)?;
            Ok(Applied {
                revision: 0,
                target: Some(space.identifier.to_string()),
                value: (),
            })
        },
    )?;
    match outcome {
        Outcome::Applied(()) => Ok(space),
        _ => Err(MutationError::Unrecorded(
            "the removal answered without applying".to_owned(),
        )),
    }
}

/// Removes the directory of `space` below the volume `root`, `spaces/<plane_id>/`, whole: what a
/// space's removal deletes on a volume. Answers whether there was one.
pub fn remove_directory(
    root: &std::path::Path,
    space: &Space,
) -> Result<bool, permguard_host_core::storage::StorageError> {
    permguard_host_core::storage::Dir::open(root)?
        .subdir(DIRECTORY, true)?
        .remove_tree(&space.plane_id.to_string())
}

/// The space `plane_id` removed again on the volume at `root`, whose `LOCK` the caller holds: out
/// of `host/spaces.cbor`, its directory with it. What `restore reconcile` does when it replays a
/// `host spaces remove` on a volume. Answers whether the registry held it.
pub fn remove_on_volume(root: &std::path::Path, plane_id: PlaneId) -> Result<bool, String> {
    let host = permguard_host_core::storage::Dir::open(root)
        .and_then(|dir| dir.subdir(permguard_host_core::storage::volume::HOST, false))
        .map_err(|error| error.to_string())?;
    let held = write::read_view(&host, FILE, format::VIEW)
        .map_err(|error| format!("reading host/{FILE}: {error}"))?
        .map(|body| Spaces::decode(&body).map_err(|error| format!("host/{FILE}: {error}")))
        .transpose()?
        .unwrap_or_default();
    let Some((space, rest)) = held.without(plane_id) else {
        return Ok(false);
    };
    remove_directory(root, &space).map_err(|error| error.to_string())?;
    write::replace_view(&host, FILE, format::VIEW, &rest.encode()?)
        .map_err(|error| format!("writing host/{FILE}: {error}"))?;
    Ok(true)
}

/// The spaces a test lays out before its Host's first start (tests and `test-support` only), so it knows
/// where a Plane's state is before the Plane opens it.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use super::*;

    /// The space of the Plane attested as `identifier` on the volume at `root`, recorded in the
    /// Host's registry as a start reconciles it, a plane id minted for it when the registry holds
    /// none; the volume is claimed and released, as an offline command does. Answers the space and
    /// its data, `spaces/<plane_id>/data/`, created.
    pub fn registered(
        root: &std::path::Path,
        identifier: &str,
    ) -> Result<(Space, std::path::PathBuf), String> {
        let identifier = PermguardId::parse(identifier).map_err(|error| error.to_string())?;
        let volume = Volume::claim(
            root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .map_err(|error| error.to_string())?;
        let store = VolumeSpaces::new(&volume);
        let mut configured: Vec<PermguardId> = store
            .load()?
            .unwrap_or_default()
            .iter()
            .map(|space| space.identifier().clone())
            .collect();
        if !configured.contains(&identifier) {
            configured.push(identifier.clone());
        }
        let reconciled = open(&store, &configured, permguard_core::time::unix_now() * 1000)
            .map_err(|error| error.to_string())?;
        let space = reconciled
            .spaces
            .of(&identifier)
            .cloned()
            .ok_or("the space is recorded")?;
        let data = state_dir(root, &space).map_err(|error| error.to_string())?;
        Ok((space, data.path().to_path_buf()))
    }
}

#[cfg(test)]
mod tests;
