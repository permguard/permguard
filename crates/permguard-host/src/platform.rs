// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's platform record (`req1-iam-community.md` Platform Plane): the last valid document of
//! the partition's Platform Plane, the one place every space reads the partition's Authority, Audit
//! and Inventory Plane from, never from its own configuration.
//!
//! | When        | Here                                                                                   |
//! | ----------- | -------------------------------------------------------------------------------------- |
//! | the document | [`document`]: the JSON both paths serve, `digest` the SHA-256 of its RFC 8785 form without it |
//! | held        | [`HeldPlatform`]: kept in [`PlatformStore`], `host/platform.cbor` on a volume ([`VolumePlatform`]) |
//! | refresh     | [`HeldPlatform::offer`]: a new address at once, a new Audit or Inventory Plane only as the succession its `history` declares, never another Authority Plane: the held record kept and `platform_changed` reported |
//! | trail       | every record followed, its digests before and after (`host.platform.followed`), and every one refused (`host.platform.changed`) |
//! | ready       | a Host that has never held a valid document is not ready ([`HeldPlatform::report`]) |
//! | unreachable | the held record keeps serving, and the Platform Plane is reported unreachable          |
//!
//! Reaching the Platform Plane, proved under `platform.anchor`, is the client's
//! (`permguard-client` `platform_refresh`); the record on `postgresql-s3`, a row of the Host's
//! shared state written under its lease, is the shared backend's.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use permguard_core::identifier::Identifier;
use permguard_core::platform::{Followed, PlatformRecord};
use permguard_objects::cbor::Value;

use crate::identity::record::{Labelled, encode, uint};
use crate::storage::{format, write};

pub mod document;

/// The record's file below `host/`.
pub const FILE: &str = "platform.cbor";
/// The version of the record's form this build writes and reads.
const VERSION: u64 = 1;

/// What holds the Host's readiness until it holds a record, and the capability it reports.
pub const READINESS: &str = "platform";
/// The capability the Host reports degraded while it has none.
pub const HELD: &str = "platform.record";
/// The capability the Host reports degraded while the Platform Plane does not answer.
pub const UNREACHABLE: &str = "platform.unreachable";
/// The capability the Host reports degraded while the Platform Plane publishes a document it does
/// not follow.
pub const CHANGED: &str = permguard_core::codes::iam::PLATFORM_CHANGED;

/// Where the platform record is kept: the volume's here, and `postgresql-s3`'s with the Host's
/// shared state.
pub trait PlatformStore: Send + Sync {
    /// The record, or `None` before the Host first held one.
    fn load(&self) -> Result<Option<PlatformRecord>, String>;
    /// Replaces the record, durably, before the call returns.
    fn store(&self, record: &PlatformRecord) -> Result<(), String>;
}

/// The record of a Host on a volume: `host/platform.cbor`, the document as the Platform Plane
/// served it, read again and checked whole at every start.
pub struct VolumePlatform {
    host: std::path::PathBuf,
}

impl VolumePlatform {
    /// The record below the volume at `root`.
    pub fn new(root: &std::path::Path) -> Self {
        Self {
            host: root.join(crate::storage::volume::HOST),
        }
    }

    fn dir(&self) -> Result<crate::storage::Dir, String> {
        crate::storage::Dir::open(&self.host).map_err(|error| error.to_string())
    }
}

impl PlatformStore for VolumePlatform {
    fn load(&self) -> Result<Option<PlatformRecord>, String> {
        let body = write::read_view(&self.dir()?, FILE, format::VIEW)
            .map_err(|error| format!("reading host/{FILE}: {error}"))?;
        body.map(|body| decode(&body).map_err(|error| format!("host/{FILE}: {error}")))
            .transpose()
    }

    fn store(&self, record: &PlatformRecord) -> Result<(), String> {
        let body = encode_record(record)?;
        write::replace_view(&self.dir()?, FILE, format::VIEW, &body)
            .map_err(|error| format!("writing host/{FILE}: {error}"))
    }
}

/// The record as `host/platform.cbor` holds it: deterministic CBOR, `{1: version, 2: the
/// document}`, the document in its canonical JSON, so its digest is checked again when read.
fn encode_record(record: &PlatformRecord) -> Result<Vec<u8>, String> {
    let version = uint(VERSION).map_err(|error| error.to_string())?;
    encode(vec![
        (Value::Int(1), version),
        (Value::Int(2), Value::Bytes(document::encode(record)?)),
    ])
    .map_err(|error| error.to_string())
}

/// Reads a record `encode_record` wrote, refusing another version, a label it does not know, and a
/// document that is no platform record.
fn decode(bytes: &[u8]) -> Result<PlatformRecord, String> {
    let corrupt = |error: crate::identity::record::RecordError| error.to_string();
    let mut map = Labelled::read(bytes, "the platform record").map_err(corrupt)?;
    let version = map.uint(1).map_err(corrupt)?;
    if version != VERSION {
        return Err(format!(
            "the platform record is of version {version}; this build reads version {VERSION}"
        ));
    }
    let body = map.bytes(2).map_err(corrupt)?;
    map.finish().map_err(corrupt)?;
    document::decode(&body)
}

/// Where the Host records what it follows: its trail.
pub trait PlatformRecorder: Send + Sync {
    /// The Host follows a record: its digest before, none at the first, and after.
    fn followed(&self, before: Option<&str>, after: &str, change: &str) -> Result<(), String>;
    /// The Host refuses to follow a record, `platform_changed`.
    fn refused(&self, held: &str, offered: &str, reason: &str) -> Result<(), String>;
}

/// The Host's trail as the [`PlatformRecorder`]: `host.platform.followed` and
/// `host.platform.changed`, both `security` records.
pub struct TrailRecorder(pub Arc<crate::audit::Engine>);

impl PlatformRecorder for TrailRecorder {
    fn followed(&self, before: Option<&str>, after: &str, change: &str) -> Result<(), String> {
        let mut facts = vec![
            ("after", permguard_core::Fact::Text(after)),
            ("change", permguard_core::Fact::Text(change)),
        ];
        if let Some(before) = before {
            facts.push(("before", permguard_core::Fact::Text(before)));
        }
        let event = permguard_core::AuditEvent::new(
            crate::audit::AUDIT_PLATFORM_FOLLOWED,
            permguard_core::Subject::System("platform"),
        )
        .with_facts(&facts);
        self.0
            .append(&event, None)
            .map_err(|error| error.to_string())
    }

    fn refused(&self, held: &str, offered: &str, reason: &str) -> Result<(), String> {
        let facts = [
            ("held", permguard_core::Fact::Text(held)),
            ("offered", permguard_core::Fact::Text(offered)),
            ("reason", permguard_core::Fact::Text(reason)),
        ];
        let event = permguard_core::AuditEvent::new(
            crate::audit::AUDIT_PLATFORM_CHANGED,
            permguard_core::Subject::System("platform"),
        )
        .with_facts(&facts);
        self.0
            .append(&event, None)
            .map_err(|error| error.to_string())
    }
}

/// What a document offered to the Host did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offered {
    /// The Host holds it now: the first, or one it follows from the one held.
    Held(Followed),
    /// The Host keeps the record it holds and reports `platform_changed`.
    Refused(String),
}

/// What is told of each record the Host comes to hold.
pub type Follower = Box<dyn Fn(&PlatformRecord) + Send + Sync>;

/// The platform record a Host holds, and how the Platform Plane stands.
pub struct HeldPlatform {
    /// The Platform Plane this Host follows: `platform.identifier`.
    platform: Identifier,
    record: RwLock<Option<PlatformRecord>>,
    store: Option<Arc<dyn PlatformStore>>,
    recorder: Option<Arc<dyn PlatformRecorder>>,
    followers: Mutex<Vec<Follower>>,
    /// Whether this process read a document from the Platform Plane since it started.
    fetched: AtomicBool,
    /// Why the Platform Plane did not answer at the last attempt.
    unreachable: Mutex<Option<String>>,
    /// Why the last document offered was not followed.
    changed: Mutex<Option<String>>,
    /// An Audit or Inventory Plane refused this Host `infrastructure_mismatch`: read the document
    /// again at once.
    wanted: AtomicBool,
}

impl std::fmt::Debug for HeldPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldPlatform")
            .field("platform", &self.platform.to_string())
            .field(
                "digest",
                &self.current().map(|held| held.digest().to_owned()),
            )
            .finish_non_exhaustive()
    }
}

impl HeldPlatform {
    /// The record of the Platform Plane `platform`, none held yet, kept nowhere: a test, or a
    /// client that holds what it reads for one run.
    pub fn in_memory(platform: Identifier) -> Self {
        Self {
            platform,
            record: RwLock::default(),
            store: None,
            recorder: None,
            followers: Mutex::default(),
            fetched: AtomicBool::new(false),
            unreachable: Mutex::default(),
            changed: Mutex::default(),
            wanted: AtomicBool::new(false),
        }
    }

    /// The record of `platform` kept in `store`, what it held restored: a record of another
    /// Platform Plane, or one that no longer reads, is not held, and the Host is not ready until it
    /// reads the document again.
    pub fn kept_in(platform: Identifier, store: Arc<dyn PlatformStore>) -> Self {
        let held = match store.load() {
            Ok(Some(record)) if *record.platform() == platform => Some(record),
            Ok(Some(record)) => {
                tracing::warn!(
                    event.name = "host.platform_unrestored",
                    component = "host",
                    held = %record.platform(),
                    platform = %platform,
                    "the platform record kept is another Platform Plane's: none is held until \
                     this one is read"
                );
                None
            }
            Ok(None) => None,
            Err(error) => {
                tracing::warn!(
                    event.name = "host.platform_unrestored",
                    component = "host",
                    error = %error,
                    "the platform record kept could not be read: none is held until it is read \
                     again"
                );
                None
            }
        };
        let platform = Self {
            store: Some(store),
            ..Self::in_memory(platform)
        };
        *platform
            .record
            .write()
            .unwrap_or_else(PoisonError::into_inner) = held;
        platform
    }

    /// The same, recording what it follows and refuses through `recorder`, the Host's trail.
    #[must_use]
    pub fn recording(mut self, recorder: Arc<dyn PlatformRecorder>) -> Self {
        self.recorder = Some(recorder);
        self
    }

    /// The Platform Plane this Host follows.
    pub fn platform(&self) -> &Identifier {
        &self.platform
    }

    /// The record held: what every space reads the partition's Planes from.
    pub fn current(&self) -> Option<PlatformRecord> {
        self.record
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether this process read a document from the Platform Plane since it started: what a
    /// restored Authority Plane waits for before it issues a token toward an Audit or Inventory
    /// Plane.
    pub fn fetched(&self) -> bool {
        self.fetched.load(Ordering::SeqCst)
    }

    /// Tells `follower` the record held now, and every document held from now on, read again
    /// unchanged included.
    pub fn follow(&self, follower: Follower) {
        if let Some(record) = self.current() {
            follower(&record);
        }
        self.followers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(follower);
    }

    /// Asks the document again at once: an Audit or Inventory Plane refused this Host
    /// `infrastructure_mismatch` (Platform Plane, Refresh).
    pub fn want(&self) {
        self.wanted.store(true, Ordering::SeqCst);
    }

    /// Whether the document was asked again since the last read, taking the ask.
    pub fn take_wanted(&self) -> bool {
        self.wanted.swap(false, Ordering::SeqCst)
    }

    /// The document the Platform Plane served, read and checked: held when it is the first or one
    /// the held record follows ([`PlatformRecord::follow`]), kept and recorded first; otherwise
    /// refused, the held record kept, the refusal recorded and reported as `platform_changed`.
    pub fn offer(&self, offered: PlatformRecord) -> Offered {
        self.fetched.store(true, Ordering::SeqCst);
        *self
            .unreachable
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        if *offered.platform() != self.platform {
            return self.refuse(
                "",
                offered.digest(),
                format!(
                    "the document is published by `{}`, not by `{}`, the Platform Plane this \
                     Host names in platform.identifier",
                    offered.platform(),
                    self.platform
                ),
            );
        }
        let mut record = self.record.write().unwrap_or_else(PoisonError::into_inner);
        let (followed, before) = match record.as_ref() {
            None => (Followed::Moved, None),
            Some(held) => match held.follow(&offered) {
                Ok(followed) => (followed, Some(held.digest().to_owned())),
                Err(unfollowed) => {
                    let held = held.digest().to_owned();
                    drop(record);
                    return self.refuse(&held, offered.digest(), unfollowed.to_string());
                }
            },
        };
        *self.changed.lock().unwrap_or_else(PoisonError::into_inner) = None;
        if followed == Followed::Same {
            // Read again: those that wait for a document read by this process are told too.
            drop(record);
            self.tell(&offered);
            return Offered::Held(followed);
        }
        let change = match (&followed, &before) {
            (_, None) => "first",
            (Followed::Succeeded(_), _) => "succession",
            _ => "address",
        };
        if let Some(recorder) = &self.recorder
            && let Err(error) = recorder.followed(before.as_deref(), offered.digest(), change)
        {
            // Nothing is followed unrecorded: the held record stays, and the next read tries again.
            drop(record);
            return self.unrecorded(&error);
        }
        if let Some(store) = &self.store
            && let Err(error) = store.store(&offered)
        {
            drop(record);
            return self.unrecorded(&error);
        }
        tracing::info!(
            event.name = "host.platform_followed",
            component = "host",
            before = before.as_deref().unwrap_or_default(),
            after = offered.digest(),
            change,
            "the Host follows the Platform Plane's document"
        );
        *record = Some(offered.clone());
        drop(record);
        self.tell(&offered);
        Offered::Held(followed)
    }

    fn tell(&self, record: &PlatformRecord) {
        for follower in self
            .followers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            follower(record);
        }
    }

    /// Why the Host does not follow the document the Platform Plane publishes now
    /// (`platform_changed`); `None` while it follows it.
    pub fn changed(&self) -> Option<String> {
        self.changed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Why the Platform Plane did not answer the last read; `None` while it answers.
    pub fn unreachable_reason(&self) -> Option<String> {
        self.unreachable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The Platform Plane did not answer, or served no document this Host reads: what is held
    /// keeps serving, and the Host reports it unreachable.
    pub fn unreachable(&self, reason: String) {
        *self
            .unreachable
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(reason);
    }

    fn refuse(&self, held: &str, offered: &str, reason: String) -> Offered {
        tracing::error!(
            event.name = "host.platform_changed",
            component = "host",
            held,
            offered,
            reason = %reason,
            "the Platform Plane publishes a document this Host does not follow: it keeps the \
             record it holds"
        );
        if let Some(recorder) = &self.recorder
            && let Err(error) = recorder.refused(held, offered, &reason)
        {
            tracing::warn!(
                event.name = "host.platform_changed_unrecorded",
                component = "host",
                error = %error,
                "the refusal of the Platform Plane's document could not be recorded"
            );
        }
        *self.changed.lock().unwrap_or_else(PoisonError::into_inner) = Some(reason.clone());
        Offered::Refused(reason)
    }

    fn unrecorded(&self, error: &str) -> Offered {
        let reason = format!("the document could not be kept: {error}");
        self.unreachable(reason.clone());
        Offered::Refused(reason)
    }

    /// Whether the Platform Plane did not answer the last read: the record held serves meanwhile.
    pub fn is_unreachable(&self) -> bool {
        self.unreachable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Whether the Platform Plane publishes a document the Host does not follow
    /// (`platform_changed`).
    pub fn is_changed(&self) -> bool {
        self.changed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Reports how the Host stands toward its Platform Plane on `lifecycle`: readiness held while it
    /// has never held a record; `platform_changed` while the Platform Plane publishes a document it
    /// does not follow; the Platform Plane unreachable while it does not answer.
    pub fn report(&self, lifecycle: &permguard_core::lifecycle::Lifecycle) {
        use permguard_core::lifecycle::HOST;
        if self.current().is_some() {
            lifecycle.release_as(READINESS, HELD);
        } else {
            lifecycle.hold_as(
                READINESS,
                HELD,
                format!(
                    "no document of the Platform Plane `{}` is held yet: the Host is not ready \
                     until it reads one",
                    self.platform
                ),
            );
        }
        match self
            .changed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            Some(reason) => lifecycle.degrade(HOST, CHANGED, reason),
            None => lifecycle.restore(HOST, CHANGED),
        }
        match self
            .unreachable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            Some(reason) => lifecycle.degrade(
                HOST,
                UNREACHABLE,
                format!("the Platform Plane is unreachable: {reason}"),
            ),
            None => lifecycle.restore(HOST, UNREACHABLE),
        }
    }
}

/// A record for a test's Host, kept on its volume before it first starts: the Host it names then
/// works without a Platform Plane answering, as one that read it before does.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use permguard_core::identifier::Identifier;
    use permguard_core::platform::{AuthorityPlane, PlatformRecord, SharedPlane};

    use super::{PlatformStore as _, VolumePlatform};

    /// The development partition's record, its Authority Plane at `authority`.
    pub fn record(authority: &str) -> Result<PlatformRecord, String> {
        let id = |path: &str| {
            Identifier::parse(&format!("permguard://localhost/global/local/{path}"))
                .map_err(|error| format!("{path}: {error}"))
        };
        let shared = |path: &str, port: u16| -> Result<SharedPlane, String> {
            Ok(SharedPlane {
                identifier: id(path)?,
                peer: "https://localhost:5445".to_owned(),
                url: format!("https://localhost:{port}"),
                history: Vec::new(),
            })
        };
        super::document::sealed(
            id("platform-plane")?,
            AuthorityPlane {
                identifier: id("authority-plane")?,
                url: authority.to_owned(),
                issuer: authority.to_owned(),
            },
            shared("audit-plane", 9443)?,
            shared("inventory-plane", 10443)?,
        )
    }

    /// Keeps `record` as the platform record of the volume at `root`.
    pub fn keep(root: &std::path::Path, record: &PlatformRecord) -> Result<(), String> {
        crate::storage::Dir::create_root(root)
            .and_then(|dir| dir.subdir(crate::storage::volume::HOST, true))
            .map_err(|error| format!("the volume's host directory: {error}"))?;
        VolumePlatform::new(root).store(record)
    }
}

#[cfg(test)]
mod tests;
