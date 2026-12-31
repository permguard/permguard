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
//! | credentials | each credential the Host holds of a kind among `infrastructure.sources`, at every start against the record held, at the first against the first document read ([`check_credentials`], [`HeldPlatform::admitting`]) |
//!
//! Reaching the Platform Plane, proved under `platform.anchor`, is the client's
//! (`permguard-client` `platform_refresh`); the record on `postgresql-s3`, a row of the Host's
//! shared state written under its lease, is the shared backend's.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use permguard_core::Config;
use permguard_core::identifier::{Kind, PermguardId};
use permguard_core::platform::{
    Followed, PlatformRecord, SETTING_INFRASTRUCTURE_SOURCES, SourceKind,
};
use permguard_objects::cbor::Value;

use permguard_host_core::records::{Labelled, encode, uint};
use permguard_host_core::storage::{format, write};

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
            host: root.join(permguard_host_core::storage::volume::HOST),
        }
    }

    fn dir(&self) -> Result<permguard_host_core::storage::Dir, String> {
        permguard_host_core::storage::Dir::open(&self.host).map_err(|error| error.to_string())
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
    let corrupt = |error: permguard_host_core::records::RecordError| error.to_string();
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
    platform: PermguardId,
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
    /// The credentials the Host holds, each of a kind the first document must admit.
    admitting: Vec<HeldCredential>,
    /// Why the Host stops: the first document names no source of a credential it holds.
    stopped: Mutex<Option<String>>,
    /// What stops the Host then.
    stop: Option<Stop>,
}

/// What stops the Host when the first document names no source of a credential it holds.
pub type Stop = Box<dyn Fn() + Send + Sync>;

/// A credential a Host holds, its own or a space's, by the setting that states it and its kind
/// (`req1-iam-community.md` The infrastructure's sources, At the Host): a certificate with its key
/// and chain is `x509`, an SVID from the Workload API `spiffe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldCredential {
    /// The setting, `credential` for the Host's own, `<plane>Plane.credential` for a space's.
    pub setting: &'static str,
    pub kind: SourceKind,
}

/// The credentials a Host's spaces hold, its own among them, each by its kind; `None` on a Host
/// that runs the Platform Plane or the Authority Plane, the trust root, which proves every space
/// by a certificate under `platform.anchor` whatever `infrastructure.sources` names (SEC-050).
pub fn held_credentials<'a>(
    spaces: impl IntoIterator<Item = (&'a crate::credential::Space, &'a Config)>,
) -> Result<Option<Vec<HeldCredential>>, String> {
    let mut held = Vec::new();
    for (space, config) in spaces {
        if matches!(space.kind, Kind::PlatformPlane | Kind::AuthorityPlane) {
            return Ok(None);
        }
        let kind = match crate::credential::svid_of(config, space)? {
            Some(_) => SourceKind::Spiffe,
            None => SourceKind::X509,
        };
        held.push(HeldCredential {
            setting: space.section,
            kind,
        });
    }
    Ok(Some(held))
}

/// Refuses a credential the Host holds of a kind no source of `record`'s `infrastructure.sources`
/// has, naming its setting (SEC-054): a certificate where every source is `spiffe`, an SVID where
/// every source is `x509`. Which source signed it is `/token`'s to judge (SEC-053).
pub fn check_credentials(record: &PlatformRecord, held: &[HeldCredential]) -> Result<(), String> {
    let Some(refused) = held
        .iter()
        .find(|credential| !record.admits(credential.kind))
    else {
        return Ok(());
    };
    let (what, give) = match refused.kind {
        SourceKind::X509 => ("a certificate", "an SVID of a `spiffe` source"),
        SourceKind::Spiffe => ("an SVID", "a certificate of an `x509` source"),
    };
    let named: Vec<String> = record
        .infrastructure()
        .iter()
        .map(|source| format!("{} ({})", source.name, source.kind))
        .collect();
    Err(format!(
        "`{}` is {what}, of kind `{}`, and the platform's {SETTING_INFRASTRUCTURE_SOURCES} names \
         no source of that kind, only {}: a Host proves its operational traffic only by a \
         credential of a source the platform names; give it {give} it names",
        refused.setting,
        refused.kind,
        named.join(", ")
    ))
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
    pub fn in_memory(platform: PermguardId) -> Self {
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
            admitting: Vec::new(),
            stopped: Mutex::default(),
            stop: None,
        }
    }

    /// The record of `platform` kept in `store`, what it held restored: a record of another
    /// Platform Plane, or one that no longer reads, is not held, and the Host is not ready until it
    /// reads the document again.
    pub fn kept_in(platform: PermguardId, store: Arc<dyn PlatformStore>) -> Self {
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

    /// The same, the first document it reads checked against `held`, the credentials the Host
    /// holds ([`check_credentials`]): one that names no source of their kind is not held, and
    /// `stop` stops the Host, refusing to start (SEC-054), its reason [`Self::stop_reason`]. A
    /// record held already is checked at start by the caller; a refresh that removes a kind is
    /// followed, the Host refused its next token and its next start (`req1-iam-community.md` The
    /// infrastructure's sources, Changing them).
    #[must_use]
    pub fn admitting(mut self, held: Vec<HeldCredential>, stop: Stop) -> Self {
        self.admitting = held;
        self.stop = Some(stop);
        self
    }

    /// Why the Host stops, once the first document names no source of a credential it holds.
    pub fn stop_reason(&self) -> Option<String> {
        self.stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The Platform Plane this Host follows.
    pub fn platform(&self) -> &PermguardId {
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
        if let Err(reason) = check_credentials(&offered, &self.admitting) {
            if record.is_none() {
                drop(record);
                return self.stop(reason);
            }
            // Followed, as every change of the sources is: the Authority Plane refuses this
            // Host's next token, and its next start refuses the record it then holds.
            tracing::error!(
                event.name = "host.platform_infrastructure_removed",
                component = "host",
                reason = %reason,
                "the Platform Plane no longer names a source of a credential this Host holds: its \
                 next token and its next start are refused"
            );
        }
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

    /// The first document names no source of a credential the Host holds: nothing is held, and
    /// the Host stops.
    fn stop(&self, reason: String) -> Offered {
        tracing::error!(
            event.name = "host.platform_infrastructure_refused",
            component = "host",
            reason = %reason,
            "the Platform Plane names no source of a credential this Host holds: it stops"
        );
        *self.stopped.lock().unwrap_or_else(PoisonError::into_inner) = Some(reason.clone());
        if let Some(stop) = &self.stop {
            stop();
        }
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
    use permguard_core::identifier::{Kind, Name, PermguardId, Tenant};
    use permguard_core::platform::{
        AuthorityPlane, PlatformRecord, SharedPlane, development_infrastructure,
    };

    use super::{PlatformStore as _, VolumePlatform};

    /// The development partition's record, its Authority Plane at `authority`, its Audit and
    /// Inventory Plane named `default`, as the shipped configurations name them, its Hosts and
    /// Planes proved by the development CA's source, `local`, as `autogenerate` names it.
    pub fn record(authority: &str) -> Result<PlatformRecord, String> {
        let scope = crate::credential::development_scope()?;
        let singleton = |kind: Kind| {
            PermguardId::singleton(&scope, kind).map_err(|error| format!("{kind}: {error}"))
        };
        let default = Name::parse("default").map_err(|error| error.to_string())?;
        let shared = |kind: Kind, port: u16| -> Result<SharedPlane, String> {
            Ok(SharedPlane {
                identifier: PermguardId::instance(&scope, Tenant::Platform, kind, &default)
                    .map_err(|error| format!("{kind}: {error}"))?,
                peer: "https://localhost:5445".to_owned(),
                url: format!("https://localhost:{port}"),
                history: Vec::new(),
            })
        };
        super::document::sealed(
            singleton(Kind::PlatformPlane)?,
            development_infrastructure(),
            AuthorityPlane {
                identifier: singleton(Kind::AuthorityPlane)?,
                url: authority.to_owned(),
                issuer: authority.to_owned(),
            },
            shared(Kind::AuditPlane, 9443)?,
            shared(Kind::InventoryPlane, 10443)?,
        )
    }

    /// Keeps `record` as the platform record of the volume at `root`.
    pub fn keep(root: &std::path::Path, record: &PlatformRecord) -> Result<(), String> {
        permguard_host_core::storage::Dir::create_root(root)
            .and_then(|dir| dir.subdir(permguard_host_core::storage::volume::HOST, true))
            .map_err(|error| format!("the volume's host directory: {error}"))?;
        VolumePlatform::new(root).store(record)
    }
}

#[cfg(test)]
mod tests;
