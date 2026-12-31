// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Which mirrors this plane holds, and which one a request names.
//!
//! # Directories are identities, requests are names
//!
//! A mirror lives at `tenants/<tenant>/zones/<zone-id>/ledgers/<ledger-id>` in its Data Plane's
//! space ([`crate::layout`]) — identities, so a rename on the control plane never moves a
//! directory and two zones cannot collide over a reused name. A PEP, on the other hand, names
//! what a human configured: `zone: "acme"`, `ledger: "main-ledger"`.
//!
//! The bridge is the `LEDGER` file the synchronization loop writes beside
//! every mirror: the identities *and* the names it was told, plus the server
//! that told it. Reading it costs one small file per mirror, so a lookup is a
//! directory listing and nothing more — and a request may name either form,
//! the identity or the name, because both are in front of us.
//!
//! # What is refused
//!
//! A zone/ledger pair with no directory is a **404**: this plane does not
//! serve that ledger, and saying so plainly is more useful than a deny that
//! looks like a policy decision. The same is true of a mirror that is present
//! but empty — a ledger nobody has applied to yet has no history to evaluate.

use std::path::{Path, PathBuf};

use permguard_core::identifier::{HostId, LedgerId, ZoneId, host_id};
use serde::{Deserialize, Serialize};

/// What the synchronization loop records beside a mirror, so a plane that
/// only sees the volume can still answer a request that names things.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub zone_id: ZoneId,
    pub zone_name: String,
    pub ledger_id: LedgerId,
    pub ledger_name: String,
    /// The server this mirror came from — what the audit record names.
    pub server: String,
    /// The coordinator Host that serves it, as 32 lowercase hex digits (WP-7.2a): what tells its
    /// coordinator apart, the path naming none.
    #[serde(
        default,
        with = "host_id::hex::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub authority: Option<HostId>,
    /// The `policy.mirror` task that listed it, `<membership-id>/<task-id>` (WP-7.2a): only that
    /// task's complete listing is evidence it is no longer served.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    /// The tenant of the ledger's zone, as its coordinator listed it: what the resource of a
    /// call on it names, and whose fence it is served under.
    pub tenant: permguard_core::identifier::Tenant,
}

/// The file that carries it, inside the mirror.
pub const IDENTITY_FILE: &str = "LEDGER";

/// One mirror on the volume: where it is, and what it is called.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mirror {
    pub path: PathBuf,
    pub identity: Identity,
}

impl Mirror {
    /// Whether this mirror answers to the pair a request named — by name, or
    /// by identity, since a PEP configured with either is a PEP that works.
    pub fn answers_to(&self, zone: &str, ledger: &str) -> bool {
        (self.identity.zone_name == zone || ZoneId::parse(zone) == Some(self.identity.zone_id))
            && (self.identity.ledger_name == ledger
                || LedgerId::parse(ledger) == Some(self.identity.ledger_id))
    }

    /// How this mirror reads to a person: by its zone and ledger names. For answers to an authorized
    /// caller and the audit channel only — never a log line or a metric label.
    pub fn display_name(&self) -> String {
        format!("{}/{}", self.identity.zone_name, self.identity.ledger_name)
    }

    /// The mirror as a log names it: by its zone and ledger ids, never by their names, which are
    /// tenant identifiers P10 keeps out of logs. [`Self::display_name`] is for answers to an authorized
    /// caller.
    pub fn log_id(&self) -> String {
        format!("{}/{}", self.identity.zone_id, self.identity.ledger_id)
    }
}

/// Writes the identity file. Called by the synchronization loop on every
/// round, so a rename upstream reaches this plane with the next sync.
pub fn record(mirror_path: &Path, identity: &Identity) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(identity)
        .map_err(|error| format!("describing the ledger identity: {error}"))?;

    // Through the storage library (WP-1.11): atomic and flushed, so a crash never leaves a
    // torn identity for the next start to read.
    permguard_host_core::storage::Dir::open(mirror_path)
        .and_then(|dir| {
            permguard_host_core::storage::write::replace_bytes(&dir, IDENTITY_FILE, &bytes)
        })
        .map_err(|error| format!("writing the ledger identity: {error}"))
}

/// The freshness marker: its modification time is the moment the round that last confirmed this
/// mirror against its control plane started.
///
/// Touched by the synchronization loop on every round that ends in a verified
/// answer — advanced, unchanged, or legitimately empty — because freshness is
/// about *confirmation*, not change: a ledger that never moves is perfectly
/// fresh as long as somebody keeps asking. Never touched on failure, which is
/// what lets its age mean something. Beside no ref, it is what tells a ledger
/// confirmed empty from one never mirrored (BUG-0435).
///
/// A mirror's age counts from the start of the round that confirmed it, the instant its first
/// request was sent, never from the answer's arrival (`req1-iam-community.md`, Revocation
/// bounds): an answer delayed in transit, or held back on the path, never makes a mirror fresher
/// than its request.
pub const SYNCED_FILE: &str = "SYNCED";

/// Marks this mirror as confirmed by the round that started at `round_started`.
pub fn touch_synced(mirror_path: &Path, round_started: std::time::SystemTime) {
    // Content-free on purpose: the mtime is the datum. Written, then dated back to the round's
    // start; a marker that cannot be dated keeps the time of its write, the later one, which a
    // bound reads as fresher: so it is removed instead, and the mirror reads as never confirmed,
    // which a deployment that sets `expire_after` takes as expired, never as unbounded.
    let marker = mirror_path.join(SYNCED_FILE);
    let dated = std::fs::write(&marker, b"").and_then(|()| {
        std::fs::OpenOptions::new()
            .write(true)
            .open(&marker)
            .and_then(|file| file.set_modified(round_started))
    });
    if dated.is_err() {
        let _ = std::fs::remove_file(&marker);
    }
}

/// How long ago this mirror was last confirmed, when it can be dated.
///
/// `None` for a mirror with no marker, or one dated after now: how stale it is cannot be told, so
/// a bound reads it as expired, never as fresh.
pub fn synced_age(mirror_path: &Path) -> Option<std::time::Duration> {
    let modified = std::fs::metadata(mirror_path.join(SYNCED_FILE))
        .ok()?
        .modified()
        .ok()?;

    std::time::SystemTime::now().duration_since(modified).ok()
}

/// The divergence marker: present while the coordinator presents a history this mirror does not
/// continue — a head below the one held, another head at its counter, or one that does not descend
/// from it — and holding the refusal's words (BUG-0445).
///
/// Written by the synchronization loop on such a refusal and removed by the next round that ends
/// in a verified answer. While it is there the mirror is not served: what it holds is a commit its
/// coordinator no longer stands behind.
pub const DIVERGED_FILE: &str = "DIVERGED";

/// Marks this mirror as diverged from its coordinator, `reason` the refusal.
///
/// Atomic and flushed, through the storage library: the marker is what stops the mirror from
/// being served, so a failure to write it is the caller's to report.
pub fn mark_diverged(mirror_path: &Path, reason: &str) -> Result<(), String> {
    permguard_host_core::storage::Dir::open(mirror_path)
        .and_then(|dir| {
            permguard_host_core::storage::write::replace_bytes(
                &dir,
                DIVERGED_FILE,
                reason.as_bytes(),
            )
        })
        .map_err(|error| format!("marking the mirror diverged: {error}"))
}

/// Why this mirror diverged from its coordinator, while it does.
pub fn diverged(mirror_path: &Path) -> Option<String> {
    let bytes = std::fs::read(mirror_path.join(DIVERGED_FILE)).ok()?;

    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Forgets the divergence: the coordinator's answer verified again.
pub fn clear_diverged(mirror_path: &Path) {
    let path = mirror_path.join(DIVERGED_FILE);
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
}

/// The lapse marker: present while the `policy.mirror` task that listed this mirror is past the
/// offline grace its coordinator signed into the lease policy, and holding the refusal's words
/// (BUG-0437).
///
/// Written by the synchronization loop and removed by the round that finds the task leased again.
/// While it is there the mirror is not served: the coordinator bounded how long its policies are
/// served unreached, and the bound has passed.
pub const LAPSED_FILE: &str = "LAPSED";

/// Marks this mirror as lapsed, `reason` the refusal.
///
/// Atomic and flushed, as [`mark_diverged`]: the marker is what stops the mirror from being
/// served.
pub fn mark_lapsed(mirror_path: &Path, reason: &str) -> Result<(), String> {
    permguard_host_core::storage::Dir::open(mirror_path)
        .and_then(|dir| {
            permguard_host_core::storage::write::replace_bytes(&dir, LAPSED_FILE, reason.as_bytes())
        })
        .map_err(|error| format!("marking the mirror lapsed: {error}"))
}

/// Why this mirror's task is past its offline grace, while it is.
pub fn lapsed(mirror_path: &Path) -> Option<String> {
    let bytes = std::fs::read(mirror_path.join(LAPSED_FILE)).ok()?;

    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Forgets the lapse: the task is leased again.
pub fn clear_lapsed(mirror_path: &Path) {
    let path = mirror_path.join(LAPSED_FILE);
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
}

/// Reads the identity file of one mirror.
pub fn identity_of(mirror_path: &Path) -> Option<Identity> {
    let bytes = std::fs::read(mirror_path.join(IDENTITY_FILE)).ok()?;

    serde_json::from_slice(&bytes).ok()
}

/// Every mirror the volume holds that this plane serves from, with its names.
///
/// A directory without a readable identity file is skipped rather than
/// guessed at: it is a mirror mid-creation, or one written by something that
/// is not this loop, and either way it is not something to serve from.
pub fn mirrors(root: &Path) -> Vec<Mirror> {
    identified(root, crate::layout::on_disk(root).unwrap_or_default())
}

/// [`mirrors`] of `tenant` alone, reading that tenant's directory and no other
/// (`req1-iam-community.md` Tenants on the volume, At rest, by directory).
pub fn mirrors_of(root: &Path, tenant: permguard_core::identifier::Tenant) -> Vec<Mirror> {
    identified(root, crate::layout::on_disk_of(root, tenant))
}

/// The mirrors of `on_disk` that carry a readable identity, in path order.
fn identified(root: &Path, on_disk: Vec<crate::layout::Mirror>) -> Vec<Mirror> {
    let mut held: Vec<Mirror> = on_disk
        .into_iter()
        .filter_map(|mirror| {
            let path = mirror.path(root);
            identity_of(&path).map(|identity| Mirror { path, identity })
        })
        .collect();
    held.sort_by(|left, right| left.path.cmp(&right.path));

    held
}

/// An alias the configuration assigns (WP-7.2d, F-17): the pair of names a request uses, and the
/// one authority whose mirror they resolve to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    pub zone: String,
    pub ledger: String,
    /// The coordinator Host, as its mirrors' identity names it.
    pub authority: HostId,
}

impl Alias {
    /// The alias as the configuration declares it.
    pub fn from_config(alias: &permguard_core::mirrors::MirrorAlias) -> Self {
        Self {
            zone: alias.zone.clone(),
            ledger: alias.ledger.clone(),
            authority: alias.authority,
        }
    }
}

type Assigned = std::sync::RwLock<std::collections::BTreeMap<PathBuf, Vec<Alias>>>;

/// The aliases each mirrors root resolves through, assigned once by the plane that serves it: the
/// gate, the decision path, the temporal path and the round all resolve names here, so none of
/// them can answer from another ledger than the one the others authorized.
fn assigned() -> &'static Assigned {
    static ASSIGNED: std::sync::OnceLock<Assigned> = std::sync::OnceLock::new();
    ASSIGNED.get_or_init(Default::default)
}

/// Assigns `aliases` to the mirrors under `root` (WP-7.2d).
pub fn assign_aliases(root: &Path, aliases: Vec<Alias>) {
    assigned()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(root.to_path_buf(), aliases);
}

/// The alias `root` assigns to the pair a request named, if any.
fn alias_of(root: &Path, zone: &str, ledger: &str) -> Option<Alias> {
    assigned()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(root)?
        .iter()
        .find(|alias| alias.zone == zone && alias.ledger == ledger)
        .cloned()
}

/// The mirrors that answer to `zone`/`ledger`: every mirror answering to the names, or, where an
/// alias assigns the pair, only the one of its authority — never another claimant. A call that
/// names its tenant reads that tenant's mirrors alone; one whose route names none, every tenant's.
fn answering(
    root: &Path,
    tenant: Option<permguard_core::identifier::Tenant>,
    zone: &str,
    ledger: &str,
) -> Vec<Mirror> {
    let alias = alias_of(root, zone, ledger);
    match tenant {
        Some(tenant) => mirrors_of(root, tenant),
        None => mirrors(root),
    }
    .into_iter()
    .filter(|mirror| mirror.answers_to(zone, ledger))
    .filter(|mirror| {
        alias
            .as_ref()
            .is_none_or(|alias| mirror.identity.authority == Some(alias.authority))
    })
    .collect()
}

/// The mirrors that answer to `zone`/`ledger` when more than one does (WP-7.2a): empty when one
/// or none does. What a refusal names, so a contested ledger is not mistaken for one this plane
/// never mirrored. An alias settles the pair it assigns (WP-7.2d).
pub fn contested(root: &Path, zone: &str, ledger: &str) -> Vec<String> {
    contested_in(root, None, zone, ledger)
}

/// [`contested`] among the mirrors of `tenant` alone, when the call names one.
pub fn contested_in(
    root: &Path,
    tenant: Option<permguard_core::identifier::Tenant>,
    zone: &str,
    ledger: &str,
) -> Vec<String> {
    let answering = answering(root, tenant, zone, ledger);
    if answering.len() > 1 {
        answering
            .into_iter()
            .map(|mirror| mirror.path.display().to_string())
            .collect()
    } else {
        Vec::new()
    }
}

/// Whether the mirrors that contest `zone`/`ledger` all come from one authority (BUG-0192): a
/// ledger deleted or replaced under the same names, which an alias cannot settle, since an alias
/// names an authority and both share it.
pub fn contested_within_one_authority(root: &Path, zone: &str, ledger: &str) -> bool {
    let answering = answering(root, None, zone, ledger);
    answering.len() > 1
        && answering
            .windows(2)
            .all(|pair| pair[0].identity.authority == pair[1].identity.authority)
}

/// Every pair of names more than one mirror answers to (WP-7.2a): `(zone, ledger)` by name, with
/// the mirrors that claim it. What a round reports, so a contest is seen before a request is
/// refused over it.
pub fn contests(root: &Path) -> Vec<((String, String), Vec<String>)> {
    let mut by_name: std::collections::BTreeMap<(String, String), Vec<String>> =
        std::collections::BTreeMap::new();
    for mirror in mirrors(root) {
        let names = (
            mirror.identity.zone_name.clone(),
            mirror.identity.ledger_name.clone(),
        );
        // A pair an alias assigns is claimed only by its authority (WP-7.2d).
        if let Some(alias) = alias_of(root, &names.0, &names.1)
            && mirror.identity.authority != Some(alias.authority)
        {
            continue;
        }
        by_name.entry(names).or_default().push(mirror.log_id());
    }
    by_name
        .into_iter()
        .filter(|(_, claimants)| claimants.len() > 1)
        .collect()
}

/// The mirror a request names, if this plane holds it.
pub fn find(root: &Path, zone: &str, ledger: &str) -> Option<Mirror> {
    find_in(root, None, zone, ledger)
}

/// The mirror a request names in `tenant`, reading that tenant's mirrors alone, when the call
/// names its tenant: a mirror of another tenant is, to that call, one this plane does not hold.
/// `None` reads every tenant's, for a surface whose route names no tenant.
pub fn find_in(
    root: &Path,
    tenant: Option<permguard_core::identifier::Tenant>,
    zone: &str,
    ledger: &str,
) -> Option<Mirror> {
    // Exactly one, or none: two mirrors answering to the same names — two authorities claiming
    // one ledger — are never told apart by the order a directory lists them in (WP-7.2a). Neither is served until one of them goes, or an alias
    // says which authority the names mean (WP-7.2d).
    let mut answering = answering(root, tenant, zone, ledger).into_iter();
    let first = answering.next()?;
    answering.next().is_none().then_some(first)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pg-authz-store-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");
        dir
    }

    const AUTHORITY: HostId = HostId::from_bytes([0x11; 16]);

    /// An id made of the first bytes of `text`.
    fn bytes_of(text: &str) -> [u8; 16] {
        let mut bytes = [0; 16];
        for (byte, letter) in bytes.iter_mut().zip(text.bytes()) {
            *byte = letter;
        }
        bytes
    }

    fn zone_id(text: &str) -> ZoneId {
        ZoneId::from_bytes(bytes_of(text))
    }

    fn ledger_id(text: &str) -> LedgerId {
        LedgerId::from_bytes(bytes_of(text))
    }

    fn identity(zone: &str, ledger: &str) -> Identity {
        Identity {
            task: Some("00000000-0000-0000-0000-000000000000/local".to_owned()),
            authority: Some(AUTHORITY),
            zone_id: zone_id(zone),
            zone_name: zone.to_owned(),
            ledger_id: ledger_id(ledger),
            ledger_name: ledger.to_owned(),
            server: format!("host:{}", AUTHORITY.hex()),
            tenant: permguard_core::identifier::Tenant::Platform,
        }
    }

    fn at(root: &Path, zone_id: ZoneId, ledger_id: LedgerId) -> PathBuf {
        crate::layout::Mirror {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone_id,
            ledger_id,
        }
        .path(root)
    }

    fn provision(root: &Path, zone: &str, ledger: &str) -> PathBuf {
        let path = at(root, zone_id(zone), ledger_id(ledger));
        std::fs::create_dir_all(&path).expect("the mirror directory is created");
        record(&path, &identity(zone, ledger)).expect("the identity is recorded");

        path
    }

    /// BUG-0192: a contest within one authority, a ledger deleted or replaced under the same
    /// names, is told apart from one between two authorities, which an alias settles.
    #[test]
    fn a_contest_within_one_authority_is_told_apart_from_one_between_two() {
        let root = scratch("one-authority");
        provision(&root, "acme", "main-ledger");
        let mut replaced = identity("acme", "main-ledger");
        replaced.ledger_id = ledger_id("main-ledger-2");
        let path = at(&root, zone_id("acme"), ledger_id("main-ledger-2"));
        std::fs::create_dir_all(&path).expect("the mirror directory is created");
        record(&path, &replaced).expect("the identity is recorded");
        assert_eq!(contested(&root, "acme", "main-ledger").len(), 2);
        assert!(contested_within_one_authority(&root, "acme", "main-ledger"));

        let other = HostId::from_bytes([0x22; 16]);
        let mut elsewhere = identity("acme", "main-ledger");
        elsewhere.authority = Some(other);
        elsewhere.server = format!("host:{}", other.hex());
        // Another coordinator's zone of the same name: another zone id.
        elsewhere.zone_id = zone_id("acme-2");
        let path = at(&root, zone_id("acme-2"), ledger_id("main-ledger"));
        std::fs::create_dir_all(&path).expect("the mirror directory is created");
        record(&path, &elsewhere).expect("the identity is recorded");
        assert!(!contested_within_one_authority(
            &root,
            "acme",
            "main-ledger"
        ));
        assert!(!contested_within_one_authority(&root, "acme", "other"));
    }

    #[test]
    fn a_request_may_name_the_ledger_or_its_identity() {
        let root = scratch("names");
        provision(&root, "acme", "main-ledger");

        assert!(find(&root, "acme", "main-ledger").is_some(), "by name");
        let (zone, ledger) = (
            zone_id("acme").to_string(),
            ledger_id("main-ledger").to_string(),
        );
        assert!(find(&root, &zone, &ledger).is_some(), "by id");
        assert!(
            find(&root, "acme", &ledger).is_some(),
            "and either way round"
        );
        assert!(find(&root, "acme", "other").is_none());
        assert!(find(&root, "other", "main-ledger").is_none());
    }

    #[test]
    fn a_directory_with_no_identity_is_not_something_to_serve_from() {
        let root = scratch("half");
        std::fs::create_dir_all(at(&root, zone_id("zone"), ledger_id("ledger")))
            .expect("the directory is created");

        assert!(mirrors(&root).is_empty(), "mid-creation is not ready");
    }

    #[test]
    fn the_identity_written_is_the_identity_read() {
        let root = scratch("round-trip");
        let path = provision(&root, "acme", "main-ledger");

        assert_eq!(
            identity_of(&path).expect("the identity reads back"),
            identity("acme", "main-ledger")
        );
        assert_eq!(
            mirrors(&root)[0].display_name(),
            "acme/main-ledger",
            "labels read as a person wrote them"
        );
    }

    /// WP-7.2d: an alias as the file declares it names its authority as its mirrors live under.
    #[test]
    fn an_alias_from_the_file_names_the_authority_as_an_identity_does() {
        let alias = Alias::from_config(&permguard_core::mirrors::MirrorAlias {
            zone: "acme".to_owned(),
            ledger: "main".to_owned(),
            authority: HostId::parse_hyphenated("0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b")
                .expect("a Host's id"),
        });
        assert_eq!(
            Some(alias.authority),
            HostId::parse_hex("0193a1b2c3d47e5f8a9b0c1d2e3f4a5b"),
            "as a mirror's identity names its coordinator"
        );
        assert_eq!(
            (alias.zone.as_str(), alias.ledger.as_str()),
            ("acme", "main")
        );
    }
}
