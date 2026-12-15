// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Secrets, their witnesses and the keys derived from them (WP-3.3).
//!
//! | Contract          | Holds                                                    | File backend, [`files`]                     |
//! | ----------------- | -------------------------------------------------------- | ------------------------------------------- |
//! | [`WitnessStore`]  | what a root or a delivered key was first seen as         | `host/state/witness/`                       |
//! | [`SpaceSecrets`]  | a space's secrets by tenant: its roots, its delivered keys | `spaces/<plane_id>/secrets/tenants/<tenant>/` |
//!
//! | Root                     | Derivation                                                            | Who holds it                 |
//! | ------------------------ | --------------------------------------------------------------------- | ---------------------------- |
//! | a Host-local root        | `derive_host_local(root, owner, purpose, authority, resource, N)`     | the Host                     |
//! | a tenant's zone root     | `zone_root(zone, N)`, then `distributed_key(purpose, zone, scope, N)` | its Control Plane's space    |
//! | a delivered key          | none: it is the distributed key of one `(purpose, zone, scope, N)`    | the member spaces it was given |
//!
//! A Host-local root is named by the configuration's `SecretRef`, resolved through the existing
//! stores, refused under 256 bits, and witnessed per `(reference, version)`: other material under
//! a version already seen refuses the start. A tenant's zone root is named by nothing: each
//! Control Plane's space mints one per tenant, at each version, the first time a key of that
//! tenant is asked, and keeps it in its own secrets (`req1-iam-community.md` Files on the volume,
//! Secrets; Tenants on the volume), so one tenant's keys open that tenant's secrets alone and a
//! deleted tenant's go with its directory. A root is never used directly: every key leaves this
//! module derived for one registered purpose, and a Plane gets a non-displayable handle that MACs,
//! never the bytes. Versions are integers written `vN` (owner decision of 2026-10-08).

use permguard_core::encoding::hex;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};

use hmac::{Hmac, KeyInit, Mac as _};
use sha2::Sha256;
use zeroize::Zeroizing;

use permguard_core::domains::{digest, kdf as purposes};
use permguard_core::identifier::Tenant;
use permguard_core::{SecretRef, SecretStore};
use permguard_objects::cbor::{self, Value};
use permguard_objects::crypto::kdf::{self, KEY_LEN, MIN_ROOT_LEN};

use crate::identity::record::uuid_text;

pub mod files;
pub mod sealed;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;

pub use files::WITNESS;

/// The witnesses of a root by its role, whatever reference names it: the first part of their
/// name.
pub const BY_ROLE: &str = "by-role";

/// The delivered zone keys: the first part of their witnesses' name, and on the file backend
/// their directory below a tenant's secrets.
pub const ZONE_USE: &str = purposes::ZONE_USE;

/// A tenant's zone roots: on the file backend their directory below the tenant's secrets, one
/// file per version (`req1-iam-community.md` Files on the volume, Secrets).
pub const ZONE_ROOT: &str = purposes::ZONE_ROOT;

/// Why a secret did not resolve, verify or derive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretsError {
    /// The store could not resolve the reference.
    Unresolved { reference: String, detail: String },
    /// The material is shorter than 256 bits.
    TooShort { reference: String, length: usize },
    /// Other material than the one witnessed under this version.
    Changed { what: String },
    /// A version that is not `v` and an integer of at least 1.
    Version(String),
    /// The witness or the key store could not be read or written.
    Storage(String),
    /// The derivation refused.
    Kdf(String),
    /// A scope its purpose does not take: the zone's shared pseudonyms are scoped by the zone.
    Scope,
}

impl fmt::Display for SecretsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unresolved { reference, detail } => {
                write!(f, "the secret `{reference}` did not resolve: {detail}")
            }
            Self::TooShort { reference, length } => write!(
                f,
                "the secret `{reference}` is {length} bytes, and a root is at least {MIN_ROOT_LEN}"
            ),
            Self::Changed { what } => write!(
                f,
                "{what} is other material than the one this version was first seen with: a new \
                 key takes a new version"
            ),
            Self::Version(text) => write!(
                f,
                "`{text}` is not a key version: `v` and an integer of at least 1, as `v1`"
            ),
            Self::Storage(detail) => write!(f, "the secrets' state: {detail}"),
            Self::Kdf(detail) => write!(f, "the derivation refused: {detail}"),
            Self::Scope => {
                f.write_str("the zone's shared pseudonyms are scoped by the zone itself")
            }
        }
    }
}

impl std::error::Error for SecretsError {}

impl From<kdf::KdfError> for SecretsError {
    fn from(error: kdf::KdfError) -> Self {
        Self::Kdf(error.to_string())
    }
}

/// A key version: an integer of at least 1, written `vN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyVersion(u64);

impl KeyVersion {
    /// The version `n`, when it is at least 1.
    pub fn new(n: u64) -> Option<Self> {
        (n >= 1).then_some(Self(n))
    }

    /// The integer the KDF tuples carry.
    pub fn get(self) -> u64 {
        self.0
    }
}

impl FromStr for KeyVersion {
    type Err = SecretsError;

    fn from_str(text: &str) -> Result<Self, SecretsError> {
        let refused = || SecretsError::Version(text.to_owned());
        let digits = text.strip_prefix('v').ok_or_else(refused)?;
        if digits.is_empty()
            || digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(refused());
        }
        let n: u64 = digits.parse().map_err(|_| refused())?;
        // The KDF encodes versions in the signed 64-bit range.
        if i64::try_from(n).is_err() {
            return Err(refused());
        }
        Self::new(n).ok_or_else(refused)
    }
}

impl fmt::Display for KeyVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

/// What a Host-local root is derived for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostPurpose {
    /// Pseudonyms of Host-scoped trails, realms and sinks.
    AuditPseudonym,
    /// Read-offset MACs, per API.
    StreamCursor,
    /// The seal of a local user's second factor, per user (WP-8.1).
    MfaSeal,
}

impl HostPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuditPseudonym => purposes::AUDIT_PSEUDONYM,
            Self::StreamCursor => purposes::STREAM_CURSOR,
            Self::MfaSeal => purposes::MFA_SEAL,
        }
    }
}

/// What a zone key is distributed for, and the scope it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ZonePurpose {
    /// A zone's shared user pseudonyms: the scope is the zone itself.
    AuditPseudonym,
    /// Decision input tags: the scope is the ledger.
    DecisionCommitment,
}

impl ZonePurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuditPseudonym => purposes::AUDIT_PSEUDONYM,
            Self::DecisionCommitment => purposes::DECISION_COMMITMENT,
        }
    }

    /// Whether `scope` is one this purpose takes in `zone`: the zone itself for pseudonyms, a
    /// ledger (any scope but the zone's own id) for input tags.
    pub fn takes(self, zone: &[u8; 16], scope: &[u8; 16]) -> bool {
        match self {
            Self::AuditPseudonym => scope == zone,
            Self::DecisionCommitment => true,
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::AuditPseudonym, Self::DecisionCommitment]
            .into_iter()
            .find(|purpose| purpose.as_str() == text)
    }
}

/// A resolved root: at least 256 bits, zeroized on drop, never displayed.
#[derive(Clone)]
pub struct Root {
    material: Zeroizing<Vec<u8>>,
    version: KeyVersion,
}

impl fmt::Debug for Root {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Root")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl Root {
    pub fn version(&self) -> KeyVersion {
        self.version
    }

    /// The material, for a key-encryption key the Host holds as a root (WP-3.2): never displayed,
    /// never returned past the crate.
    pub(crate) fn material(&self) -> &[u8] {
        &self.material
    }

    /// A root from material already in hand: for the cursor key a store generates itself, and
    /// for tests. Refused under 256 bits.
    pub fn from_material(material: &[u8], version: KeyVersion) -> Result<Self, SecretsError> {
        if material.len() < MIN_ROOT_LEN {
            return Err(SecretsError::TooShort {
                reference: "a local root".to_owned(),
                length: material.len(),
            });
        }
        Ok(Self {
            material: Zeroizing::new(material.to_vec()),
            version,
        })
    }
}

/// The witness of `material`: HMAC-SHA256 under it over a fixed domain-separated constant. It
/// detects a substitution; it does not prove a secret store honest.
pub fn witness_of(material: &[u8]) -> [u8; 32] {
    // HMAC accepts a key of any length.
    let mut mac = match <Hmac<Sha256> as KeyInit>::new_from_slice(material) {
        Ok(mac) => mac,
        Err(_) => return [0; 32],
    };
    mac.update(digest::SECRET_WITNESS.as_bytes());
    mac.finalize().into_bytes().into()
}

/// A path component for a reference name: the name itself when it is plain, its SHA-256 hex
/// otherwise, so no name reaches outside the witness directory.
fn component(name: &str) -> String {
    // The names the witness directory uses itself, and the hashed form, are never a reference's.
    let reserved = [ZONE_USE, BY_ROLE].contains(&name) || name.starts_with("sha256-");
    let plain = !reserved
        && !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if plain {
        name.to_owned()
    } else {
        format!(
            "sha256-{}",
            permguard_objects::digest::Digest::compute(name.as_bytes())
                .to_string()
                .trim_start_matches("sha256:")
        )
    }
}

/// The store of the witnesses: the only way the Host reads and writes them (`1-architecture/8`
/// Store contracts).
pub trait WitnessStore: Send + Sync {
    /// The witness held under `name`, which is `witness` when none was: the first witness under
    /// a name stays, and a later one is answered the first. `name` is one part or several, each
    /// a plain name. Of the witnesses that arrive together under one name, one is kept and every
    /// caller is answered that one.
    fn first(&self, name: &[String], witness: &[u8; 32]) -> Result<Vec<u8>, SecretsError>;
}

/// The witnesses of a Host: what a root or a delivered key was first seen as.
pub struct Witnesses {
    store: Arc<dyn WitnessStore>,
}

impl fmt::Debug for Witnesses {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Witnesses").finish_non_exhaustive()
    }
}

impl Witnesses {
    /// The witnesses `store` keeps.
    pub fn new(store: Arc<dyn WitnessStore>) -> Self {
        Self { store }
    }

    /// Checks `material` against the witness under `name`, kept the first time: other material
    /// under a name already witnessed is refused as `what`.
    fn check(&self, name: &[String], material: &[u8], what: &str) -> Result<(), SecretsError> {
        if name.is_empty() {
            return Err(SecretsError::Storage("an empty witness name".to_owned()));
        }
        let witness = witness_of(material);
        if equal(&self.store.first(name, &witness)?, &witness) {
            Ok(())
        } else {
            Err(SecretsError::Changed {
                what: what.to_owned(),
            })
        }
    }
}

/// Resolves `reference` at `version` from `store` for `role` (`audit-pseudonym`, `coordinator`):
/// at least 256 bits, and the material this version was first seen with, under this reference and
/// under this role, so pointing the role at another reference keeps the version honest too.
pub fn resolve(
    store: &dyn SecretStore,
    witnesses: &Witnesses,
    reference: &SecretRef,
    version: KeyVersion,
    role: &str,
) -> Result<Root, SecretsError> {
    let secret = store
        .resolve(reference)
        .map_err(|error| SecretsError::Unresolved {
            reference: reference.name().to_owned(),
            detail: error.to_string(),
        })?;
    if secret.len() < MIN_ROOT_LEN {
        return Err(SecretsError::TooShort {
            reference: reference.name().to_owned(),
            length: secret.len(),
        });
    }
    witnesses.check(
        &[component(reference.name()), version.to_string()],
        secret.expose(),
        &format!("the secret `{}` at {version}", reference.name()),
    )?;
    witnesses.check(
        &[BY_ROLE.to_owned(), component(role), version.to_string()],
        secret.expose(),
        &format!("the {role} root at {version}"),
    )?;
    Ok(Root {
        material: Zeroizing::new(secret.expose().to_vec()),
        version,
    })
}

/// A Host-local root bound to its owner: keys per purpose and resource, never a key of another
/// Host. The authority of a Host-local key is the owner itself.
pub struct HostLocal {
    root: Root,
    owner: [u8; 16],
}

impl fmt::Debug for HostLocal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostLocal")
            .field("owner", &uuid_text(&self.owner))
            .field("version", &self.root.version)
            .finish_non_exhaustive()
    }
}

impl HostLocal {
    pub fn new(root: Root, owner: [u8; 16]) -> Self {
        Self { root, owner }
    }

    pub fn version(&self) -> KeyVersion {
        self.root.version
    }

    /// The privacy policy of `resource`: pseudonyms of principals under this root, for the
    /// records a sink renders (`host`) or a realm's (`realm/<name>`).
    pub fn pseudonymizer(&self, resource: &str) -> Result<HostPseudonymizer, SecretsError> {
        Ok(HostPseudonymizer {
            key: self.key(HostPurpose::AuditPseudonym, resource)?,
            version: self.root.version,
            version_text: self.root.version.to_string(),
        })
    }

    /// The key of `purpose` for `resource`.
    pub fn key(
        &self,
        purpose: HostPurpose,
        resource: &str,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SecretsError> {
        Ok(kdf::derive_host_local(
            &self.root.material,
            &self.owner,
            purpose.as_str(),
            &self.owner,
            resource,
            self.root.version.get(),
        )?)
    }
}

/// A Host-local pseudonymiser of one resource: `principal` identifiers under its key.
pub struct HostPseudonymizer {
    key: Zeroizing<[u8; KEY_LEN]>,
    version: KeyVersion,
    version_text: String,
}

impl fmt::Debug for HostPseudonymizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HostPseudonymizer({}, redacted)", self.version)
    }
}

impl permguard_core::Pseudonymizer for HostPseudonymizer {
    fn key_version(&self) -> &str {
        &self.version_text
    }

    fn pseudonymize(&self, value: &str) -> String {
        // The encoding of two texts cannot fail; were it to, the value is not written raw.
        host_pseudonym(&self.key, self.version, "principal", value)
            .unwrap_or_else(|| format!("{}:unavailable", self.version))
    }
}

/// One delivered key's coordinates: the tenant whose secrets keep it, then what it is the key of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ZoneTuple {
    pub tenant: Tenant,
    pub authority: [u8; 16],
    pub zone: [u8; 16],
    pub purpose: ZonePurpose,
    pub scope: [u8; 16],
    pub version: KeyVersion,
}

impl ZoneTuple {
    /// Where the key is kept below its tenant's delivered keys:
    /// `<authority>/<zone>/<purpose>/<scope>/<version>`.
    pub(crate) fn path(&self) -> Vec<String> {
        vec![
            uuid_text(&self.authority),
            uuid_text(&self.zone),
            self.purpose.as_str().to_owned(),
            uuid_text(&self.scope),
            self.version.to_string(),
        ]
    }

    /// The tuple as a message names it: its tenant, then its path.
    pub(crate) fn named(&self) -> String {
        format!("{}/{}", self.tenant, self.path().join("/"))
    }
}

/// The store of one space's secrets, by tenant (`req1-iam-community.md` Files on the volume,
/// Secrets; Tenants on the volume): a Control Plane's space keeps there the zone root of each
/// tenant it coordinates zones of, a Data Plane's the zone keys its Control Plane delivered to it.
/// The only way the Host reads and writes them (`1-architecture/8` Store contracts); a read for a
/// tenant opens that tenant's secrets alone.
pub trait SpaceSecrets: Send + Sync {
    /// The zone root of `tenant` at `version`; `None` when none was minted. What is there and is
    /// not a root is an error, never none.
    fn root(
        &self,
        tenant: Tenant,
        version: KeyVersion,
    ) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, SecretsError>;

    /// The zone root held for `tenant` at `version`, which is `root` when none was: a root is kept
    /// once, and of the roots minted together, on any instance, one is kept and every caller is
    /// answered that one.
    fn keep_root(
        &self,
        tenant: Tenant,
        version: KeyVersion,
        root: &[u8; KEY_LEN],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SecretsError>;

    /// The key held under `tuple`, which is `key` when none was: a key is kept once under its
    /// coordinates, and a later one is answered the first. Of the keys that arrive together
    /// under one tuple, one is kept and every caller is answered that one.
    fn keep(
        &self,
        tuple: &ZoneTuple,
        key: &[u8; KEY_LEN],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SecretsError>;

    /// The key held under `tuple`; `None` when none was delivered. What is there and is not a
    /// key is an error, never none.
    fn key(&self, tuple: &ZoneTuple) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, SecretsError>;

    /// Every tuple a key is held under for `authority`, `purpose` and `version`, in every tenant
    /// the space keeps secrets of.
    fn delivered(
        &self,
        authority: &[u8; 16],
        purpose: ZonePurpose,
        version: KeyVersion,
    ) -> Result<Vec<ZoneTuple>, SecretsError>;

    /// Removes every secret of `tenant`, its roots and its delivered keys, and nothing of another
    /// tenant's: what deleting a tenant removes of the space's secrets (Tenants on the volume,
    /// steps 3 and 6). Answers whether anything was there.
    fn remove_tenant(&self, tenant: Tenant) -> Result<bool, SecretsError>;

    /// Removes every secret of the space, every tenant's roots and delivered keys: what a Data
    /// Plane's space drops of the cluster it leaves (Moving a Data Plane to another cluster, step
    /// 5). Answers whether anything was there.
    fn remove_every_tenant(&self) -> Result<bool, SecretsError>;
}

/// The zone roots of one Control Plane's space, one per tenant at each version, and the
/// distributed keys of them, derived in memory: the coordinator side of `zone.secrets`.
#[derive(Clone)]
pub struct Coordinator {
    secrets: Arc<dyn SpaceSecrets>,
    authority: [u8; 16],
    version: KeyVersion,
}

impl fmt::Debug for Coordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Coordinator")
            .field("authority", &uuid_text(&self.authority))
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl Coordinator {
    /// The coordinator over the roots `secrets` keeps, at `version`, with `authority` (this
    /// Host's `host_id`) as the authority of the zones it coordinates.
    pub fn new(secrets: Arc<dyn SpaceSecrets>, authority: [u8; 16], version: KeyVersion) -> Self {
        Self {
            secrets,
            authority,
            version,
        }
    }

    pub fn authority(&self) -> [u8; 16] {
        self.authority
    }

    pub fn version(&self) -> KeyVersion {
        self.version
    }

    /// The zone root of `tenant` at this version: the one held, or one minted now from the
    /// operating system's random source and kept once, whichever instance minted it first.
    fn root(&self, tenant: Tenant) -> Result<Zeroizing<[u8; KEY_LEN]>, SecretsError> {
        if let Some(root) = self.secrets.root(tenant, self.version)? {
            return Ok(root);
        }
        let mut minted = Zeroizing::new([0u8; KEY_LEN]);
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut minted[..]).map_err(
            |_| SecretsError::Storage("the operating system refused random bytes".to_owned()),
        )?;
        self.secrets.keep_root(tenant, self.version, &minted)
    }

    /// The distributed key of `purpose` for `scope` in `zone` of `tenant`, at this version, under
    /// that tenant's root alone. The zone root is derived, used and dropped here: it never leaves
    /// this function.
    pub fn distributed(
        &self,
        tenant: Tenant,
        purpose: ZonePurpose,
        zone: &[u8; 16],
        scope: &[u8; 16],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SecretsError> {
        if !purpose.takes(zone, scope) {
            return Err(SecretsError::Scope);
        }
        let version = self.version.get();
        let zone_root =
            kdf::derive_zone_root(&self.root(tenant)?[..], &self.authority, zone, version)?;
        Ok(kdf::derive_distributed_key(
            &zone_root[..],
            &self.authority,
            purpose.as_str(),
            zone,
            scope,
            version,
        )?)
    }

    /// Delivers the key of `purpose` for `scope` in `zone` of `tenant` to a member's keys: the
    /// local half of the `zone.secrets` task, which a session carries between Hosts.
    pub fn deliver(
        &self,
        member: &ZoneKeys,
        tenant: Tenant,
        purpose: ZonePurpose,
        zone: &[u8; 16],
        scope: &[u8; 16],
    ) -> Result<ZoneTuple, SecretsError> {
        let tuple = ZoneTuple {
            tenant,
            authority: self.authority,
            zone: *zone,
            purpose,
            scope: *scope,
            version: self.version,
        };
        member.store(&tuple, &*self.distributed(tenant, purpose, zone, scope)?)?;
        Ok(tuple)
    }
}

/// The zone keys delivered to one member space, each with its witness.
pub struct ZoneKeys {
    keys: Arc<dyn SpaceSecrets>,
    witnesses: Witnesses,
}

impl fmt::Debug for ZoneKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZoneKeys").finish_non_exhaustive()
    }
}

impl ZoneKeys {
    /// The keys `keys` holds, each checked against `witnesses`.
    pub fn new(keys: Arc<dyn SpaceSecrets>, witnesses: Witnesses) -> Self {
        Self { keys, witnesses }
    }

    /// The name a delivered key is witnessed under: its tenant, then its path.
    fn witness_name(tuple: &ZoneTuple) -> Vec<String> {
        let mut name = vec![ZONE_USE.to_owned(), tuple.tenant.to_string()];
        name.extend(tuple.path());
        name
    }

    /// Stores the key of `tuple` once: the same key again is a no-op, another key under the same
    /// tuple is refused.
    pub fn store(&self, tuple: &ZoneTuple, key: &[u8; KEY_LEN]) -> Result<(), SecretsError> {
        if !tuple.purpose.takes(&tuple.zone, &tuple.scope) {
            return Err(SecretsError::Scope);
        }
        let what = format!("the delivered key {}", tuple.named());
        // The key held first: a refused key never leaves its witness behind.
        if let Some(held) = self.keys.key(tuple)?
            && !equal(&held[..], key)
        {
            return Err(SecretsError::Changed { what });
        }
        self.witnesses
            .check(&Self::witness_name(tuple), key, &what)?;
        // Kept once: another key that arrived meanwhile is the one held, and this one is refused.
        if !equal(&self.keys.keep(tuple, key)?[..], key) {
            return Err(SecretsError::Changed { what });
        }
        Ok(())
    }

    /// The key of `tuple`, checked against its witness; `None` when none was delivered.
    pub fn load(
        &self,
        tuple: &ZoneTuple,
    ) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, SecretsError> {
        let Some(key) = self.keys.key(tuple)? else {
            return Ok(None);
        };
        self.witnesses.check(
            &Self::witness_name(tuple),
            &key[..],
            &format!("the delivered key {}", tuple.named()),
        )?;
        Ok(Some(key))
    }

    /// Every tuple delivered for `authority`, `purpose` and `version`, read once at start so the
    /// decision path never does I/O.
    pub fn delivered(
        &self,
        authority: &[u8; 16],
        purpose: ZonePurpose,
        version: KeyVersion,
    ) -> Result<Vec<ZoneTuple>, SecretsError> {
        self.keys.delivered(authority, purpose, version)
    }
}

/// A UUID's canonical text, read back.
pub fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    if text.len() != 36 || hex.len() != 32 || text != uuid_text(&decode_hex(&hex)?) {
        return None;
    }
    decode_hex(&hex)
}

fn decode_hex(hex: &str) -> Option<[u8; 16]> {
    let mut bytes = [0u8; 16];
    for (at, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(at * 2..at * 2 + 2)?, 16).ok()?;
    }
    Some(bytes)
}

/// The keys of one purpose by `(tenant, zone, scope)`.
type Keys = BTreeMap<(Tenant, [u8; 16], [u8; 16]), Zeroizing<[u8; KEY_LEN]>>;

/// Where a zone handle's keys come from.
enum Source {
    /// The Control Plane's space of this Host its Data Plane follows: keys derived in memory,
    /// each under its tenant's root.
    Coordinator(Coordinator),
    /// Keys delivered to the space, read at start.
    Delivered(Keys),
}

/// A non-displayable, purpose-bound capability over a zone's distributed keys: it MACs under the
/// key of `(tenant, zone, scope)` and never shows a key. A tuple this Host neither coordinates nor
/// was delivered answers no MAC, never one under another key, and a key of one tenant never
/// answers for another's zone.
pub struct ZoneHandle {
    purpose: ZonePurpose,
    version: KeyVersion,
    source: Source,
    cache: Mutex<Keys>,
}

impl fmt::Debug for ZoneHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ZoneHandle({}, {}, redacted)",
            self.purpose.as_str(),
            self.version
        )
    }
}

impl ZoneHandle {
    /// The keys of `purpose` a Control Plane's space of this Host derives as coordinator, for the
    /// Data Plane of this Host that follows it (BUG-0344).
    pub fn coordinated(purpose: ZonePurpose, coordinator: Coordinator) -> Self {
        Self {
            purpose,
            version: coordinator.version(),
            source: Source::Coordinator(coordinator),
            cache: Mutex::new(BTreeMap::new()),
        }
    }

    /// The keys of `purpose` delivered to a space by `authority` at `version`, read now.
    pub fn delivered(
        purpose: ZonePurpose,
        authority: &[u8; 16],
        version: KeyVersion,
        keys: &ZoneKeys,
    ) -> Result<Self, SecretsError> {
        let mut held = BTreeMap::new();
        for tuple in keys.delivered(authority, purpose, version)? {
            if let Some(key) = keys.load(&tuple)? {
                held.insert((tuple.tenant, tuple.zone, tuple.scope), key);
            }
        }
        Ok(Self {
            purpose,
            version,
            source: Source::Delivered(held),
            cache: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn purpose(&self) -> ZonePurpose {
        self.purpose
    }

    pub fn version(&self) -> KeyVersion {
        self.version
    }

    /// HMAC-SHA256 under the key of `(zone, scope)` of `tenant`, over `parts` in order; `None`
    /// when this Host holds no key for it.
    pub fn mac(
        &self,
        tenant: Tenant,
        zone: &[u8; 16],
        scope: &[u8; 16],
        parts: &[&[u8]],
    ) -> Option<[u8; 32]> {
        if !self.purpose.takes(zone, scope) {
            return None;
        }
        let at = (tenant, *zone, *scope);
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let key = match cache.get(&at) {
            Some(key) => key,
            None => {
                let derived = match &self.source {
                    Source::Coordinator(coordinator) => coordinator
                        .distributed(tenant, self.purpose, zone, scope)
                        .ok()?,
                    Source::Delivered(held) => held.get(&at)?.clone(),
                };
                cache.entry(at).or_insert(derived)
            }
        };
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key[..]).ok()?;
        for part in parts {
            mac.update(part);
        }
        Some(mac.finalize().into_bytes().into())
    }

    /// The fingerprint of the key of `(zone, scope)` of `tenant`: hex of the first 16 bytes of
    /// HMAC-SHA256 under it of `permguard.key-fingerprint.v1\n` alone, which names the key without
    /// revealing it (BUG-0344); `None` without the key.
    pub fn fingerprint(&self, tenant: Tenant, zone: &[u8; 16], scope: &[u8; 16]) -> Option<String> {
        let tag = self.mac(tenant, zone, scope, &[digest::KEY_FINGERPRINT.as_bytes()])?;
        Some(hex(&tag[..16]))
    }

    /// The zone's shared pseudonym of `identifier` of `identifier_type`, in `zone` of `tenant`;
    /// `None` without the key.
    pub fn pseudonym(
        &self,
        tenant: Tenant,
        zone: &[u8; 16],
        identifier_type: &str,
        identifier: &str,
    ) -> Option<String> {
        let message = pseudonym_message(identifier_type, identifier)?;
        let tag = self.mac(
            tenant,
            zone,
            zone,
            &[digest::AUDIT_PSEUDONYM.as_bytes(), &message],
        )?;
        Some(format!("{}:{}", self.version, hex(&tag[..16])))
    }
}

/// The zone key handles a Host holds now, one per purpose, which every Plane reads at each use:
/// a member's are replaced whenever its receipts change, so a zone added after the start or a
/// coordinator replaced takes effect without a restart (iteration 05, decision C11).
#[derive(Debug, Default)]
pub struct ZoneKeyring {
    handles: std::sync::RwLock<BTreeMap<ZonePurpose, Arc<ZoneHandle>>>,
}

impl ZoneKeyring {
    /// The handle of `purpose` held now: `None` when this Host holds none.
    pub fn get(&self, purpose: ZonePurpose) -> Option<Arc<ZoneHandle>> {
        self.handles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&purpose)
            .cloned()
    }

    /// Holds `handle` in place of the one of its purpose.
    pub fn hold(&self, handle: ZoneHandle) {
        self.handles
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(handle.purpose(), Arc::new(handle));
    }

    /// Holds exactly `handles`: a purpose none of them has is held no more. A Plane holding the
    /// previous handle of a purpose finishes with it what it began.
    pub fn replace(&self, handles: Vec<ZoneHandle>) {
        let held = handles
            .into_iter()
            .map(|handle| (handle.purpose(), Arc::new(handle)))
            .collect();
        *self.handles.write().unwrap_or_else(PoisonError::into_inner) = held;
    }

    /// Holds every handle of `other` in place of the one of its purpose.
    pub(crate) fn hold_all(&self, other: &ZoneKeyring) {
        let theirs = other
            .handles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        self.handles
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(theirs);
    }
}

/// The message a pseudonym MACs after its domain: det-CBOR `[identifier_type, identifier]`, the
/// identifier with surrounding white space removed (owner decision of 2026-10-08).
pub fn pseudonym_message(identifier_type: &str, identifier: &str) -> Option<Vec<u8>> {
    cbor::encode(&Value::Array(vec![
        Value::Text(identifier_type.to_owned()),
        Value::Text(identifier.trim().to_owned()),
    ]))
    .ok()
}

/// A Host-local pseudonym under `key` (a `HostPurpose::AuditPseudonym` key of one resource).
pub fn host_pseudonym(
    key: &[u8; KEY_LEN],
    version: KeyVersion,
    identifier_type: &str,
    identifier: &str,
) -> Option<String> {
    let message = pseudonym_message(identifier_type, identifier)?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).ok()?;
    mac.update(digest::AUDIT_PSEUDONYM.as_bytes());
    mac.update(&message);
    let tag: [u8; 32] = mac.finalize().into_bytes().into();
    Some(format!("{version}:{}", hex(&tag[..16])))
}

/// Equality in time independent of where two byte strings differ.
fn equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |difference, (l, r)| difference | (l ^ r))
            == 0
}

#[cfg(test)]
mod tests;
