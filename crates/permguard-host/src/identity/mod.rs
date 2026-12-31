// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host identity (WP-2.2), its records kept by an [`IdentityStore`]
//! (`1-architecture/2` Stores): [`files`], the default, is `host/identity/` on the volume.
//!
//! | Step      | What                                                                                         |
//! | --------- | -------------------------------------------------------------------------------------------- |
//! | provision | leftovers of an interrupted provisioning removed; `host_id` (UUIDv7) minted; epoch 1 generated and self-tested; the document written; the provisioning record last |
//! | open      | the provisioning record read and matched to its home; the chain verified from the epoch-1 key the record pins to the current document; an interrupted rotation completed; keys of epochs no succession names reported; possession proven; a `boot_id` minted and the start recorded |
//! | rotate    | under the mutation engine: epoch n+1 generated, the succession signed by n and added, the document signed by n+1, every private key below n the custody still holds destroyed, each checked against its published public half |
//!
//! Without a provisioning record nothing is minted at open: the installation does not exist. With
//! one, missing or damaged state refuses the open; no replacement key is ever generated (the
//! blueprint's provisioning and recovery). The identity key signs only identity documents,
//! successions, proof transcripts and ring bindings.

pub mod files;
pub mod record;
pub mod reset;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;
pub mod witness;

use std::sync::{Arc, PoisonError, RwLock};

use permguard_core::domains::protected;
use permguard_core::identifier::{HostId, Uuid};
use permguard_objects::cose::Sign1;
pub use permguard_objects::crypto::suite::Suite;
use permguard_objects::digest::Digest;

use crate::keys::{Custody, KeyError, KeyProvider, PublicKey};
use crate::operations::journal::OperationId;
use crate::operations::mutation::{Applying, Domain, Observed};

use record::{Boot, Document, Init, RecordError, Succession};
use store::IdentityStore;

pub use files::{
    BOOT, DIRECTORY, DOCUMENT, INIT, KEYS, SUCCESSION, directories, host_id_of, is_provisioned,
    stored_public, suite_of, witness_of,
};

/// Where an identity lives: what its provisioning record binds it to, and the generation of the
/// claim this process serves it under. On the file backend, the volume's id and its claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Home {
    pub id: [u8; 16],
    pub generation: u64,
}
/// The protocol versions this build speaks, as the document lists them.
pub const PROTOCOLS: &[&str] = &[protected::HOST_SESSION];
/// What the identity key signs for others than itself.
const SIGNS_FOR_OTHERS: &[&str] = &[protected::HOST_RING_BINDING, protected::HOST_ENROLLMENT];
/// What the identity key signs beside other keys, one signature of a COSE_Sign.
const COUNTERSIGNS: &[&str] = &[protected::HOST_KEY_REGISTRATION];
/// The domain intents of a rotation carry.
pub const DOMAIN: &str = "identity";
/// The operation a rotation is.
pub const ROTATE: &str = "identity.rotate";
/// The `security` audit actions.
pub const AUDIT_PROVISIONED: &str = "host.identity.provisioned";
pub const AUDIT_ROTATED: &str = "host.identity.rotated";

/// Why the identity did not open, provision or rotate.
#[derive(Debug)]
pub enum IdentityError {
    /// No `INIT`: the installation does not exist.
    NotProvisioned,
    /// `INIT` exists: provisioning happens once.
    Provisioned,
    /// The state after `INIT` is damaged or does not verify; nothing is regenerated.
    Corrupt(String),
    /// The epoch the caller expected is not the current one.
    Conflict {
        expected: u64,
        current: u64,
    },
    /// The identity key may not sign this content type.
    Refused(String),
    /// A rotation whose succession is durable and whose document is not: the next open
    /// completes it.
    Indeterminate(String),
    /// A reset retired this identity: it signs nothing more, and the process serves the new one
    /// after a restart.
    Retired,
    /// A reset began and did not complete: running it again completes it.
    ResetIncomplete,
    Key(KeyError),
    /// The store could not be read or written: a change may have been made all the same.
    Unavailable(Box<dyn std::error::Error + Send + Sync>),
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotProvisioned => f.write_str(
                "the Host identity is not provisioned: no host/identity/INIT on the volume",
            ),
            Self::Provisioned => {
                f.write_str("the Host identity is already provisioned; provisioning happens once")
            }
            Self::Corrupt(detail) => write!(f, "the Host identity does not verify: {detail}"),
            Self::Conflict { expected, current } => write!(
                f,
                "the rotation expected epoch {expected}, the current one is {current}"
            ),
            Self::Refused(detail) => f.write_str(detail),
            Self::Indeterminate(detail) => write!(
                f,
                "the rotation is durable and its document is not; the next start completes it: \
                 {detail}"
            ),
            Self::Retired => f.write_str(
                "the Host identity was reset: this process signs nothing more with it; restart \
                 it to serve the new identity",
            ),
            Self::ResetIncomplete => f.write_str(
                "an identity reset began and did not complete: run `permguard host identity \
                 reset run` again to complete it",
            ),
            Self::Key(error) => write!(f, "{error}"),
            Self::Unavailable(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for IdentityError {}

impl From<KeyError> for IdentityError {
    fn from(error: KeyError) -> Self {
        Self::Key(error)
    }
}

impl From<RecordError> for IdentityError {
    fn from(error: RecordError) -> Self {
        Self::Corrupt(error.0)
    }
}

impl From<PublishedError> for IdentityError {
    fn from(error: PublishedError) -> Self {
        Self::Corrupt(error.0)
    }
}

fn corrupt(detail: impl std::fmt::Display) -> IdentityError {
    IdentityError::Corrupt(detail.to_string())
}

/// The current epoch: its key and its signed document.
#[derive(Debug, Clone)]
struct Current {
    epoch: u64,
    public: PublicKey,
    document: Document,
    envelope: Vec<u8>,
    successions: Vec<Vec<u8>>,
    last: Option<Digest>,
}

/// The identity as a peer is presented it, read together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    pub epoch: u64,
    /// The fingerprint of the epoch's key.
    pub fingerprint: String,
    /// The signed document of the epoch.
    pub document: Vec<u8>,
    /// Every succession record, oldest first.
    pub successions: Vec<Vec<u8>>,
}

/// What a rotation produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotated {
    pub epoch: u64,
    pub fingerprint: String,
    /// The succession record's envelope.
    pub succession: Vec<u8>,
}

/// The Host identity, open.
pub struct Identity {
    store: Arc<dyn IdentityStore>,
    provider: Arc<dyn KeyProvider>,
    init: Init,
    init_bytes: Vec<u8>,
    first_public: Vec<u8>,
    volume_id: [u8; 16],
    boot: Boot,
    current: Arc<RwLock<Current>>,
    /// Set by a reset: from then on the identity signs nothing.
    retired: Arc<std::sync::atomic::AtomicBool>,
    /// Set while a reset of this identity runs: a second one is refused before it writes.
    resetting: Arc<std::sync::atomic::AtomicBool>,
    /// When the identity was last read from a store other instances share (WP-28.5).
    read_at: std::sync::Mutex<std::time::Instant>,
    /// Makes the provider of the identity a reset provisions, for its `host_id`.
    provisioner: Option<reset::Provisioner>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("host_id", &self.init.host_id.hyphenated())
            .field("epoch", &self.epoch())
            .finish_non_exhaustive()
    }
}

fn slot(epoch: u64) -> String {
    epoch.to_string()
}

/// Destroys every private key of an epoch below `current - 1` the provider still holds: past
/// its grace, and one a rotation before could not destroy is tried again (WP-2.10). A key is
/// destroyed only when its public half is the one published for its epoch, so a slot pointed at
/// another key is never the one destroyed. Its public half and its succession stay. A key kept is
/// reported, never a refusal: the rotation is already durable. Inside the rotation's operation,
/// which `_applying` names.
fn destroy_retired(
    _applying: &Applying<'_>,
    provider: &dyn KeyProvider,
    store: &dyn IdentityStore,
    suite: Suite,
    current: u64,
) {
    let kept = |epoch: Option<u64>, detail: &dyn std::fmt::Display| {
        tracing::warn!(
            event.name = "host.identity_key_kept",
            component = "host",
            epoch,
            error = %detail,
            "a retired identity key could not be destroyed"
        );
    };
    let slots = match provider.slots() {
        Ok(slots) => slots,
        Err(error) => return kept(None, &error),
    };
    let retired = slots.into_iter().filter_map(|name| {
        name.parse::<u64>().ok().filter(|epoch| {
            *epoch >= 1 && epoch.saturating_add(1) < current && name == slot(*epoch)
        })
    });
    for epoch in retired {
        let published = match store.public(epoch) {
            Ok(Some(published)) => published,
            Ok(None) => {
                kept(Some(epoch), &"no public half is published for its epoch");
                continue;
            }
            Err(error) => {
                kept(Some(epoch), &error);
                continue;
            }
        };
        match provider.public(&slot(epoch), suite) {
            Ok(held) if held.bytes == published => {}
            Ok(_) => {
                kept(
                    Some(epoch),
                    &"its slot holds another key than its epoch published",
                );
                continue;
            }
            Err(error) => {
                kept(Some(epoch), &error);
                continue;
            }
        }
        if let Err(error) = provider.destroy(&slot(epoch)) {
            kept(Some(epoch), &error);
        }
    }
}

/// What a start reads of the identity a store keeps, before it opens it and writing nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provisioned {
    /// The external witness: the provisioning record, the home's id and the first fingerprint.
    pub witness: String,
    /// The Host the provisioning record names.
    pub host_id: HostId,
    /// The suite of the current document; `None` before one is written.
    pub suite: Option<Suite>,
}

/// What a start reads of the identity `store` keeps at `home` before it opens it (iteration 03,
/// WP-28.1): what [`witness_of`], [`host_id_of`] and [`suite_of`] read of a volume, for any
/// backend. `None` when the identity is not provisioned.
pub fn provisioned_in(
    store: &dyn store::IdentityStore,
    home: &[u8; 16],
) -> Result<Option<Provisioned>, IdentityError> {
    let Some(bytes) = store.init()? else {
        return Ok(None);
    };
    let init = record::Init::decode(&bytes)?;
    Ok(Some(Provisioned {
        witness: record::witness(&bytes, home, &init.fingerprint),
        host_id: init.host_id,
        suite: store
            .document()?
            .map(|document| suite_of_document(&document))
            .transpose()?,
    }))
}

/// The stored public keys of the identity `store` keeps, by epoch: what a sealed identity key
/// must open as (WP-3.2), for any backend.
pub fn stored_public_in(
    store: Arc<dyn store::IdentityStore>,
) -> crate::keys::custody::StoredPublic {
    Box::new(move |slot, _suite| {
        let Ok(epoch) = slot.parse::<u64>() else {
            return Ok(None);
        };
        store
            .public(epoch)
            .map_err(|error| crate::keys::KeyError::Malformed(error.to_string()))
    })
}

/// The suite the identity document `bytes` names, read without verifying it.
fn suite_of_document(bytes: &[u8]) -> Result<Suite, IdentityError> {
    let envelope = Sign1::decode(bytes).map_err(|error| corrupt(error.to_string()))?;
    Ok(Document::decode(envelope.payload_unverified())?.suite)
}

/// The most succession records a published identity may carry: a bound on the work a peer's
/// presentation costs (WP-2.3), far above any real rotation history.
pub const MAX_SUCCESSIONS: usize = 1024;

/// A Host identity as another Host published it, verified (WP-2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub host_id: HostId,
    pub epoch: u64,
    pub suite: Suite,
    /// The current epoch's public key.
    pub public_key: Vec<u8>,
    /// The fingerprint of every epoch's key, epoch 1 first.
    pub fingerprints: Vec<String>,
    /// Every epoch's public key, epoch 1 first: what verifies a record an earlier key signed.
    pub public_keys: Vec<Vec<u8>>,
    pub document: Document,
}

impl Verified {
    /// The fingerprint of the epoch-1 key: what a pin names.
    pub fn first_fingerprint(&self) -> &str {
        self.fingerprints.first().map_or("", String::as_str)
    }

    /// The fingerprint of the current key.
    pub fn fingerprint(&self) -> &str {
        self.fingerprints.last().map_or("", String::as_str)
    }
}

/// Why an identity another Host published does not verify: its chain, its document, or what they
/// name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedError(pub String);

impl std::fmt::Display for PublishedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the Host identity does not verify: {}", self.0)
    }
}

impl std::error::Error for PublishedError {}

impl From<RecordError> for PublishedError {
    fn from(error: RecordError) -> Self {
        Self(error.0)
    }
}

fn unproven(detail: impl std::fmt::Display) -> PublishedError {
    PublishedError(detail.to_string())
}

/// Verifies an identity another Host published: its epoch-1 public key, its succession records
/// in order and its current document, as `GET /host/v1/identity` answers them. The chain is
/// walked from the epoch-1 key, every record verified under the key of the epoch before; the
/// document under the last. Nothing of the document is trusted before its signature: the suite
/// it names is checked against the first key's length and pins every verification. The caller
/// matches [`Verified::first_fingerprint`] to the pin it holds; without that match the result is
/// descriptive, never authority.
pub fn verify_published(
    document: &[u8],
    successions: &[Vec<u8>],
    first_public_key: &[u8],
) -> Result<Verified, PublishedError> {
    if successions.len() > MAX_SUCCESSIONS {
        return Err(unproven(
            "more succession records than any identity carries",
        ));
    }
    let sign1 = Sign1::decode(document).map_err(unproven)?;
    let claimed = Document::decode(sign1.payload_unverified())?;
    let suite = claimed.suite;
    if first_public_key.len() != suite.public_key_len() {
        return Err(unproven(
            "the epoch-1 public key is not a key of the document's suite",
        ));
    }
    let mut key = PublicKey {
        suite,
        bytes: first_public_key.to_vec(),
    };
    let mut fingerprints = vec![key.fingerprint()];
    let mut public_keys = vec![key.bytes.clone()];
    let mut epoch = 1;
    let mut last = None;
    for bytes in successions {
        let envelope = Sign1::decode(bytes).map_err(unproven)?;
        check_kid(&envelope, epoch)?;
        let payload = envelope
            .verify(suite, &key.bytes, protected::HOST_SUCCESSION)
            .map_err(|error| unproven(format!("succession to epoch {}: {error}", epoch + 1)))?;
        let record = Succession::decode(payload)?;
        let next = PublicKey {
            suite,
            bytes: record.public_key.clone(),
        };
        if record.host_id != claimed.host_id
            || record.from_epoch != epoch
            || record.to_epoch != epoch + 1
            || record.previous != last.clone().unwrap_or_else(record::zero_digest)
            || record.fingerprint != next.fingerprint()
            || next.bytes.len() != suite.public_key_len()
        {
            return Err(unproven(format!(
                "the succession to epoch {} does not continue the chain",
                epoch + 1
            )));
        }
        last = Some(record::succession_digest(bytes));
        fingerprints.push(next.fingerprint());
        public_keys.push(next.bytes.clone());
        key = next;
        epoch += 1;
    }
    check_kid(&sign1, epoch)?;
    let payload = sign1
        .verify(suite, &key.bytes, protected::HOST_IDENTITY)
        .map_err(|error| unproven(format!("the identity document: {error}")))?;
    let verified = Document::decode(payload)?;
    if verified.epoch != epoch
        || !verified.host_id.uuid().is_v7()
        || verified.subject != record::subject(&verified.host_id)
        || verified.public_key != key.bytes
        || verified.fingerprint != key.fingerprint()
        || verified.last_succession != last
        || verified.suite != suite
    {
        return Err(unproven(
            "the document does not name the key and chain it was published with",
        ));
    }
    Ok(Verified {
        host_id: verified.host_id,
        epoch,
        suite,
        public_key: key.bytes,
        fingerprints,
        public_keys,
        document: verified,
    })
}

impl Identity {
    /// Provisions the identity `store` keeps, at `home`: refused when it is provisioned. Answers
    /// the open identity, its first `boot_id` minted. `provider` is made for the `host_id` just
    /// minted: a sealing provider binds every key to its Host (WP-3.2).
    pub fn provision_in(
        store: Arc<dyn IdentityStore>,
        home: Home,
        provider: impl FnOnce(&HostId) -> Result<Arc<dyn KeyProvider>, IdentityError>,
        suite: Suite,
        now: u64,
        now_millis: u64,
    ) -> Result<Self, IdentityError> {
        let provider =
            Self::provision_records(store.as_ref(), home.id, provider, suite, now, now_millis)?;
        Self::open_in(store, home, provider)
    }

    /// Opens the identity `store` keeps, at `home`, verifying it whole, and mints this start's
    /// `boot_id`.
    pub fn open_in(
        store: Arc<dyn IdentityStore>,
        home: Home,
        provider: Arc<dyn KeyProvider>,
    ) -> Result<Self, IdentityError> {
        if store.resetting()?.is_some() {
            return Err(IdentityError::ResetIncomplete);
        }
        Self::open_provisioned(store, home, provider)
    }

    /// Writes the records of a new identity into `store`, refused when one is provisioned: what
    /// [`Identity::provision_in`] and a reset share. Answers the new identity's provider.
    fn provision_records(
        store: &dyn IdentityStore,
        volume_id: [u8; 16],
        provider: impl FnOnce(&HostId) -> Result<Arc<dyn KeyProvider>, IdentityError>,
        suite: Suite,
        now: u64,
        now_millis: u64,
    ) -> Result<Arc<dyn KeyProvider>, IdentityError> {
        // One provisioning at a time, on any instance: the second finds the first's INIT.
        let _provisioning = store.provisioning()?;
        if store.init()?.is_some() {
            return Err(IdentityError::Provisioned);
        }
        // A reset retired the identity these records were (its evidence kept apart): they go,
        // whatever they hold.
        let resetting = store.resetting()?.is_some();
        // What an interrupted provisioning left: a key of epoch 1, its public half and an epoch-1
        // document, never more. Anything beyond is an identity that existed and lost its INIT,
        // which is never replaced (the blueprint's recovery).
        let succeeded = !resetting
            && (store.started()?
                || !store.successions()?.is_empty()
                || store.held_epochs()?.iter().any(|held| held.epoch >= 2));
        if succeeded {
            return Err(corrupt(
                "INIT is missing beside an identity that was opened or rotated: it is never \
                 replaced; restore INIT from a backup, or reset the Host",
            ));
        }
        store.clear()?;
        let host_id = HostId::from_uuid(Uuid::v7(now_millis, random()?));
        let provider = provider(&host_id)?;
        // An interrupted provisioning may have left its key in the slot of epoch 1, which a
        // custody fills once: it is no identity's, and goes before the new key takes the slot.
        match provider.destroy(&slot(1)) {
            Ok(()) | Err(crate::keys::KeyError::Absent(_)) => {}
            Err(error) => return Err(error.into()),
        }
        let public = provider.generate(&slot(1), suite)?;
        store.publish_public(1, &public.bytes)?;
        // The self-test: the key signs a fresh challenge and its public half verifies it.
        let challenge = random()?;
        let probe = provider.sign(&slot(1), suite, &challenge)?;
        suite
            .verify(&public.bytes, &challenge, &probe)
            .map_err(|error| corrupt(format!("the new key fails its self-test: {error:?}")))?;
        let document = Document {
            host_id,
            subject: record::subject(&host_id),
            epoch: 1,
            suite,
            public_key: public.bytes.clone(),
            fingerprint: public.fingerprint(),
            last_succession: None,
            protocols: PROTOCOLS.iter().map(|p| (*p).to_owned()).collect(),
            revision: 1,
            issued_at: now,
        };
        let envelope = sign_document(provider.as_ref(), &document)?;
        store.replace_document(&envelope)?;
        let init = Init {
            host_id,
            volume_id,
            fingerprint: public.fingerprint(),
            created_at: now,
        };
        store.publish_init(&init.encode()?)?;
        tracing::info!(
            event.name = "host.identity_provisioned",
            component = "host",
            host_id = %host_id.hyphenated(),
            fingerprint = %public.fingerprint(),
            "the Host identity is provisioned"
        );
        if resetting {
            store.clear_resetting()?;
        }
        Ok(provider)
    }

    fn open_provisioned(
        store: Arc<dyn IdentityStore>,
        home: Home,
        provider: Arc<dyn KeyProvider>,
    ) -> Result<Self, IdentityError> {
        let init_bytes = store.init()?.ok_or(IdentityError::NotProvisioned)?;
        let init = Init::decode(&init_bytes)?;
        if init.volume_id != home.id {
            return Err(corrupt(
                "INIT names another volume than this one's VOLUME_ID",
            ));
        }
        if !init.host_id.uuid().is_v7() {
            return Err(corrupt("INIT's host_id is not a UUIDv7"));
        }
        let envelope = store
            .document()?
            .ok_or_else(|| corrupt("INIT is there and identity.cose is not"))?;
        let sign1 = Sign1::decode(&envelope).map_err(corrupt)?;
        // The suite is read before the key that verifies it, then checked against every record.
        let claimed = Document::decode(sign1.payload_unverified())?;
        let suite = claimed.suite;
        let first_public = store
            .public(1)?
            .ok_or_else(|| corrupt("the epoch-1 public key is missing"))?;
        // The suite comes from a document not yet verified: its key length must match too, and
        // every verification below pins the algorithm to it.
        if first_public.len() != suite.public_key_len() {
            return Err(corrupt(
                "the epoch-1 public key is not a key of the document's suite",
            ));
        }
        let first = PublicKey {
            suite,
            bytes: first_public.clone(),
        };
        if first.fingerprint() != init.fingerprint {
            return Err(corrupt("the epoch-1 public key is not the one INIT pins"));
        }
        // The chain, from the key INIT pins.
        let mut key = first;
        let mut previous_key = None;
        let mut epoch = 1;
        let mut last = None;
        let mut successions = Vec::new();
        for item in store.successions()? {
            let envelope = Sign1::from_value(item).map_err(corrupt)?;
            let bytes = envelope.encode().map_err(corrupt)?;
            check_kid(&envelope, epoch)?;
            let payload = envelope
                .verify(suite, &key.bytes, protected::HOST_SUCCESSION)
                .map_err(|error| corrupt(format!("succession to epoch {}: {error}", epoch + 1)))?;
            let record = Succession::decode(payload)?;
            let next = PublicKey {
                suite,
                bytes: record.public_key.clone(),
            };
            if record.host_id != init.host_id
                || record.from_epoch != epoch
                || record.to_epoch != epoch + 1
                || record.previous != last.clone().unwrap_or_else(record::zero_digest)
                || record.fingerprint != next.fingerprint()
            {
                return Err(corrupt(format!(
                    "the succession to epoch {} does not continue the chain",
                    epoch + 1
                )));
            }
            match store.public(record.to_epoch)? {
                Some(held) if held == record.public_key => {}
                Some(_) => {
                    return Err(corrupt(format!(
                        "keys/{}.pub is not the key the succession names",
                        record.to_epoch
                    )));
                }
                None => store.publish_public(record.to_epoch, &record.public_key)?,
            }
            last = Some(record::succession_digest(&bytes));
            successions.push(bytes);
            previous_key = Some(std::mem::replace(&mut key, next));
            epoch += 1;
        }
        // The document: the chain's last epoch, or the one before it when a rotation stopped
        // between its succession and its document, which is completed here.
        let document = if claimed.epoch == epoch {
            check_kid(&sign1, epoch)?;
            let payload = sign1
                .verify(suite, &key.bytes, protected::HOST_IDENTITY)
                .map_err(|error| corrupt(format!("the identity document: {error}")))?;
            Document::decode(payload)?
        } else if claimed.epoch + 1 == epoch
            && let Some(previous_key) = &previous_key
        {
            // The document of the epoch before: verified under that epoch's key before any of it
            // is carried into the document the new key signs.
            check_kid(&sign1, claimed.epoch)?;
            let payload = sign1
                .verify(suite, &previous_key.bytes, protected::HOST_IDENTITY)
                .map_err(|error| corrupt(format!("the previous epoch's document: {error}")))?;
            let claimed = Document::decode(payload)?;
            if claimed.host_id != init.host_id || claimed.public_key != previous_key.bytes {
                return Err(corrupt(
                    "the previous epoch's document does not name this Host and that epoch's key",
                ));
            }
            let document = Document {
                epoch,
                public_key: key.bytes.clone(),
                fingerprint: key.fingerprint(),
                last_succession: last.clone(),
                revision: claimed.revision + 1,
                ..claimed.clone()
            };
            let envelope = sign_document(provider.as_ref(), &document)?;
            store.replace_document(&envelope)?;
            tracing::warn!(
                event.name = "host.identity_rotation_completed",
                component = "host",
                epoch,
                "an identity rotation stopped before its document; the document is issued now"
            );
            document
        } else {
            return Err(corrupt(format!(
                "the document is at epoch {} and the chain at {epoch}",
                claimed.epoch
            )));
        };
        if document.host_id != init.host_id
            || document.subject != record::subject(&init.host_id)
            || document.public_key != key.bytes
            || document.fingerprint != key.fingerprint()
            || document.last_succession != last
            || document.suite != suite
        {
            return Err(corrupt(
                "the document does not name the key and chain this volume holds",
            ));
        }
        // Keys of epochs no succession names: a rotation that stopped before its succession, or a
        // volume whose identity files were put back from an older copy. Nothing is removed here:
        // the next rotation replaces them under its own audited operation.
        let strays: Vec<u64> = store
            .held_epochs()?
            .into_iter()
            .map(|held| held.epoch)
            .filter(|held| *held > epoch)
            .collect();
        if !strays.is_empty() {
            tracing::error!(
                event.name = "host.identity_keys_unnamed",
                component = "host",
                epoch,
                epochs = ?strays,
                "keys of epochs no succession names: a rotation stopped, or the identity files \
                 were put back from an older copy"
            );
        }
        // Possession, proven locally.
        let challenge = random()?;
        let proof = provider.sign(&slot(epoch), suite, &challenge)?;
        suite
            .verify(&key.bytes, &challenge, &proof)
            .map_err(|_| corrupt("the provider's key does not match the document's"))?;
        let envelope = store
            .document()?
            .ok_or_else(|| corrupt("identity.cose vanished"))?;
        let mut boot_id = [0u8; 16];
        boot_id[..10].copy_from_slice(&random()?);
        boot_id[10..].copy_from_slice(&random()?[..6]);
        let boot = Boot {
            boot_id,
            generation: home.generation,
        };
        store.record_start(&boot.encode()?)?;
        Ok(Self {
            store,
            provider,
            volume_id: home.id,
            init,
            init_bytes,
            first_public,
            boot,
            current: Arc::new(RwLock::new(Current {
                epoch,
                public: key,
                document,
                envelope,
                successions,
                last,
            })),
            retired: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            resetting: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            provisioner: None,
            read_at: std::sync::Mutex::new(std::time::Instant::now()),
        })
    }

    pub fn host_id(&self) -> HostId {
        self.init.host_id
    }

    pub fn subject(&self) -> String {
        record::subject(&self.init.host_id)
    }

    pub fn boot_id(&self) -> [u8; 16] {
        self.boot.boot_id
    }

    /// The generation of the claim this start serves under: on a volume its claim generation,
    /// raised before a new owner takes it; on a shared backend none, `0`, its instances fenced by
    /// their lease generation instead.
    pub fn generation(&self) -> u64 {
        self.boot.generation
    }

    pub fn epoch(&self) -> u64 {
        self.read().epoch
    }

    pub fn suite(&self) -> Suite {
        self.read().public.suite
    }

    pub fn fingerprint(&self) -> String {
        self.read().public.fingerprint()
    }

    /// The current epoch's public key: what the `host.identity` ring publishes (WP-3.1).
    pub fn public_key(&self) -> PublicKey {
        self.read().public.clone()
    }

    /// The fingerprint `INIT` pins: the first epoch's.
    pub fn first_fingerprint(&self) -> &str {
        &self.init.fingerprint
    }

    /// The epoch-1 public key, the suite's raw bytes.
    pub fn first_public_key(&self) -> &[u8] {
        &self.first_public
    }

    /// The signed document of the current epoch.
    pub fn document(&self) -> Vec<u8> {
        self.read().envelope.clone()
    }

    /// The public key of every epoch this identity has held, the first first: each one after it
    /// the key its succession names, verified under the key before. What attests a key set the
    /// identity bound at any epoch (`restore reconcile --keys`).
    pub fn public_keys(&self) -> Result<Vec<PublicKey>, IdentityError> {
        let current = self.read();
        let suite = current.public.suite;
        let mut keys = vec![PublicKey {
            suite,
            bytes: self.first_public.clone(),
        }];
        for bytes in &current.successions {
            let verified = Sign1::decode(bytes)
                .and_then(|envelope| {
                    let held = keys.last().map(|key| key.bytes.clone()).unwrap_or_default();
                    envelope
                        .verify(suite, &held, protected::HOST_SUCCESSION)
                        .map(<[u8]>::to_vec)
                })
                .map_err(corrupt)?;
            let record = Succession::decode(&verified)?;
            keys.push(PublicKey {
                suite,
                bytes: record.public_key,
            });
        }
        Ok(keys)
    }

    /// Every succession record, oldest first.
    pub fn successions(&self) -> Vec<Vec<u8>> {
        self.read().successions.clone()
    }

    /// The signed document and every succession, read together, as a peer is presented them.
    /// On a store other instances share they are read again first (iteration 03, WP-28.5): a
    /// member that moved between instances is never presented an epoch before one it was shown.
    /// A store that does not answer refuses the presentation.
    pub fn presented(&self) -> Result<Presented, IdentityError> {
        let of = |current: &Current| Presented {
            epoch: current.epoch,
            fingerprint: current.public.fingerprint(),
            document: current.envelope.clone(),
            successions: current.successions.clone(),
        };
        if self.store.shared() && !self.is_retired() {
            let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
            self.caught_up(&mut current)?;
            return Ok(of(&current));
        }
        Ok(of(&self.read()))
    }

    /// Signs `payload` with the key of `epoch`, the epoch a presentation named: the current one,
    /// or the one before it, whose key verifies in-flight work until the next rotation.
    pub fn sign_at(
        &self,
        epoch: u64,
        content_type: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, IdentityError> {
        if self.is_retired() {
            return Err(IdentityError::Retired);
        }
        if !SIGNS_FOR_OTHERS.contains(&content_type) {
            return Err(IdentityError::Refused(format!(
                "the identity key does not sign `{content_type}`"
            )));
        }
        let current = self.read();
        if epoch != current.epoch && epoch.saturating_add(1) != current.epoch {
            return Err(IdentityError::Refused(format!(
                "the identity is at epoch {} and holds no key of epoch {epoch} to sign with",
                current.epoch
            )));
        }
        sign(
            self.provider.as_ref(),
            epoch,
            current.public.suite,
            content_type,
            payload,
        )
    }

    /// The external witness of this identity.
    pub fn witness(&self) -> String {
        record::witness(&self.init_bytes, &self.volume_id, &self.init.fingerprint)
    }

    /// How the identity key is kept.
    pub fn custody(&self) -> Custody {
        self.provider.custody()
    }

    /// Signs `payload` as `content_type` with the current key: only a proof transcript or a ring
    /// binding; the identity key never signs anything else for anyone.
    pub fn sign(&self, content_type: &str, payload: Vec<u8>) -> Result<Vec<u8>, IdentityError> {
        if self.is_retired() {
            return Err(IdentityError::Retired);
        }
        if !SIGNS_FOR_OTHERS.contains(&content_type) {
            return Err(IdentityError::Refused(format!(
                "the identity key does not sign `{content_type}`"
            )));
        }
        let current = self.read();
        sign(
            self.provider.as_ref(),
            current.epoch,
            current.public.suite,
            content_type,
            payload,
        )
    }

    /// Adds the current key's signature to `envelope`, under the kid `kid`: only a key
    /// registration, which the identity signs beside the credential key and every key it
    /// registers (`req1-iam-community.md` Key registration). Answers the epoch it signed with.
    pub fn countersign(
        &self,
        envelope: &mut permguard_objects::cose::Sign,
        kid: &[u8],
    ) -> Result<u64, IdentityError> {
        if self.is_retired() {
            return Err(IdentityError::Retired);
        }
        let content_type = envelope
            .content_type()
            .map_err(|error| IdentityError::Refused(error.to_string()))?;
        if !COUNTERSIGNS.contains(&content_type.as_str()) {
            return Err(IdentityError::Refused(format!(
                "the identity key does not sign `{content_type}`"
            )));
        }
        let current = self.read();
        let (epoch, suite) = (current.epoch, current.public.suite);
        envelope
            .add(suite.cose_alg(), kid, |bytes| {
                self.provider
                    .sign(&slot(epoch), suite, bytes)
                    .map_err(|error| error.to_string())
            })
            .map_err(|error| IdentityError::Refused(error.to_string()))?;
        Ok(epoch)
    }

    /// Rotates to the next epoch, inside the operation `applying` names: refused when
    /// `expected_epoch` is not the current one.
    pub fn rotate(
        &self,
        applying: &Applying<'_>,
        expected_epoch: Option<u64>,
        now: u64,
    ) -> Result<Rotated, IdentityError> {
        if self.is_retired() {
            return Err(IdentityError::Retired);
        }
        // Held through the rotation's writes: two rotations of this process write one at a time.
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        // A rotation follows every one the store holds, another instance's included: one decided
        // on an epoch another instance moved past would fork the chain (WP-28.5).
        if self.store.shared() {
            self.caught_up(&mut current)?;
        }
        if let Some(expected) = expected_epoch
            && expected != current.epoch
        {
            return Err(IdentityError::Conflict {
                expected,
                current: current.epoch,
            });
        }
        let suite = current.public.suite;
        let next = current.epoch + 1;
        // A key no succession names, left by a rotation that stopped or by older files put back:
        // replaced here, inside this audited operation.
        let stray = self
            .store
            .held_epochs()?
            .into_iter()
            .find(|held| held.epoch == next);
        if let Some(stray) = stray.filter(|held| held.private || held.public) {
            tracing::warn!(
                event.name = "host.identity_stray_key_replaced",
                component = "host",
                epoch = next,
                "a key of the next epoch that no succession names is replaced by this rotation"
            );
            if stray.private {
                self.provider.destroy(&slot(next))?;
            }
            if stray.public {
                self.store.remove_public(next)?;
            }
        }
        let public = self.provider.generate(&slot(next), suite)?;
        self.store.publish_public(next, &public.bytes)?;
        let record = Succession {
            host_id: self.init.host_id,
            from_epoch: current.epoch,
            to_epoch: next,
            fingerprint: public.fingerprint(),
            public_key: public.bytes.clone(),
            previous: current.last.clone().unwrap_or_else(record::zero_digest),
            at: now,
        };
        let succession = sign(
            self.provider.as_ref(),
            current.epoch,
            suite,
            protected::HOST_SUCCESSION,
            record.encode()?,
        )?;
        self.store.append_succession(&succession)?;
        // From here the rotation is durable whatever follows: the next open completes it. A
        // failure is uncertain, never a refusal.
        let indeterminate = |error: IdentityError| IdentityError::Indeterminate(error.to_string());
        let last = record::succession_digest(&succession);
        let document = Document {
            epoch: next,
            public_key: public.bytes.clone(),
            fingerprint: public.fingerprint(),
            last_succession: Some(last.clone()),
            revision: current.document.revision + 1,
            issued_at: now,
            ..current.document.clone()
        };
        let envelope = sign_document(self.provider.as_ref(), &document).map_err(indeterminate)?;
        self.store
            .replace_document(&envelope)
            .map_err(indeterminate)?;
        // The grace: the key just retired keeps verifying in-flight work until the next rotation,
        // which destroys it; every one before it goes now.
        destroy_retired(
            applying,
            self.provider.as_ref(),
            self.store.as_ref(),
            suite,
            next,
        );
        let mut successions = current.successions.clone();
        successions.push(succession.clone());
        let rotated = Current {
            epoch: next,
            public: public.clone(),
            document,
            envelope,
            successions,
            last: Some(last),
        };
        // Shown once the operation is kept: an attempt run again rotates from the epoch kept,
        // and one undone leaves the identity as it was (decision X68).
        drop(current);
        let shown = Arc::clone(&self.current);
        // A key generated by an attempt the database undoes is never used from memory.
        let (provider, generated) = (Arc::clone(&self.provider), slot(next));
        applying.on_end(move |kept| {
            if kept {
                let mut current = shown.write().unwrap_or_else(PoisonError::into_inner);
                // Another reading may already hold this rotation, or one after it.
                if rotated.successions.len() > current.successions.len() {
                    *current = rotated;
                }
            } else {
                provider.forget(&generated);
            }
        });
        tracing::info!(
            event.name = "host.identity_rotated",
            component = "host",
            epoch = next,
            fingerprint = %public.fingerprint(),
            "the Host identity rotated"
        );
        Ok(Rotated {
            epoch: next,
            fingerprint: public.fingerprint(),
            succession,
        })
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Current> {
        self.fresh();
        self.current.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the identity again when the reading is older than [`FRESH_FOR`], on a store other
    /// instances share (iteration 03, WP-28.5): a rotation another instance made is then this
    /// one's to sign with. The store is read and the chain verified outside the lock; what verifies
    /// replaces the state when it is still ahead of it, and a reader of this thread or another is
    /// not waited for. A store that does not answer, or answers what does not verify, is asked
    /// again one bound later, never at every read.
    fn fresh(&self) {
        if !self.store.shared() || self.is_retired() {
            return;
        }
        {
            let mut read_at = self.read_at.lock().unwrap_or_else(PoisonError::into_inner);
            if read_at.elapsed() < FRESH_FOR {
                return;
            }
            *read_at = std::time::Instant::now();
        }
        let held = self
            .current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match self.verified_after(&held) {
            Ok(Some(next)) => {
                if let Ok(mut current) = self.current.try_write()
                    && next.successions.len() >= current.successions.len()
                {
                    *current = next;
                }
            }
            Ok(None) => {}
            Err(error) => tracing::error!(
                event.name = "host.identity_unread",
                component = "host",
                error = %error,
                "the identity another instance changed does not verify: it stays as read"
            ),
        }
    }

    /// Brings `current` to what the store holds, verified: what a presentation and a rotation
    /// do before they act, holding the state to write.
    fn caught_up(&self, current: &mut Current) -> Result<(), IdentityError> {
        if let Some(next) = self.verified_after(current)? {
            *current = next;
        }
        *self.read_at.lock().unwrap_or_else(PoisonError::into_inner) = std::time::Instant::now();
        Ok(())
    }

    /// The identity as the store holds it past `held`, verified as an open verifies it: each
    /// succession another instance appended under the key of the epoch before, its public key the
    /// one the store keeps, the document they lead to under the last key, and possession of that
    /// key; `None` when the store holds what `held` does. The successions and the document are
    /// read in one reading. Fewer successions than held is a store put back, refused; nothing is
    /// written.
    fn verified_after(&self, held: &Current) -> Result<Option<Current>, IdentityError> {
        let (all, envelope) = self.store.chain()?;
        let envelope = envelope.ok_or_else(|| corrupt("identity.cose vanished"))?;
        let count = held.successions.len();
        if all.len() < count {
            return Err(corrupt(format!(
                "the store holds {} successions and this instance read {count}: a store put back",
                all.len()
            )));
        }
        if all.len() == count && envelope == held.envelope {
            return Ok(None);
        }
        let suite = held.public.suite;
        let (mut key, mut epoch, mut last) = (held.public.clone(), held.epoch, held.last.clone());
        let mut successions = held.successions.clone();
        for item in all.into_iter().skip(count) {
            let succession = Sign1::from_value(item).map_err(corrupt)?;
            let bytes = succession.encode().map_err(corrupt)?;
            check_kid(&succession, epoch)?;
            let payload = succession
                .verify(suite, &key.bytes, protected::HOST_SUCCESSION)
                .map_err(|error| corrupt(format!("succession to epoch {}: {error}", epoch + 1)))?;
            let record = Succession::decode(payload)?;
            let next = PublicKey {
                suite,
                bytes: record.public_key.clone(),
            };
            if record.host_id != self.init.host_id
                || record.from_epoch != epoch
                || record.to_epoch != epoch + 1
                || record.previous != last.clone().unwrap_or_else(record::zero_digest)
                || record.fingerprint != next.fingerprint()
            {
                return Err(corrupt(format!(
                    "the succession to epoch {} does not continue the chain",
                    epoch + 1
                )));
            }
            if self.store.public(record.to_epoch)?.as_deref() != Some(record.public_key.as_slice())
            {
                return Err(corrupt(format!(
                    "the public key of epoch {} is not the one its succession names",
                    record.to_epoch
                )));
            }
            last = Some(record::succession_digest(&bytes));
            successions.push(bytes);
            key = next;
            epoch += 1;
        }
        let sign1 = Sign1::decode(&envelope).map_err(corrupt)?;
        check_kid(&sign1, epoch)?;
        let document = Document::decode(
            sign1
                .verify(suite, &key.bytes, protected::HOST_IDENTITY)
                .map_err(|error| corrupt(format!("the identity document: {error}")))?,
        )?;
        if document.host_id != self.init.host_id
            || document.subject != record::subject(&self.init.host_id)
            || document.epoch != epoch
            || document.public_key != key.bytes
            || document.fingerprint != key.fingerprint()
            || document.last_succession != last
            || document.suite != suite
            || document.revision < held.document.revision
        {
            return Err(corrupt(
                "the document does not name the key and chain the store holds",
            ));
        }
        // Possession, proven as an open proves it: what this process held of the keys of the
        // epochs taken on is forgotten first, so a key an undone attempt made is never used.
        for adopted in held.epoch + 1..=epoch {
            self.provider.forget(&slot(adopted));
        }
        let challenge = random()?;
        let proof = self.provider.sign(&slot(epoch), suite, &challenge)?;
        suite
            .verify(&key.bytes, &challenge, &proof)
            .map_err(|_| corrupt("the provider's key does not match the document's"))?;
        Ok(Some(Current {
            epoch,
            public: key,
            document,
            envelope,
            successions,
            last,
        }))
    }
}

/// How old the reading of the identity may be when it signs or is read, on a store other
/// instances share (iteration 03, WP-28.5): a rotation on one instance is signed with on every
/// instance within this bound.
pub const FRESH_FOR: std::time::Duration = std::time::Duration::from_secs(5);

/// Takes, for the operation `applying` names, the next number of the Host's own space's
/// `security_seq` (`req1-iam-community.md` Restore and clone): a rotation and a reset of the
/// identity are security mutations of the Host, their outcome records carrying the number.
pub(crate) fn numbered(
    mutations: &dyn crate::operations::mutation::Engine,
    applying: &crate::operations::mutation::Applying<'_>,
) -> Result<(), crate::operations::mutation::Failure<IdentityError>> {
    mutations
        .security_seq(applying, &crate::spaces::PlaneId::HOST)
        .map(|_| ())
        .map_err(|why| {
            crate::operations::mutation::Failure::Refused(IdentityError::Unavailable(why.into()))
        })
}

/// Rotates `identity` as `initiator`, with no request id: the offline CLI. `expected_epoch` is
/// the epoch the operator read.
pub fn rotate(
    mutations: &dyn crate::operations::mutation::Engine,
    identity: &Identity,
    initiator: crate::operations::journal::Initiator,
    expected_epoch: u64,
    now: u64,
) -> Result<Rotated, crate::operations::mutation::MutationError<IdentityError>> {
    use crate::operations::mutation::{Applied, Begin, Failure, MutationError, Outcome};
    let mut produced = None;
    let outcome = mutations.run(
        Begin {
            domain: DOMAIN,
            operation: ROTATE,
            action: AUDIT_ROTATED,
            initiator,
            request: None,
            target: Some(format!("epoch:{}", expected_epoch.saturating_add(1))),
        },
        |applying| {
            numbered(mutations, applying)?;
            let rotated = identity
                .rotate(applying, Some(expected_epoch), now)
                .map_err(|error| match error {
                    IdentityError::Unavailable(_) | IdentityError::Indeterminate(_) => {
                        Failure::Indeterminate(error)
                    }
                    other => Failure::Refused(other),
                })?;
            let applied = Applied {
                revision: rotated.epoch,
                target: Some(format!("epoch:{}", rotated.epoch)),
                value: (),
            };
            produced = Some(rotated);
            Ok(applied)
        },
    )?;
    match (outcome, produced) {
        (Outcome::Applied(()), Some(rotated)) => Ok(rotated),
        _ => Err(MutationError::Unrecorded(
            "a rotation with no request id answered without applying".to_owned(),
        )),
    }
}

/// The identity as a domain of the mutation engine: a rotation's intent names the epoch it
/// produces, `epoch:<n>`, which the identity shows once its document reaches it.
pub struct Identities<'a>(pub &'a Identity);

impl Domain for Identities<'_> {
    fn name(&self) -> &'static str {
        DOMAIN
    }

    fn observe(
        &self,
        operation_id: &OperationId,
        target: Option<&str>,
    ) -> Result<Option<Observed>, String> {
        let Some(target) = target else {
            return Ok(None);
        };
        // A reset's intent names the identity it retires: the identity open now shows it done
        // when another Host retired that one under this operation.
        if target.starts_with("reset:") {
            return reset::observe(self.0, operation_id);
        }
        let Some(epoch) = target
            .strip_prefix("epoch:")
            .and_then(|epoch| epoch.parse::<u64>().ok())
        else {
            return Ok(None);
        };
        Ok((self.0.epoch() >= epoch).then(|| Observed {
            revision: epoch,
            target: Some(format!("epoch:{epoch}")),
        }))
    }
}

/// The `kid` of an identity envelope is its signing epoch, in decimal.
fn check_kid(envelope: &Sign1, epoch: u64) -> Result<(), PublishedError> {
    let header = envelope.header().map_err(unproven)?;
    if header.kid != epoch.to_string().into_bytes() {
        return Err(unproven(format!(
            "an envelope signed at epoch {epoch} names another kid"
        )));
    }
    Ok(())
}

fn sign(
    provider: &dyn KeyProvider,
    epoch: u64,
    suite: Suite,
    content_type: &str,
    payload: Vec<u8>,
) -> Result<Vec<u8>, IdentityError> {
    let kid = epoch.to_string().into_bytes();
    Sign1::sign_with(suite, content_type, &kid, payload, |bytes| {
        provider
            .sign(&slot(epoch), suite, bytes)
            .map_err(|error| error.to_string())
    })
    .and_then(|envelope| envelope.encode())
    .map_err(|error| IdentityError::Refused(error.to_string()))
}

fn sign_document(
    provider: &dyn KeyProvider,
    document: &Document,
) -> Result<Vec<u8>, IdentityError> {
    sign(
        provider,
        document.epoch,
        document.suite,
        protected::HOST_IDENTITY,
        document.encode()?,
    )
}

fn random() -> Result<[u8; 10], IdentityError> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 10];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| IdentityError::Refused("the OS random source refused".to_owned()))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests;
