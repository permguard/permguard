// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use permguard_core::assurance::AssuranceProfile;

use super::*;
use crate::keys::FileKeyProvider;
use permguard_host_core::storage::volume::Volume;
use permguard_host_core::storage::{Dir, write};

const NOW: u64 = 1_800_000_000;

fn scratch(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-host-identity-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn provider(volume: &Volume) -> Arc<dyn KeyProvider> {
    let (_, keys) = directories(volume).expect("the directories");
    Arc::new(FileKeyProvider::new(keys))
}

fn provisioned(root: &std::path::Path) -> (Volume, Identity) {
    let volume = Volume::claim(root, AssuranceProfile::Development).expect("claimed");
    let identity = Identity::provision(
        &volume,
        provider(&volume),
        Suite::Ed25519Sha256V1,
        NOW,
        NOW * 1000,
    )
    .expect("provisioned");
    (volume, identity)
}

#[test]
fn a_provisioned_identity_opens_again_as_itself_with_a_new_boot_id() {
    let root = scratch("open");
    let (host_id, witness, boot) = {
        let (_volume, identity) = provisioned(&root);
        assert!(identity.host_id().uuid().is_v7());
        assert_eq!(
            identity.subject(),
            format!(
                "{}{}",
                permguard_core::domains::subject::HOST_V1_PREFIX,
                identity.host_id().hyphenated()
            )
        );
        assert_eq!(identity.epoch(), 1);
        assert_eq!(identity.fingerprint(), identity.first_fingerprint());
        assert!(identity.successions().is_empty());
        (identity.host_id(), identity.witness(), identity.boot_id())
    };
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let identity = Identity::open(&volume, provider(&volume)).expect("opens");
    assert_eq!(identity.host_id(), host_id, "the same Host");
    assert_eq!(identity.witness(), witness, "the same witness");
    assert_ne!(identity.boot_id(), boot, "a new incarnation");
    let held =
        Boot::decode(&std::fs::read(root.join("host").join(DIRECTORY).join(BOOT)).expect("BOOT"))
            .expect("reads");
    assert_eq!(held.boot_id, identity.boot_id());
    assert_eq!(held.generation, volume.generation());
    // The document verifies under the key it names, as a peer would check it.
    let envelope = Sign1::decode(&identity.document()).expect("decodes");
    let payload = envelope
        .verify(
            Suite::Ed25519Sha256V1,
            identity.first_public_key(),
            protected::HOST_IDENTITY,
        )
        .expect("verifies");
    let document = Document::decode(payload).expect("reads");
    assert_eq!(document.protocols, vec![protected::HOST_SESSION.to_owned()]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for (path, mode) in [
            (root.join("host").join(DIRECTORY), 0o700),
            (root.join("host").join(DIRECTORY).join(KEYS), 0o700),
            (
                root.join("host").join(DIRECTORY).join(KEYS).join("1.key"),
                0o600,
            ),
        ] {
            let held = std::fs::metadata(&path).expect("held").permissions().mode();
            assert_eq!(held & 0o777, mode, "{}", path.display());
        }
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_copied_volume_is_the_same_host_with_a_new_boot_id() {
    let root = scratch("copied");
    let copy = scratch("copied-to");
    let (host_id, boot) = {
        let (_volume, identity) = provisioned(&root);
        (identity.host_id(), identity.boot_id())
    };
    permguard_host_core::storage::testing::copy_tree(&root, &copy).expect("the volume is copied");
    let volume = Volume::claim(&copy, AssuranceProfile::Development).expect("claimed");
    let identity = Identity::open(&volume, provider(&volume)).expect("opens");
    assert_eq!(identity.host_id(), host_id);
    assert_ne!(identity.boot_id(), boot);
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(copy);
}

#[test]
fn without_init_nothing_is_minted_and_provisioning_happens_once() {
    let root = scratch("init");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    assert!(matches!(
        Identity::open(&volume, provider(&volume)),
        Err(IdentityError::NotProvisioned)
    ));
    assert!(
        directories(&volume)
            .expect("dirs")
            .1
            .names()
            .expect("listed")
            .is_empty(),
        "no key minted by an open"
    );
    Identity::provision(
        &volume,
        provider(&volume),
        Suite::Ed25519Sha256V1,
        NOW,
        NOW * 1000,
    )
    .expect("provisioned");
    assert!(matches!(
        Identity::provision(
            &volume,
            provider(&volume),
            Suite::Ed25519Sha256V1,
            NOW,
            NOW * 1000
        ),
        Err(IdentityError::Provisioned)
    ));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_interrupted_provisioning_starts_over_from_nothing() {
    let root = scratch("interrupted");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (dir, keys) = directories(&volume).expect("dirs");
    // A provisioning that stopped before INIT: a key and a document, no INIT.
    provider(&volume)
        .generate("1", Suite::Ed25519Sha256V1)
        .expect("a leftover key");
    write::replace_bytes(&dir, DOCUMENT, b"leftover").expect("a leftover document");
    let identity = Identity::provision(
        &volume,
        provider(&volume),
        Suite::Ed25519Sha256V1,
        NOW,
        NOW * 1000,
    )
    .expect("provisioned anew");
    assert_eq!(identity.epoch(), 1);
    assert!(keys.read("1.pub").expect("read").is_some());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn damaged_state_after_init_refuses_and_never_regenerates_a_key() {
    let root = scratch("damaged");
    let identity_dir = root.join("host").join(DIRECTORY);
    drop(provisioned(&root));
    let key = identity_dir.join(KEYS).join("1.key");
    let held = std::fs::read(&key).expect("the key");
    std::fs::remove_file(&key).expect("removed");
    {
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        assert!(matches!(
            Identity::open(&volume, provider(&volume)),
            Err(IdentityError::Key(KeyError::Absent(_)))
        ));
    }
    assert!(!key.exists(), "no replacement key");
    std::fs::write(&key, held).expect("restored");
    std::fs::remove_file(identity_dir.join(DOCUMENT)).expect("removed");
    {
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        assert!(matches!(
            Identity::open(&volume, provider(&volume)),
            Err(IdentityError::Corrupt(_))
        ));
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn init_of_another_volume_is_refused() {
    let root = scratch("other-volume");
    drop(provisioned(&root));
    let other = scratch("other-volume-2");
    {
        let _ = Volume::claim(&other, AssuranceProfile::Development).expect("claimed");
    }
    let from = root.join("host").join(DIRECTORY);
    permguard_host_core::storage::testing::copy_tree(&from, &other.join("host").join(DIRECTORY))
        .expect("the identity is copied");
    let volume = Volume::claim(&other, AssuranceProfile::Development).expect("claimed");
    let refused = Identity::open(&volume, provider(&volume)).expect_err("another volume");
    assert!(refused.to_string().contains("another volume"), "{refused}");
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(other);
}

#[test]
fn a_rotation_extends_a_chain_that_verifies_from_the_first_fingerprint() {
    let root = scratch("rotate");
    let (first, witness) = {
        let (_volume, identity) = provisioned(&root);
        let first = identity.fingerprint();
        let refused = identity
            .rotate(&Applying::for_tests(1), Some(7), NOW + 1)
            .expect_err("a stale epoch");
        assert!(matches!(
            refused,
            IdentityError::Conflict {
                expected: 7,
                current: 1
            }
        ));
        let second = identity
            .rotate(&Applying::for_tests(2), Some(1), NOW + 1)
            .expect("rotated");
        assert_eq!(second.epoch, 2);
        let third = identity
            .rotate(&Applying::for_tests(3), None, NOW + 2)
            .expect("rotated");
        assert_eq!(third.epoch, 3);
        assert_eq!(identity.successions().len(), 2);
        assert_eq!(identity.first_fingerprint(), first);
        (first, identity.witness())
    };
    let keys = root.join("host").join(DIRECTORY).join(KEYS);
    assert!(
        !keys.join("1.key").exists(),
        "epoch 1's private key destroyed"
    );
    assert!(keys.join("2.key").exists(), "epoch 2's kept for the grace");
    assert!(keys.join("1.pub").exists(), "the public evidence kept");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let identity = Identity::open(&volume, provider(&volume)).expect("the chain verifies");
    assert_eq!(identity.epoch(), 3);
    assert_eq!(identity.first_fingerprint(), first);
    assert_eq!(identity.witness(), witness, "rotation keeps the witness");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_tampered_succession_breaks_the_chain() {
    let root = scratch("tampered");
    {
        let (_volume, identity) = provisioned(&root);
        identity
            .rotate(&Applying::for_tests(1), None, NOW + 1)
            .expect("rotated");
    }
    let path = root.join("host").join(DIRECTORY).join(SUCCESSION);
    let mut bytes = std::fs::read(&path).expect("read");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    std::fs::write(&path, bytes).expect("tampered");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    assert!(matches!(
        Identity::open(&volume, provider(&volume)),
        Err(IdentityError::Corrupt(_))
    ));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_interrupted_rotation_is_completed_at_open_and_a_stray_key_replaced_by_the_next() {
    let root = scratch("half-rotated");
    let old_document = {
        let (_volume, identity) = provisioned(&root);
        let old = identity.document();
        identity
            .rotate(&Applying::for_tests(1), None, NOW + 1)
            .expect("rotated");
        old
    };
    let dir = root.join("host").join(DIRECTORY);
    // Stopped after the succession, before the document.
    std::fs::write(dir.join(DOCUMENT), &old_document).expect("the old document back");
    {
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let identity = Identity::open(&volume, provider(&volume)).expect("completed");
        assert_eq!(identity.epoch(), 2);
    }
    // Stopped after generating the next key, before the succession.
    {
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        provider(&volume)
            .generate("3", Suite::Ed25519Sha256V1)
            .expect("a stray key");
    }
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let stray = std::fs::read(dir.join(KEYS).join("3.key")).expect("the stray key");
    let identity = Identity::open(&volume, provider(&volume)).expect("opens");
    assert_eq!(identity.epoch(), 2);
    assert!(
        dir.join(KEYS).join("3.key").exists(),
        "an open removes nothing: the key may be what a rollback hides"
    );
    let rotated = identity
        .rotate(&Applying::for_tests(2), Some(2), NOW + 2)
        .expect("the next rotation replaces it under its own operation");
    assert_eq!(rotated.epoch, 3);
    assert_ne!(
        std::fs::read(dir.join(KEYS).join("3.key")).expect("the new key"),
        stray,
        "a fresh key"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn the_identity_key_signs_bindings_and_enrollments_and_nothing_else() {
    let root = scratch("sign");
    let (_volume, identity) = provisioned(&root);
    for allowed in [protected::HOST_RING_BINDING, protected::HOST_ENROLLMENT] {
        let envelope = identity.sign(allowed, b"x".to_vec()).expect("signs");
        Sign1::decode(&envelope)
            .expect("decodes")
            .verify(Suite::Ed25519Sha256V1, identity.first_public_key(), allowed)
            .expect("verifies");
    }
    for refused in [
        protected::HOST_IDENTITY,
        protected::HOST_SUCCESSION,
        protected::HOST_GRANT,
        "anything",
    ] {
        assert!(matches!(
            identity.sign(refused, b"x".to_vec()),
            Err(IdentityError::Refused(_))
        ));
    }
    // A key registration, beside the keys it registers; never a COSE_Sign of another type, and
    // never a key registration as a COSE_Sign1.
    let mut registration =
        permguard_objects::cose::Sign::new(protected::HOST_KEY_REGISTRATION, b"x".to_vec())
            .expect("an envelope");
    let epoch = identity
        .countersign(&mut registration, b"host/identity")
        .expect("countersigns");
    assert_eq!(epoch, identity.epoch());
    registration
        .verify(
            protected::HOST_KEY_REGISTRATION,
            b"host/identity",
            |alg, bytes, signature| {
                alg == Suite::Ed25519Sha256V1.cose_alg()
                    && Suite::Ed25519Sha256V1
                        .verify(identity.first_public_key(), bytes, signature)
                        .is_ok()
            },
        )
        .expect("verifies");
    let mut other = permguard_objects::cose::Sign::new(protected::HOST_ENROLLMENT, b"x".to_vec())
        .expect("an envelope");
    assert!(matches!(
        identity.countersign(&mut other, b"host/identity"),
        Err(IdentityError::Refused(_))
    ));
    assert!(matches!(
        identity.sign(protected::HOST_KEY_REGISTRATION, b"x".to_vec()),
        Err(IdentityError::Refused(_))
    ));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn recovery_observes_a_rotation_by_the_epoch_it_produced() {
    let root = scratch("observe");
    let (_volume, identity) = provisioned(&root);
    let domain = Identities(&identity);
    let id = OperationId::from_bytes([1; 16]);
    assert_eq!(
        domain
            .observe(&id, Some("epoch:2"))
            .expect("the domain answers"),
        None
    );
    identity
        .rotate(&Applying::for_tests(1), None, NOW + 1)
        .expect("rotated");
    assert_eq!(
        domain
            .observe(&id, Some("epoch:2"))
            .expect("the domain answers"),
        Some(Observed {
            revision: 2,
            target: Some("epoch:2".to_owned())
        })
    );
    assert_eq!(domain.observe(&id, None).expect("the domain answers"), None);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_previous_document_that_does_not_verify_is_never_re_signed() {
    let root = scratch("forged-previous");
    let (first_key, first_fingerprint) = {
        let (_volume, identity) = provisioned(&root);
        let first = (
            identity.first_public_key().to_vec(),
            identity.first_fingerprint().to_owned(),
        );
        identity
            .rotate(&Applying::for_tests(1), None, NOW + 1)
            .expect("rotated");
        first
    };
    // An epoch-1 document naming this Host and its real epoch-1 key, with chosen members, signed
    // by a stranger's key, put where the interrupted rotation's document would be.
    let stranger = crate::keys::FileKeyProvider::new(
        Dir::open(&{
            let path = scratch("forged-previous-keys");
            std::fs::create_dir_all(&path).expect("dir");
            path
        })
        .expect("opens"),
    );
    stranger
        .generate("1", Suite::Ed25519Sha256V1)
        .expect("a stranger's key");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let held = Sign1::decode(
        &std::fs::read(root.join("host").join(DIRECTORY).join(DOCUMENT)).expect("read"),
    )
    .expect("decodes");
    let mut forged = Document::decode(held.payload_unverified()).expect("reads");
    forged.epoch = 1;
    forged.public_key = first_key;
    forged.fingerprint = first_fingerprint;
    forged.last_succession = None;
    forged.protocols = vec!["forged".to_owned()];
    let envelope = sign(
        &stranger,
        1,
        Suite::Ed25519Sha256V1,
        protected::HOST_IDENTITY,
        forged.encode().expect("encodes"),
    )
    .expect("signed");
    std::fs::write(root.join("host").join(DIRECTORY).join(DOCUMENT), envelope).expect("put");
    assert!(matches!(
        Identity::open(&volume, provider(&volume)),
        Err(IdentityError::Corrupt(_))
    ));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_envelope_whose_kid_is_not_its_epoch_is_refused() {
    let root = scratch("kid");
    drop(provisioned(&root));
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let path = root.join("host").join(DIRECTORY).join(DOCUMENT);
    let held = Sign1::decode(&std::fs::read(&path).expect("read")).expect("decodes");
    let payload = held.payload_unverified().to_vec();
    let keys = provider(&volume);
    let relabelled = Sign1::sign_with(
        Suite::Ed25519Sha256V1,
        protected::HOST_IDENTITY,
        b"9",
        payload,
        |bytes| {
            keys.sign("1", Suite::Ed25519Sha256V1, bytes)
                .map_err(|error| error.to_string())
        },
    )
    .expect("signed")
    .encode()
    .expect("encoded");
    std::fs::write(&path, relabelled).expect("put");
    assert!(matches!(
        Identity::open(&volume, provider(&volume)),
        Err(IdentityError::Corrupt(_))
    ));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_identity_that_lost_its_init_is_never_provisioned_over() {
    let root = scratch("init-lost");
    {
        let (_volume, identity) = provisioned(&root);
        identity
            .rotate(&Applying::for_tests(1), None, NOW + 1)
            .expect("rotated");
    }
    std::fs::remove_file(root.join("host").join(DIRECTORY).join(INIT)).expect("INIT lost");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let refused = Identity::provision(
        &volume,
        provider(&volume),
        Suite::Ed25519Sha256V1,
        NOW,
        NOW * 1000,
    )
    .expect_err("an identity existed");
    assert!(matches!(refused, IdentityError::Corrupt(_)), "{refused}");
    assert!(
        root.join("host")
            .join(DIRECTORY)
            .join(KEYS)
            .join("2.key")
            .exists(),
        "nothing destroyed"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// A provider whose signatures with one slot fail.
struct Failing {
    inner: FileKeyProvider,
    slot: &'static str,
}

impl KeyProvider for Failing {
    fn name(&self) -> &'static str {
        "failing"
    }
    fn custody(&self) -> Custody {
        Custody::Plaintext
    }
    fn generate(&self, slot: &str, suite: Suite) -> Result<PublicKey, KeyError> {
        self.inner.generate(slot, suite)
    }
    fn generate_addressed(&self, suite: Suite) -> Result<(String, PublicKey), KeyError> {
        self.inner.generate_addressed(suite)
    }
    fn slots(&self) -> Result<Vec<String>, KeyError> {
        self.inner.slots()
    }
    fn public(&self, slot: &str, suite: Suite) -> Result<PublicKey, KeyError> {
        self.inner.public(slot, suite)
    }
    fn sign(&self, slot: &str, suite: Suite, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        if slot == self.slot {
            return Err(KeyError::Malformed("the HSM is gone".to_owned()));
        }
        self.inner.sign(slot, suite, message)
    }
    fn destroy(&self, slot: &str) -> Result<(), KeyError> {
        self.inner.destroy(slot)
    }
}

/// A provider that cannot destroy or read one slot, or list its slots, until told it can.
struct Keeping {
    inner: FileKeyProvider,
    slot: &'static str,
    keeps: std::sync::atomic::AtomicBool,
    unlisted: std::sync::atomic::AtomicBool,
    unread: std::sync::atomic::AtomicBool,
}

impl KeyProvider for Keeping {
    fn name(&self) -> &'static str {
        "keeping"
    }
    fn custody(&self) -> Custody {
        Custody::Plaintext
    }
    fn generate(&self, slot: &str, suite: Suite) -> Result<PublicKey, KeyError> {
        self.inner.generate(slot, suite)
    }
    fn generate_addressed(&self, suite: Suite) -> Result<(String, PublicKey), KeyError> {
        self.inner.generate_addressed(suite)
    }
    fn slots(&self) -> Result<Vec<String>, KeyError> {
        if self.unlisted.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(KeyError::Malformed("the HSM lists nothing".to_owned()));
        }
        self.inner.slots()
    }
    fn public(&self, slot: &str, suite: Suite) -> Result<PublicKey, KeyError> {
        if slot == self.slot && self.unread.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(KeyError::Malformed("the HSM reads nothing".to_owned()));
        }
        self.inner.public(slot, suite)
    }
    fn sign(&self, slot: &str, suite: Suite, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        self.inner.sign(slot, suite, message)
    }
    fn destroy(&self, slot: &str) -> Result<(), KeyError> {
        if slot == self.slot && self.keeps.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(KeyError::Malformed("the HSM is busy".to_owned()));
        }
        self.inner.destroy(slot)
    }
}

#[test]
fn a_retired_key_a_rotation_could_not_destroy_is_destroyed_by_the_next() {
    let root = scratch("kept");
    drop(provisioned(&root));
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let keys = directories(&volume).expect("dirs").1;
    let provider = Arc::new(Keeping {
        inner: FileKeyProvider::new(keys),
        slot: "1",
        keeps: std::sync::atomic::AtomicBool::new(true),
        unlisted: std::sync::atomic::AtomicBool::new(false),
        unread: std::sync::atomic::AtomicBool::new(false),
    });
    let identity = Identity::open(&volume, provider.clone()).expect("opens");
    let held = root.join("host").join(DIRECTORY).join(KEYS);
    identity
        .rotate(&Applying::for_tests(1), Some(1), NOW + 1)
        .expect("rotated to 2");
    identity
        .rotate(&Applying::for_tests(2), Some(2), NOW + 2)
        .expect("rotated to 3, epoch 1's key kept");
    assert!(held.join("1.key").exists(), "the destruction failed");
    assert!(held.join("2.key").exists(), "epoch 2's in its grace");
    provider
        .keeps
        .store(false, std::sync::atomic::Ordering::SeqCst);
    identity
        .rotate(&Applying::for_tests(3), Some(3), NOW + 3)
        .expect("rotated to 4");
    assert!(!held.join("1.key").exists(), "tried again, destroyed");
    assert!(!held.join("2.key").exists(), "its grace over");
    assert!(held.join("3.key").exists(), "epoch 3's in its grace");
    assert!(held.join("4.key").exists(), "the current key");
    for epoch in 1..=4 {
        assert!(
            held.join(format!("{epoch}.pub")).exists(),
            "epoch {epoch}'s public evidence kept"
        );
    }
    assert_eq!(identity.successions().len(), 3, "every succession kept");
    drop(identity);
    drop(volume);
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let identity = Identity::open(&volume, self::provider(&volume)).expect("verifies");
    assert_eq!(identity.epoch(), 4);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_rotation_whose_retired_keys_cannot_be_listed_still_rotates_and_the_next_destroys_them() {
    let root = scratch("unlisted");
    drop(provisioned(&root));
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let keys = directories(&volume).expect("dirs").1;
    let provider = Arc::new(Keeping {
        inner: FileKeyProvider::new(keys),
        slot: "",
        keeps: std::sync::atomic::AtomicBool::new(false),
        unlisted: std::sync::atomic::AtomicBool::new(true),
        unread: std::sync::atomic::AtomicBool::new(false),
    });
    let identity = Identity::open(&volume, provider.clone()).expect("opens");
    let held = root.join("host").join(DIRECTORY).join(KEYS);
    identity
        .rotate(&Applying::for_tests(1), Some(1), NOW + 1)
        .expect("rotated to 2");
    let rotated = identity
        .rotate(&Applying::for_tests(2), Some(2), NOW + 2)
        .expect("rotated to 3: a key kept is never a refusal");
    assert_eq!(rotated.epoch, 3);
    assert!(
        held.join("1.key").exists(),
        "nothing listed, nothing destroyed"
    );
    provider
        .unlisted
        .store(false, std::sync::atomic::Ordering::SeqCst);
    identity
        .rotate(&Applying::for_tests(3), Some(3), NOW + 3)
        .expect("rotated to 4");
    assert!(!held.join("1.key").exists(), "destroyed once listed");
    assert!(!held.join("2.key").exists(), "its grace over");
    assert!(held.join("3.key").exists(), "epoch 3's in its grace");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_retired_key_whose_public_half_cannot_be_read_is_kept_until_it_can() {
    let root = scratch("unread");
    drop(provisioned(&root));
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let keys = directories(&volume).expect("dirs").1;
    let provider = Arc::new(Keeping {
        inner: FileKeyProvider::new(keys),
        slot: "1",
        keeps: std::sync::atomic::AtomicBool::new(false),
        unlisted: std::sync::atomic::AtomicBool::new(false),
        unread: std::sync::atomic::AtomicBool::new(true),
    });
    let identity = Identity::open(&volume, provider.clone()).expect("opens");
    let held = root.join("host").join(DIRECTORY).join(KEYS);
    identity
        .rotate(&Applying::for_tests(1), Some(1), NOW + 1)
        .expect("rotated to 2");
    identity
        .rotate(&Applying::for_tests(2), Some(2), NOW + 2)
        .expect("rotated to 3: a key kept is never a refusal");
    assert!(
        held.join("1.key").exists(),
        "a key that cannot be identified is never destroyed"
    );
    provider
        .unread
        .store(false, std::sync::atomic::Ordering::SeqCst);
    identity
        .rotate(&Applying::for_tests(3), Some(3), NOW + 3)
        .expect("rotated to 4");
    assert!(!held.join("1.key").exists(), "destroyed once identified");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_retired_slot_holding_another_key_than_its_epoch_published_is_never_destroyed() {
    let root = scratch("swapped-slot");
    let (_volume, identity) = provisioned(&root);
    let held = root.join("host").join(DIRECTORY).join(KEYS);
    identity
        .rotate(&Applying::for_tests(1), Some(1), NOW + 1)
        .expect("rotated to 2");
    // Epoch 1's slot made to hold epoch 2's key, the one in its grace.
    let grace = std::fs::read(held.join("2.key")).expect("epoch 2's key");
    std::fs::write(held.join("1.key"), &grace).expect("written");
    identity
        .rotate(&Applying::for_tests(2), Some(2), NOW + 2)
        .expect("rotated to 3");
    assert_eq!(
        std::fs::read(held.join("1.key")).expect("kept"),
        grace,
        "a slot whose key is not its epoch's is left alone"
    );
    assert_eq!(
        std::fs::read(held.join("2.key")).expect("kept"),
        grace,
        "the key in its grace kept"
    );
    identity
        .rotate(&Applying::for_tests(3), Some(3), NOW + 3)
        .expect("rotated to 4");
    assert!(!held.join("2.key").exists(), "epoch 2's own slot destroyed");
    assert!(
        held.join("1.key").exists(),
        "the swapped slot still left alone"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_rotation_that_fails_after_its_succession_is_uncertain_and_completed_at_open() {
    let root = scratch("uncertain");
    drop(provisioned(&root));
    {
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let keys = directories(&volume).expect("dirs").1;
        let identity = Identity::open(
            &volume,
            Arc::new(Failing {
                inner: FileKeyProvider::new(keys),
                slot: "2",
            }),
        )
        .expect("opens");
        let failed = identity
            .rotate(&Applying::for_tests(1), Some(1), NOW + 1)
            .expect_err("the new key does not sign");
        assert!(
            matches!(failed, IdentityError::Indeterminate(_)),
            "{failed}"
        );
    }
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let identity = Identity::open(&volume, provider(&volume)).expect("completed");
    assert_eq!(identity.epoch(), 2, "the durable rotation landed");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_swapped_first_public_key_is_refused() {
    let root = scratch("swapped-first");
    drop(provisioned(&root));
    let stranger = FileKeyProvider::new(
        Dir::open(&{
            let path = scratch("swapped-first-keys");
            std::fs::create_dir_all(&path).expect("dir");
            path
        })
        .expect("opens"),
    );
    let other = stranger
        .generate("1", Suite::Ed25519Sha256V1)
        .expect("a stranger's key");
    std::fs::write(
        root.join("host").join(DIRECTORY).join(KEYS).join("1.pub"),
        &other.bytes,
    )
    .expect("swapped");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let refused = Identity::open(&volume, provider(&volume)).expect_err("not INIT's key");
    assert!(refused.to_string().contains("INIT pins"), "{refused}");
    let _ = std::fs::remove_dir_all(root);
}

/// The file backend passes the contract's suite, each case on a volume of its own and what a
/// reset writes inside an operation the engine built.
#[test]
fn the_file_backend_keeps_the_contract() {
    use crate::operations::journal::Initiator;
    use crate::operations::mutation::{Applied, Begin, Failure, Mutations};

    let made = std::sync::atomic::AtomicUsize::new(0);
    let engine_volume =
        Volume::claim(&scratch("suite-engine"), AssuranceProfile::Development).expect("a volume");
    let mutations = Mutations::open_offline(&engine_volume, crate::audit::REGISTRY, "suite")
        .expect("the engine opens");
    let next = std::sync::atomic::AtomicU64::new(1);
    // The volumes stay claimed while their stores are used.
    let volumes = std::sync::Mutex::new(Vec::new());
    suite::run(
        &|| {
            let case = made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let volume = Volume::claim(
                &scratch(&format!("suite-{case}")),
                AssuranceProfile::Development,
            )
            .expect("a volume");
            let store = Arc::new(files::FileIdentity::open(&volume).expect("the store opens"));
            volumes.lock().expect("lock").push(volume);
            store
        },
        &|work| {
            let at = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            mutations
                .run(
                    Begin {
                        domain: DOMAIN,
                        operation: reset::RESET_RUN,
                        action: reset::AUDIT_RESET,
                        initiator: Initiator::System("suite".to_owned()),
                        request: None,
                        target: Some(format!("suite-{at}")),
                    },
                    |applying| {
                        work(applying);
                        Ok::<_, Failure<String>>(Applied {
                            revision: at,
                            target: None,
                            value: (),
                        })
                    },
                )
                .expect("the operation ran");
        },
    );
}

/// What only the file backend can prove: a private key that rests beside the identity is told
/// from a public one, and a file named for an epoch is key material of it whatever its suffix.
#[test]
fn the_file_backend_tells_the_keys_it_holds_by_their_files() {
    use store::{HeldEpoch, IdentityStore as _};

    let volume =
        Volume::claim(&scratch("held-epochs"), AssuranceProfile::Development).expect("a volume");
    let store = files::FileIdentity::open(&volume).expect("the store opens");
    let (_, keys) = directories(&volume).expect("the directories");
    for name in ["1.key", "1.pub", "2.key", "3.ref", "notes"] {
        write::replace_bytes(&keys, name, b"x").expect("written");
    }
    assert_eq!(
        store.held_epochs().expect("reads"),
        vec![
            HeldEpoch {
                epoch: 1,
                public: true,
                private: true
            },
            HeldEpoch {
                epoch: 2,
                public: false,
                private: true
            },
            HeldEpoch {
                epoch: 3,
                public: false,
                private: false
            },
        ]
    );
    // Clearing removes every file of the keys, named for an epoch or not.
    store.clear().expect("cleared");
    assert!(keys.names().expect("names").is_empty());
}

/// A directory of `retired/` named by no `host_id` is a damaged volume, never one retired identity
/// fewer: the Host refuses to state whose evidence it holds.
#[test]
fn a_retired_directory_named_by_no_host_id_is_corrupt() {
    let root = scratch("retired-by-none");
    let (volume, identity) = provisioned(&root);
    drop(identity);
    let store = files::FileIdentity::open(&volume).expect("opens");
    assert!(store.retired().expect("reads").is_empty());
    let retired = root.join("host").join(DIRECTORY).join(files::RETIRED);
    std::fs::create_dir_all(retired.join("a-host")).expect("made");
    assert!(matches!(
        store.retired(),
        Err(IdentityError::Corrupt(why)) if why.contains("retired/a-host")
    ));
    let _ = std::fs::remove_dir_all(root);
}
