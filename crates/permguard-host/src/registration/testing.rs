// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the tests of key registration share, on any backend of the coordinator's registry: a Host
//! on a volume of its own with its real identity, rings and credentials, the bodies it signs, and
//! the calls a coordinator receives. Tests only, never a release build.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use permguard_core::KeyManager as _;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::Principal;
use permguard_core::identifier::PermguardId;
use permguard_objects::crypto::suite::Suite;

use super::host::RegisteringKey;
use super::keys::CredentialKey;
use super::record::{Body, Countersigner, Enrollment, Generation, LIFETIME, Registration};
use super::registrar::{Caller, Registrar, Sessions};
use crate::first_contact::SigningCredential;
use crate::identity::Identity;
use crate::keys::FileKeyProvider;
use crate::keys::ring::testing::DATA_ATTEST;
use crate::keys::ring::{Policy, Ring};
use crate::refusal::Refusal;
use crate::time::TimeGuard;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::rings::HOST_OPERATIONS;
use permguard_host_core::storage::volume::Volume;
use permguard_host_core::x509::testing::Ca;

pub const NOW: u64 = 1_800_000_000;
pub const ORG: &str = "permguard://acme.com/global/eu-west-1";
pub const DATA_PLANE: &str =
    "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
pub const ISSUER: &str = "permguard://acme.com/global/eu-west-1/platform/authority-plane";

pub fn scratch(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-host-registration-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

pub fn identifier(text: &str) -> PermguardId {
    PermguardId::parse(text).expect("an identifier")
}

/// Who asks a test's challenges: any caller, a Data Plane.
pub fn asker() -> Principal {
    principal(DATA_PLANE)
}

pub fn principal(text: &str) -> Principal {
    Principal::Identifier {
        issuer: ISSUER.to_owned(),
        identifier: identifier(text),
    }
}

pub fn pem(der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).expect("ascii"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// A Host on a volume of its own: its identity, a ring, and a credential for each workload.
pub struct TestHost {
    pub root: std::path::PathBuf,
    _volume: Volume,
    pub identity: Identity,
    pub operations: Arc<Ring>,
    pub data: Arc<Ring>,
    pub ca: Ca,
    /// The org and partition its identifier is of, `permguard://{org}/{partition}/{region}`.
    org: String,
}

impl TestHost {
    pub fn new(root: std::path::PathBuf) -> Self {
        Self::of(root, ORG)
    }

    /// A Host whose identifier is under `org`, `permguard://{org}/{partition}/{region}`.
    pub fn of(root: std::path::PathBuf, org: &str) -> Self {
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let (_, keys) = crate::identity::directories(&volume).expect("directories");
        let identity = Identity::provision(
            &volume,
            Arc::new(FileKeyProvider::new(keys)),
            Suite::Ed25519Sha256V1,
            NOW,
            NOW * 1000,
        )
        .expect("provisioned");
        Self {
            operations: ring(&volume, HOST_OPERATIONS),
            data: ring(&volume, DATA_ATTEST),
            root,
            _volume: volume,
            identity,
            ca: Ca::new("acme-ca", None),
            org: org.to_owned(),
        }
    }

    /// The same Host started again on its volume: a new boot under the claim generation it held,
    /// its identity, rings, credentials and CA kept, as a plain restart of its process.
    pub fn restart(self) -> Self {
        let Self {
            root,
            _volume,
            identity,
            operations,
            data,
            ca,
            org,
        } = self;
        drop((identity, operations, data, _volume));
        Self::started(root, ca, org)
    }

    /// Another instance of this Host, as a replica of a shared Host is: its identity and its keys as
    /// they are now, under a boot of its own, on a volume at `root`.
    pub fn replica(&self, root: std::path::PathBuf) -> Self {
        let copied = std::process::Command::new("cp")
            .arg("-Rp")
            .args([&self.root, &root])
            .status();
        assert!(copied.expect("cp runs").success());
        Self::started(root, Ca::new("acme-ca", None), self.org.clone())
    }

    /// A start of the Host provisioned on the volume at `root`.
    fn started(root: std::path::PathBuf, ca: Ca, org: String) -> Self {
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed again");
        let (_, keys) = crate::identity::directories(&volume).expect("directories");
        let identity =
            Identity::open(&volume, Arc::new(FileKeyProvider::new(keys))).expect("opened again");
        Self {
            operations: ring(&volume, HOST_OPERATIONS),
            data: ring(&volume, DATA_ATTEST),
            root,
            _volume: volume,
            identity,
            ca,
            org,
        }
    }

    pub fn host_identifier(&self) -> PermguardId {
        identifier(&format!(
            "{}/platform/host/{}",
            self.org,
            self.identity.host_id().hyphenated()
        ))
    }

    /// A credential of `uri`, its files on the volume, and the key its certificate holds.
    pub fn issue(&self, name: &str, uri: &str) -> (SigningCredential, CredentialKey) {
        let (der, key) = self.ca.issue(uri);
        let certificate = self.root.join(format!("{name}.pem"));
        let private = self.root.join(format!("{name}.key"));
        std::fs::write(&certificate, pem(&der)).expect("written");
        std::fs::write(&private, key.serialize_pem()).expect("written");
        (
            SigningCredential::at(certificate, private),
            CredentialKey::of_certificate(&der).expect("its key"),
        )
    }
}

/// The ring `id` on `volume`, opened with its first key.
fn ring(volume: &Volume, id: &'static str) -> Arc<Ring> {
    let ring = Ring::open(
        volume,
        id,
        Suite::Ed25519Sha256V1,
        Policy {
            publish_ahead: Duration::from_secs(600),
            rotate_every: Duration::from_secs(86_400),
            retain: Duration::from_secs(86_400),
        },
        Arc::new(TimeGuard::system(Duration::from_secs(30))),
    )
    .expect("the ring opens");
    ring.maintain().expect("its first key");
    Arc::new(ring)
}

/// Which sessions are live: none unless a test says so.
#[derive(Default)]
pub struct Live(pub Mutex<BTreeSet<([u8; 16], [u8; 16])>>);

impl Sessions for Live {
    fn live(&self, plane_id: &[u8; 16], boot_id: &[u8; 16]) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&(*plane_id, *boot_id))
    }
}

/// A space of the Host as the tests register it.
pub struct TestSpace {
    pub identifier: PermguardId,
    pub plane_id: PlaneId,
    pub credential: SigningCredential,
    pub key: CredentialKey,
}

/// A body for `space` of `host`, on `challenge`, naming `previous`.
pub fn body<'k>(
    host: &TestHost,
    space: &TestSpace,
    keys: &[&'k dyn RegisteringKey],
    generation: Generation,
    previous: Option<permguard_objects::digest::Digest>,
    challenge: String,
) -> (Body, Vec<Box<dyn Countersigner + 'k>>) {
    let (keys, signers): (Vec<_>, Vec<_>) = keys
        .iter()
        .map(|key| key.prepare().expect("prepared"))
        .unzip();
    (
        Body {
            identifier: space.identifier.clone(),
            host_id: host.identity.host_id(),
            host_key: host.identity.first_fingerprint().to_owned(),
            plane_id: *space.plane_id.as_bytes(),
            boot_id: host.identity.boot_id(),
            generation,
            credential_key: space.key.thumbprint().to_owned(),
            keys,
            previous,
            challenge,
            issued_at: NOW,
            expires_at: NOW + LIFETIME,
            earlier: Vec::new(),
        },
        signers,
    )
}

pub struct Countersigning<'a>(pub &'a SigningCredential, pub String);

impl Countersigner for Countersigning<'_> {
    fn countersign(
        &self,
        envelope: &mut permguard_objects::cose::Sign,
        kid: &[u8],
    ) -> Result<(), String> {
        self.0.countersign(envelope, kid, &self.1)
    }
}

pub fn signed(
    host: &TestHost,
    space: &TestSpace,
    body: Body,
    signers: &[Box<dyn Countersigner + '_>],
) -> Registration {
    let signers: Vec<&dyn Countersigner> = signers.iter().map(AsRef::as_ref).collect();
    Registration::sign(
        body,
        &host.identity,
        &Countersigning(&space.credential, space.key.thumbprint().to_owned()),
        &signers,
    )
    .expect("signed")
}

/// Enrolls `host` at `registrar`, with the Host's own token.
pub fn enroll(registrar: &Registrar, host: &TestHost) {
    let challenge = registrar
        .challenge(&principal(&host.host_identifier().to_string()), NOW)
        .expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
    registrar
        .enroll(
            Caller {
                principal: &principal(&host.host_identifier().to_string()),
                credential: None,
                stands: None,
            },
            enrollment.bytes(),
            NOW,
        )
        .expect("enrolled");
}

/// Sends `registration` of `space` to `registrar`, with the space's token and credential.
pub fn register(
    registrar: &Registrar,
    space: &TestSpace,
    registration: &Registration,
    live: &Live,
    now: u64,
) -> Result<super::registrar::Registered, Refusal> {
    registrar.register(
        Caller {
            principal: &principal(&space.identifier.to_string()),
            credential: Some(&space.key),
            stands: None,
        },
        registration.bytes(),
        live,
        now,
    )
}

pub fn data_space(host: &TestHost) -> TestSpace {
    let (credential, key) = host.issue("data-plane", DATA_PLANE);
    TestSpace {
        identifier: identifier(DATA_PLANE),
        plane_id: PlaneId::from_bytes([2; 16]),
        credential,
        key,
    }
}

/// A projection that keeps nothing: what a coordinator under test records goes nowhere.
pub struct Discarding;

impl crate::operations::mutation::Projection for Discarding {
    fn registry(&self) -> &[crate::audit::ActionSchema] {
        crate::audit::REGISTRY
    }

    fn project(&self, _event: &permguard_core::AuditEvent<'_>) -> Result<(), String> {
        Ok(())
    }
}

/// The registrar of the coordinating space `space`, on the volume at `root` claimed for it: its
/// registry under `spaces/<plane_id>/members/`, its changes numbered by the space's
/// `security_seq`, its records kept nowhere.
pub fn registrar_on(root: &std::path::Path, space: PlaneId) -> Registrar {
    coordinator_on(root, space).0
}

/// The same, and the mutation transaction its changes run in: the backup barrier a test raises
/// over the coordinating Plane's writes.
pub fn coordinator_on(
    root: &std::path::Path,
    space: PlaneId,
) -> (Registrar, Arc<crate::operations::mutation::Mutations>) {
    coordinator_with(root, space, Arc::new(Discarding))
}

/// The same, its records handed to `projection`: what a test that acts between a change's intent
/// and its write hooks.
pub fn coordinator_with(
    root: &std::path::Path,
    space: PlaneId,
    projection: Arc<dyn crate::operations::mutation::Projection>,
) -> (Registrar, Arc<crate::operations::mutation::Mutations>) {
    let volume = Volume::claim(root, AssuranceProfile::Development).expect("claimed");
    coordinator_in(&volume, space, projection)
}

/// The same on `volume`, held already: a coordinating Plane on its Host's own volume, its changes
/// in the Host's mutation transaction.
pub fn coordinator_in(
    volume: &Volume,
    space: PlaneId,
    projection: Arc<dyn crate::operations::mutation::Projection>,
) -> (Registrar, Arc<crate::operations::mutation::Mutations>) {
    let root = volume.root();
    let engine = Arc::new(
        crate::operations::mutation::Mutations::open(
            volume,
            projection,
            Arc::new(TimeGuard::system(Duration::from_secs(30))),
        )
        .expect("a transaction"),
    );
    let handle =
        crate::composition::MutationHandle::new(Arc::clone(&engine), super::registrar::DOMAIN)
            .numbered_by(crate::spaces::SecurityCounter::new(
                Arc::clone(&engine) as Arc<dyn crate::operations::mutation::Engine>,
                space,
            ));
    let registrar = Registrar::open(
        space,
        Arc::new(super::store::VolumeRegistrations::new(root, space)),
        handle,
    )
    .expect("opens");
    (registrar, engine)
}

/// A key of a space's `data.attest` set at `epoch`, the Ed25519 key of `seed`: what a space's
/// registration names, a rotation's successor at the next epoch.
pub struct SetKey {
    pair: ring::signature::Ed25519KeyPair,
    epoch: u64,
}

impl SetKey {
    pub fn of(seed: u8, epoch: u64) -> Self {
        Self {
            pair: ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("a key"),
            epoch,
        }
    }

    /// Its public key, the suite's raw bytes: what a batch it signs is checked with.
    pub fn public(&self) -> Vec<u8> {
        use ring::signature::KeyPair as _;
        self.pair.public_key().as_ref().to_vec()
    }
}

impl RegisteringKey for SetKey {
    fn prepare(
        &self,
    ) -> Result<(super::record::RegisteredKey, Box<dyn Countersigner + '_>), String> {
        Ok((
            super::record::RegisteredKey {
                set: "attest".to_owned(),
                purpose: crate::composition::DATA_ATTEST.as_str().to_owned(),
                epoch: self.epoch,
                suite: Suite::Ed25519Sha256V1,
                public: self.public(),
            },
            Box::new(SetSigner(&self.pair)),
        ))
    }
}

struct SetSigner<'a>(&'a ring::signature::Ed25519KeyPair);

impl Countersigner for SetSigner<'_> {
    fn countersign(
        &self,
        envelope: &mut permguard_objects::cose::Sign,
        kid: &[u8],
    ) -> Result<(), String> {
        envelope
            .add(super::keys::Alg::EdDsa.cose(), kid, |bytes| {
                Ok(self.0.sign(bytes).as_ref().to_vec())
            })
            .map_err(|error| error.to_string())
    }
}

/// What a coordinator verifies a member's batches with, on any backend of its registry
/// (`req1-iam-community.md` Key registration, step 3, "Key rotation: the next in the chain";
/// Revocation, Key of a replica revoked): the keys the space's registrations registered there.
/// A key its registration holds verifies; after a rotation, the next registration's key and the
/// one it replaced; a key a revoked registration names, or that no registration of the space
/// registered for that purpose, a stranger's among them, does not.
pub fn member_keys(registrar: &Registrar, root: &std::path::Path) {
    let host = TestHost::new(root.join("host"));
    let stranger = TestHost::new(root.join("stranger"));
    let space = data_space(&host);
    let live = Live::default();
    let purpose = crate::composition::DATA_ATTEST.as_str();
    let plane = *space.plane_id.as_bytes();
    let registration =
        |host: &TestHost,
         space: &TestSpace,
         key: &SetKey,
         previous: Option<permguard_objects::digest::Digest>| {
            let challenge = registrar.challenge(&asker(), NOW).expect("a challenge");
            let (body, signers) = body(
                host,
                space,
                &[key],
                Generation::Claim(1),
                previous,
                challenge,
            );
            let registration = signed(host, space, body, &signers);
            register(registrar, space, &registration, &live, NOW)
                .expect("registered")
                .digest
        };
    let forbidden = |public: &[u8], what: &str| {
        let refused = registrar
            .check_key(&plane, purpose, public)
            .expect_err(what);
        assert_eq!(
            refused.code,
            permguard_core::codes::common::FORBIDDEN,
            "{what}"
        );
    };
    enroll(registrar, &host);

    // A key its registration holds.
    let first = SetKey::of(0x11, 1);
    let held = registration(&host, &space, &first, None);
    registrar
        .check_key(&plane, purpose, &first.public())
        .expect("a key its registration holds");
    assert!(
        registrar
            .check_key(&plane, HOST_OPERATIONS, &first.public())
            .is_err(),
        "never for another purpose"
    );
    // A Host's own space is held by its Host (`<host_id>/host`): never found by the nil plane id
    // alone, whichever Host's it would be.
    let refused = registrar
        .check_key(
            permguard_host_core::ids::PlaneId::HOST.as_bytes(),
            purpose,
            &first.public(),
        )
        .expect_err("the nil plane id alone");
    assert_eq!(refused.code, permguard_core::codes::common::FORBIDDEN);
    assert!(
        registrar
            .registered_keys(
                permguard_host_core::ids::PlaneId::HOST.as_bytes(),
                HOST_OPERATIONS
            )
            .expect("listed")
            .is_empty()
    );

    // A rotation, the next registration in the chain: the new key verifies once it is
    // acknowledged, and the key it replaced, not revoked, still verifies what it sealed.
    let next = SetKey::of(0x12, 2);
    forbidden(&next.public(), "a key before its registration");
    let previous = permguard_objects::digest::Digest::parse(&held).ok();
    registration(&host, &space, &next, previous);
    registrar
        .check_key(&plane, purpose, &next.public())
        .expect("the rotation's key, once registered");
    registrar
        .check_key(&plane, purpose, &first.public())
        .expect("the key the rotation replaced");
    let mut registered = registrar.registered_keys(&plane, purpose).expect("listed");
    registered.sort();
    let mut expected = vec![first.public(), next.public()];
    expected.sort();
    assert_eq!(registered, expected, "every key of the chain, once");

    // A stranger's key: its own space's registration at this coordinator, or none at all.
    enroll(registrar, &stranger);
    let elsewhere = TestSpace {
        plane_id: PlaneId::from_bytes([3; 16]),
        ..data_space(&stranger)
    };
    let theirs = SetKey::of(0x21, 1);
    registration(&stranger, &elsewhere, &theirs, None);
    forbidden(&theirs.public(), "another space's key");
    forbidden(&SetKey::of(0x31, 1).public(), "a key no registration holds");

    // A revoked key: the credential key the space's registrations proved, and every key they
    // registered with it.
    registrar
        .revoke_key(&principal(ISSUER), space.key.thumbprint(), NOW)
        .expect("revoked");
    forbidden(&next.public(), "a key of a revoked registration");
    forbidden(
        &first.public(),
        "a key the revoked registration's chain registered",
    );
    assert!(
        registrar
            .registered_keys(&plane, purpose)
            .expect("listed")
            .is_empty(),
        "none listed"
    );
    // A revoked Host: nothing it registered verifies.
    registrar
        .check_key(elsewhere.plane_id.as_bytes(), purpose, &theirs.public())
        .expect("the stranger's own key, for its own space");
    registrar
        .revoke_host(&principal(ISSUER), &stranger.identity.host_id(), NOW)
        .expect("revoked");
    assert!(
        registrar
            .check_key(elsewhere.plane_id.as_bytes(), purpose, &theirs.public())
            .is_err(),
        "a revoked Host's key"
    );
}
