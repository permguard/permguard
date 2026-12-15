// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the tests of key registration share, on any backend of the coordinator's registry: a Host
//! on a volume of its own with its real identity, rings and attestations, the bodies it signs, and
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
use permguard_core::identifier::Identifier;
use permguard_objects::crypto::suite::Suite;

use super::host::RegisteringKey;
use super::keys::AttestationKey;
use super::record::{Body, Countersigner, Enrollment, Generation, LIFETIME, Registration};
use super::registrar::{Caller, Registrar, Sessions};
use crate::first_contact::Attesting;
use crate::identity::Identity;
use crate::keys::FileKeyProvider;
use crate::keys::ring::testing::DATA_ATTEST;
use crate::keys::ring::{HOST_OPERATIONS, Policy, Ring};
use crate::session::Refusal;
use crate::spaces::PlaneId;
use crate::storage::volume::Volume;
use crate::time::TimeGuard;
use crate::x509::testing::Ca;

pub const NOW: u64 = 1_800_000_000;
pub const ORG: &str = "permguard://acme.com/global/eu-west-1";
pub const DATA_PLANE: &str = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01";
pub const ISSUER: &str = "permguard://acme.com/global/eu-west-1/authority-plane";

pub fn scratch(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-host-registration-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

pub fn identifier(text: &str) -> Identifier {
    Identifier::parse(text).expect("an identifier")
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

/// A Host on a volume of its own: its identity, a ring, and an attestation for each workload.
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
    /// its identity, rings, attestations and CA kept, as a plain restart of its process.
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

    pub fn host_identifier(&self) -> Identifier {
        identifier(&format!(
            "{}/host/{}",
            self.org,
            self.identity.host_id_text()
        ))
    }

    /// An attestation of `uri`, its files on the volume, and the key its certificate holds.
    pub fn attest(&self, name: &str, uri: &str) -> (Attesting, AttestationKey) {
        let (der, key) = self.ca.attest(uri);
        let certificate = self.root.join(format!("{name}.pem"));
        let private = self.root.join(format!("{name}.key"));
        std::fs::write(&certificate, pem(&der)).expect("written");
        std::fs::write(&private, key.serialize_pem()).expect("written");
        (
            Attesting::at(certificate, private),
            AttestationKey::of_certificate(&der).expect("its key"),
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
    pub identifier: Identifier,
    pub plane_id: PlaneId,
    pub attesting: Attesting,
    pub key: AttestationKey,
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
            attestation: space.key.thumbprint().to_owned(),
            keys,
            previous,
            challenge,
            issued_at: NOW,
            expires_at: NOW + LIFETIME,
        },
        signers,
    )
}

pub struct Attests<'a>(pub &'a Attesting, pub String);

impl Countersigner for Attests<'_> {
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
        &Attests(&space.attesting, space.key.thumbprint().to_owned()),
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
                attestation: None,
                stands: None,
            },
            enrollment.bytes(),
            NOW,
        )
        .expect("enrolled");
}

/// Sends `registration` of `space` to `registrar`, with the space's token and attestation.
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
            attestation: Some(&space.key),
            stands: None,
        },
        registration.bytes(),
        live,
        now,
    )
}

pub fn data_space(host: &TestHost) -> TestSpace {
    let (attesting, key) = host.attest("data-plane", DATA_PLANE);
    TestSpace {
        identifier: identifier(DATA_PLANE),
        plane_id: PlaneId::from_bytes([2; 16]),
        attesting,
        key,
    }
}

/// A projection that keeps nothing: what a coordinator under test records goes nowhere.
pub struct Discarding;

impl crate::operations::mutation::Projection for Discarding {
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
