// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Key registration end to end: the Host's real identity, rings and attestation, the coordinator's
//! real registrar on a volume, and a coordinator link that hands each message over with the
//! credential its call proves.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use permguard_core::BoxFuture;
use permguard_core::KeyManager as _;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::Principal;
use permguard_core::codes;
use permguard_core::identifier::Identifier;
use permguard_objects::crypto::suite::Suite;

use super::host::{Coordinator, Registering, RegisteringKey, Registrant, RingKey, Space};
use super::keys::AttestationKey;
use super::record::{Body, Countersigner, Enrollment, Generation, LIFETIME, Registration};
use super::registrar::{Caller, Registrar, Sessions};
use super::report::{self, KeyReport, KeyReports};
use super::store::{VolumeRegistered, VolumeRegistrations};
use crate::composition::MutationHandle;
use crate::first_contact::Attesting;
use crate::identity::Identity;
use crate::identity::record::uuid_text;
use crate::keys::FileKeyProvider;
use crate::keys::ring::{DATA_ATTEST, HOST_OPERATIONS, Policy, Ring};
use crate::operations::mutation::{Mutations, Projection};
use crate::session::Refusal;
use crate::spaces::{PlaneId, SecurityCounter};
use crate::storage::volume::Volume;
use crate::time::TimeGuard;
use crate::x509::testing::Ca;

const NOW: u64 = 1_800_000_000;
const ORG: &str = "permguard://acme.com/global/eu-west-1";
const AUDIT_PLANE: &str = "permguard://acme.com/global/eu-west-1/audit-plane";
const DATA_PLANE: &str = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01";
const ISSUER: &str = "permguard://acme.com/global/eu-west-1/authority-plane";

fn scratch(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-host-registration-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn identifier(text: &str) -> Identifier {
    Identifier::parse(text).expect("an identifier")
}

fn principal(text: &str) -> Principal {
    Principal::Identifier {
        issuer: ISSUER.to_owned(),
        identifier: identifier(text),
    }
}

fn pem(der: &[u8]) -> String {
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

/// Every record that carries facts: its action, its space and its facts.
type Recorded = (String, Option<[u8; 16]>, Vec<(String, String)>);

#[derive(Default)]
struct Records(Mutex<Vec<Recorded>>);

impl Projection for Records {
    fn project(&self, event: &permguard_core::AuditEvent<'_>) -> Result<(), String> {
        if !event.facts().is_empty() {
            let facts = event
                .facts()
                .iter()
                .map(|(name, fact)| {
                    let value = match fact {
                        permguard_core::Fact::Text(text) => (*text).to_owned(),
                        permguard_core::Fact::Uint(value) => value.to_string(),
                        permguard_core::Fact::Bool(value) => value.to_string(),
                    };
                    ((*name).to_owned(), value)
                })
                .collect();
            self.0.lock().unwrap_or_else(PoisonError::into_inner).push((
                event.action().to_owned(),
                event.space(),
                facts,
            ));
        }
        Ok(())
    }
}

/// A Host on a volume of its own: its identity, a ring, and an attestation for each workload.
struct TestHost {
    root: std::path::PathBuf,
    _volume: Volume,
    identity: Identity,
    operations: Arc<Ring>,
    data: Arc<Ring>,
    ca: Ca,
}

impl TestHost {
    fn new(root: std::path::PathBuf) -> Self {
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
        let time = Arc::new(TimeGuard::system(Duration::from_secs(30)));
        let ring = |id| {
            let ring = Ring::open(
                &volume,
                id,
                Suite::Ed25519Sha256V1,
                Policy {
                    publish_ahead: Duration::from_secs(600),
                    rotate_every: Duration::from_secs(86_400),
                    retain: Duration::from_secs(86_400),
                },
                Arc::clone(&time),
            )
            .expect("the ring opens");
            ring.maintain().expect("its first key");
            Arc::new(ring)
        };
        Self {
            operations: ring(HOST_OPERATIONS),
            data: ring(DATA_ATTEST),
            root,
            _volume: volume,
            identity,
            ca: Ca::new("acme-ca", None),
        }
    }

    fn host_identifier(&self) -> Identifier {
        identifier(&format!("{ORG}/host/{}", self.identity.host_id_text()))
    }

    /// An attestation of `uri`, its files on the volume, and the key its certificate holds.
    fn attest(&self, name: &str, uri: &str) -> (Attesting, AttestationKey) {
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

/// A coordinating space: its registrar on a volume, and what its trail took.
struct TestCoordinator {
    registrar: Arc<Registrar>,
    records: Arc<Records>,
    space: PlaneId,
    root: std::path::PathBuf,
}

impl TestCoordinator {
    fn new(root: std::path::PathBuf) -> Self {
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let records = Arc::new(Records::default());
        let engine = Arc::new(
            Mutations::open(
                &volume,
                Arc::clone(&records) as Arc<_>,
                Arc::new(TimeGuard::system(Duration::from_secs(30))),
            )
            .expect("a transaction"),
        );
        let space = PlaneId::from_bytes([9; 16]);
        let handle = MutationHandle::new(Arc::clone(&engine), super::registrar::DOMAIN)
            .numbered_by(SecurityCounter::new(Arc::clone(&engine) as Arc<_>, space));
        let registrar = Registrar::open(
            space,
            Arc::new(VolumeRegistrations::new(&root, space)),
            handle,
        )
        .expect("opens");
        Self {
            registrar: Arc::new(registrar),
            records,
            space,
            root,
        }
    }

    /// The `security_seq` of every change recorded whole, in order.
    fn numbered(&self) -> Vec<(String, u64, u64)> {
        self.records
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(action, space, _)| {
                action == super::registrar::AUDIT_RECORDED && *space == Some(*self.space.as_bytes())
            })
            .map(|(_, _, facts)| {
                let fact = |name: &str| {
                    facts
                        .iter()
                        .find(|(held, _)| held == name)
                        .map(|(_, value)| value.clone())
                        .expect("the fact")
                };
                (
                    fact("change"),
                    fact("security_epoch").parse().expect("a number"),
                    fact("security_number").parse().expect("a number"),
                )
            })
            .collect()
    }
}

/// Which sessions are live: none unless a test says so.
#[derive(Default)]
struct Live(Mutex<BTreeSet<([u8; 16], [u8; 16])>>);

impl Sessions for Live {
    fn live(&self, plane_id: &[u8; 16], boot_id: &[u8; 16]) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&(*plane_id, *boot_id))
    }
}

/// A space of the Host as the tests register it.
struct TestSpace {
    identifier: Identifier,
    plane_id: PlaneId,
    attesting: Attesting,
    key: AttestationKey,
}

/// A body for `space` of `host`, on `challenge`, naming `previous`.
fn body<'k>(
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

struct Attests<'a>(&'a Attesting, String);

impl Countersigner for Attests<'_> {
    fn countersign(
        &self,
        envelope: &mut permguard_objects::cose::Sign,
        kid: &[u8],
    ) -> Result<(), String> {
        self.0.countersign(envelope, kid, &self.1)
    }
}

fn signed(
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

fn enroll(coordinator: &TestCoordinator, host: &TestHost) {
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
    coordinator
        .registrar
        .enroll(
            Caller {
                principal: &principal(&host.host_identifier().to_string()),
                attestation: None,
            },
            enrollment.bytes(),
            NOW,
        )
        .expect("enrolled");
}

fn register(
    coordinator: &TestCoordinator,
    space: &TestSpace,
    registration: &Registration,
    live: &Live,
    now: u64,
) -> Result<super::registrar::Registered, Refusal> {
    coordinator.registrar.register(
        Caller {
            principal: &principal(&space.identifier.to_string()),
            attestation: Some(&space.key),
        },
        registration.bytes(),
        live,
        now,
    )
}

fn data_space(host: &TestHost) -> TestSpace {
    let (attesting, key) = host.attest("data-plane", DATA_PLANE);
    TestSpace {
        identifier: identifier(DATA_PLANE),
        plane_id: PlaneId::from_bytes([2; 16]),
        attesting,
        key,
    }
}

/// SEC-019 (`req1-iam-community.md` Key registration): a space registers only on a Host enrolled
/// with its own credential: a registration before the enrollment is refused, and so is an
/// enrollment sent with any token but the Host's own.
#[test]
fn sec_019_a_space_registers_only_on_a_host_enrolled_with_its_own_credential() {
    let root = scratch("sec-019");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let data = RingKey(Arc::clone(&host.data));
    let live = Live::default();

    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (body, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        None,
        challenge,
    );
    let registration = signed(&host, &space, body, &signers);
    let refused =
        register(&coordinator, &space, &registration, &live, NOW).expect_err("not enrolled");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");

    // The space's own token cannot enroll its Host: only the Host's own does.
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
    let refused = coordinator
        .registrar
        .enroll(
            Caller {
                principal: &principal(DATA_PLANE),
                attestation: None,
            },
            enrollment.bytes(),
            NOW,
        )
        .expect_err("another credential");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");
    // Nor another Host's.
    let refused = coordinator
        .registrar
        .enroll(
            Caller {
                principal: &principal(&format!("{ORG}/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf")),
                attestation: None,
            },
            enrollment.bytes(),
            NOW,
        )
        .expect_err("another Host");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");

    enroll(&coordinator, &host);
    // The challenge the refused registration named is still unused: it now registers.
    register(&coordinator, &space, &registration, &live, NOW).expect("registered once enrolled");
    let _ = std::fs::remove_dir_all(root);
}

/// SEC-002 (`req1-iam-community.md` Key registration): no instance works without a registration its
/// Host and its keys signed: every signature is checked, the identifier and the attestation are the
/// call's, and a call proving a key no registration held here names is refused.
#[test]
fn sec_002_no_instance_works_without_a_registration_its_host_and_its_keys_signed() {
    let root = scratch("sec-002");
    let host = TestHost::new(root.join("host"));
    let stranger = TestHost::new(root.join("stranger"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let data = RingKey(Arc::clone(&host.data));
    let live = Live::default();
    enroll(&coordinator, &host);

    // Signed by another Host's identity: refused.
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (mut forged, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        None,
        challenge,
    );
    forged.host_key = host.identity.first_fingerprint().to_owned();
    let signers_refs: Vec<&dyn Countersigner> = signers.iter().map(AsRef::as_ref).collect();
    let by_stranger = Registration::sign(
        forged,
        &stranger.identity,
        &Attests(&space.attesting, space.key.thumbprint().to_owned()),
        &signers_refs,
    )
    .expect("signed");
    let refused = register(&coordinator, &space, &by_stranger, &live, NOW).expect_err("forged");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");

    // A registered key that did not sign: another ring's key named, this one signing.
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let other = RingKey(Arc::clone(&stranger.data));
    let (named, _) = body(
        &host,
        &space,
        &[&other],
        Generation::Claim(1),
        None,
        challenge.clone(),
    );
    let (_, mine) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        None,
        challenge,
    );
    let wrong_key = signed(&host, &space, named, &mine);
    let refused =
        register(&coordinator, &space, &wrong_key, &live, NOW).expect_err("a key unsigned");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");

    // An attestation other than the one the call proves, and a registration for another
    // workload than the token's `sub`.
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (body_ok, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        None,
        challenge,
    );
    let registration = signed(&host, &space, body_ok, &signers);
    let (_, other_key) = host.attest("other", DATA_PLANE);
    let refused = coordinator
        .registrar
        .register(
            Caller {
                principal: &principal(DATA_PLANE),
                attestation: Some(&other_key),
            },
            registration.bytes(),
            &live,
            NOW,
        )
        .expect_err("another attestation");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");
    let refused = coordinator
        .registrar
        .register(
            Caller {
                principal: &principal(&format!("{ORG}/data-plane/billing-dp-02")),
                attestation: Some(&space.key),
            },
            registration.bytes(),
            &live,
            NOW,
        )
        .expect_err("another workload");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");

    // No call proving a key works before the registration holds it, and only for its purpose.
    let (held_key, _) = data.prepare().expect("prepared");
    assert!(
        coordinator
            .registrar
            .check_key(space.plane_id.as_bytes(), DATA_ATTEST, &held_key.public)
            .is_err()
    );
    register(&coordinator, &space, &registration, &live, NOW).expect("registered");
    coordinator
        .registrar
        .check_key(space.plane_id.as_bytes(), DATA_ATTEST, &held_key.public)
        .expect("the key registered works");
    assert!(
        coordinator
            .registrar
            .check_key(space.plane_id.as_bytes(), HOST_OPERATIONS, &held_key.public)
            .is_err(),
        "never for another purpose"
    );
    let (unregistered, _) = RingKey(Arc::clone(&host.operations))
        .prepare()
        .expect("prepared");
    assert!(
        coordinator
            .registrar
            .check_key(
                space.plane_id.as_bytes(),
                HOST_OPERATIONS,
                &unregistered.public
            )
            .is_err(),
        "a key no registration named"
    );
    // The same registration again is answered as held.
    let again = register(&coordinator, &space, &registration, &live, NOW).expect("held");
    assert_eq!(again.digest, registration.digest().to_string());
    let _ = std::fs::remove_dir_all(root);
}

/// SEC-007 (`req1-iam-community.md` Restore and clone, Key registration): a copied volume never
/// takes over by itself: another boot beside a live session of the registration held is a clone,
/// refused; once that session ended, the new boot registers only above the generation held, of the
/// same kind, and never below it.
#[test]
fn sec_007_a_live_clone_is_refused_at_registration() {
    let root = scratch("sec-007");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let data = RingKey(Arc::clone(&host.data));
    let live = Live::default();
    enroll(&coordinator, &host);

    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (first, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(4),
        None,
        challenge,
    );
    let first = signed(&host, &space, first, &signers);
    register(&coordinator, &space, &first, &live, NOW).expect("registered");
    live.0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert((*space.plane_id.as_bytes(), host.identity.boot_id()));

    // A copy of the volume: another boot, the same claim generation, the chain continued.
    let copy = |generation: Generation| {
        let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
        let (mut next, signers) = body(
            &host,
            &space,
            &[&data],
            generation,
            Some(first.digest()),
            challenge,
        );
        next.boot_id = [0xb2; 16];
        signed(&host, &space, next, &signers)
    };
    let refused = register(
        &coordinator,
        &space,
        &copy(Generation::Claim(5)),
        &live,
        NOW,
    )
    .expect_err("a live clone");
    assert_eq!(refused.code, codes::iam::REGISTRATION_CLONE, "{refused}");

    // The held boot's session ended: the new boot needs a generation above the one held.
    live.0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    for stale in [
        Generation::Claim(4),
        Generation::Claim(3),
        Generation::Lease(9),
    ] {
        let refused = register(&coordinator, &space, &copy(stale), &live, NOW)
            .expect_err("not above the generation held");
        assert_eq!(refused.code, codes::iam::REGISTRATION_STALE, "{refused}");
    }
    let taken_over = copy(Generation::Claim(5));
    register(&coordinator, &space, &taken_over, &live, NOW).expect("a fenced takeover");
    // The old boot, back, is stale: its generation went down, and its `previous` forks.
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (back, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(4),
        Some(first.digest()),
        challenge,
    );
    let refused = register(
        &coordinator,
        &space,
        &signed(&host, &space, back, &signers),
        &live,
        NOW,
    )
    .expect_err("the old writer");
    assert_eq!(refused.code, codes::iam::REGISTRATION_STALE, "{refused}");
    let _ = std::fs::remove_dir_all(root);
}

/// Key registration: the chain, the challenge and the bindings a registration cannot break.
#[test]
fn a_registration_skipping_the_chain_replaying_a_challenge_or_rebinding_a_space_or_a_key_is_refused()
 {
    let root = scratch("chain");
    let host = TestHost::new(root.join("host"));
    let other = TestHost::new(root.join("other"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let data = RingKey(Arc::clone(&host.data));
    let live = Live::default();
    enroll(&coordinator, &host);
    enroll(&coordinator, &other);

    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (first, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        None,
        challenge.clone(),
    );
    let first = signed(&host, &space, first, &signers);
    register(&coordinator, &space, &first, &live, NOW).expect("registered");

    // The challenge is single use: another registration on it is a replay.
    let (replay, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        Some(first.digest()),
        challenge,
    );
    let refused = register(
        &coordinator,
        &space,
        &signed(&host, &space, replay, &signers),
        &live,
        NOW,
    )
    .expect_err("replayed");
    assert_eq!(refused.code, codes::iam::REGISTRATION_STALE, "{refused}");
    // A challenge never issued, or expired.
    let refused = {
        let (made_up, signers) = body(
            &host,
            &space,
            &[&data],
            Generation::Claim(1),
            Some(first.digest()),
            crate::first_contact::challenge().expect("a challenge"),
        );
        register(
            &coordinator,
            &space,
            &signed(&host, &space, made_up, &signers),
            &live,
            NOW,
        )
        .expect_err("never issued")
    };
    assert_eq!(refused.code, codes::iam::REGISTRATION_STALE, "{refused}");
    // A `previous` that skips: none, while one is held.
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (skip, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        None,
        challenge,
    );
    let refused = register(
        &coordinator,
        &space,
        &signed(&host, &space, skip, &signers),
        &live,
        NOW,
    )
    .expect_err("skips the chain");
    assert_eq!(refused.code, codes::iam::REGISTRATION_STALE, "{refused}");
    // The next one in the chain: a rotation keeps the generation.
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (next, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        Some(first.digest()),
        challenge,
    );
    register(
        &coordinator,
        &space,
        &signed(&host, &space, next, &signers),
        &live,
        NOW,
    )
    .expect("next");

    // Another Host cannot take the plane id over, nor register a key this Host registered.
    let other_space = TestSpace {
        identifier: identifier(DATA_PLANE),
        plane_id: space.plane_id,
        attesting: other.attest("data-plane", DATA_PLANE).0,
        key: other.attest("data-plane-2", DATA_PLANE).1,
    };
    let (other_attesting, other_key) = other.attest("data-plane-3", DATA_PLANE);
    let other_space = TestSpace {
        attesting: other_attesting,
        key: other_key,
        ..other_space
    };
    let other_data = RingKey(Arc::clone(&other.data));
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (takeover, signers) = body(
        &other,
        &other_space,
        &[&other_data],
        Generation::Claim(9),
        None,
        challenge,
    );
    let refused = register(
        &coordinator,
        &other_space,
        &signed(&other, &other_space, takeover, &signers),
        &live,
        NOW,
    )
    .expect_err("another Host's plane id");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");
    let _ = std::fs::remove_dir_all(root);
}

/// A known `host_id` enrolled again with another identity key is refused.
#[test]
fn a_new_host_key_for_a_known_host_is_refused() {
    let root = scratch("host-key");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    enroll(&coordinator, &host);
    // The registry holds the Host under another identity key.
    let store = VolumeRegistrations::new(&coordinator.root, coordinator.space);
    let mut registry = super::registrar::RegistrationStore::load(&store).expect("loads");
    let expected = registry.revision;
    registry
        .hosts
        .get_mut(&host.identity.host_id_text())
        .expect("enrolled")
        .host_key =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned();
    registry.revision += 1;
    super::registrar::RegistrationStore::store(&store, expected, &registry).expect("stored");
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
    let refused = coordinator
        .registrar
        .enroll(
            Caller {
                principal: &principal(&host.host_identifier().to_string()),
                attestation: None,
            },
            enrollment.bytes(),
            NOW,
        )
        .expect_err("another identity key");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");
    let _ = std::fs::remove_dir_all(root);
}

/// An Authority Plane stand-in that checks each report as the Authority Plane does, and keeps the
/// keys it denies.
#[derive(Default)]
struct AuthorityPlane {
    denied: Mutex<BTreeSet<String>>,
    refuse: std::sync::atomic::AtomicBool,
}

impl KeyReports for AuthorityPlane {
    fn report<'a>(&'a self, report: &'a KeyReport) -> BoxFuture<'a, Result<(), Refusal>> {
        Box::pin(async move {
            if self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(Refusal {
                    code: codes::common::UNAVAILABLE,
                    reason: "unreachable".to_owned(),
                });
            }
            let (_, keys) = report::verify(report).map_err(|reason| Refusal {
                code: codes::common::INVALID_ARGUMENT,
                reason,
            })?;
            self.denied
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(keys);
            Ok(())
        })
    }
}

/// SEC-003 (`req1-iam-community.md` Revocation): a revoked Host, and every instance registered
/// under it, can no longer register, join or ship: its enrollment and its registrations are
/// refused, every call proving a key it registered too, and its attestation keys are reported to
/// the Authority Plane until it acknowledges them, a report that verifies under the Host's identity
/// and under each key.
#[tokio::test]
async fn sec_003_a_revoked_host_and_its_instances_can_no_longer_register_join_or_ship() {
    let root = scratch("sec-003");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let data = RingKey(Arc::clone(&host.data));
    let live = Live::default();
    enroll(&coordinator, &host);
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (first, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        None,
        challenge,
    );
    let first = signed(&host, &space, first, &signers);
    register(&coordinator, &space, &first, &live, NOW).expect("registered");
    let (held_key, _) = data.prepare().expect("prepared");

    let operator = principal(&format!(
        "{ORG}/authority-plane/tenants/administration/identity/mario"
    ));
    coordinator
        .registrar
        .revoke_host(&operator, &host.identity.host_id(), NOW)
        .expect("revoked");
    assert_eq!(
        coordinator
            .registrar
            .revoke_host(&operator, &host.identity.host_id(), NOW)
            .expect_err("once")
            .code,
        codes::common::CONFLICT
    );
    // No enrollment, no registration, no call proving its keys.
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
    let refused = coordinator
        .registrar
        .enroll(
            Caller {
                principal: &principal(&host.host_identifier().to_string()),
                attestation: None,
            },
            enrollment.bytes(),
            NOW,
        )
        .expect_err("revoked");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (next, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        Some(first.digest()),
        challenge,
    );
    let refused = register(
        &coordinator,
        &space,
        &signed(&host, &space, next, &signers),
        &live,
        NOW,
    )
    .expect_err("revoked");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");
    let refused = coordinator
        .registrar
        .check_key(space.plane_id.as_bytes(), DATA_ATTEST, &held_key.public)
        .expect_err("its keys");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");

    // The report: pending until the Authority Plane acknowledges it.
    let authority = AuthorityPlane::default();
    authority
        .refuse
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        report::send(&coordinator.registrar, &authority, &operator)
            .await
            .expect("a pass"),
        0
    );
    assert_eq!(
        coordinator.registrar.pending_reports().expect("read").len(),
        1
    );
    authority
        .refuse
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        report::send(&coordinator.registrar, &authority, &operator)
            .await
            .expect("a pass"),
        1
    );
    assert!(
        coordinator
            .registrar
            .pending_reports()
            .expect("read")
            .is_empty()
    );
    assert_eq!(
        *authority
            .denied
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        BTreeSet::from([space.key.thumbprint().to_owned()])
    );
    let _ = std::fs::remove_dir_all(root);
}

/// Revocation: a report denies a key only when the registration verifies under the Host's identity
/// key and under the key itself, so neither a Plane nor the revoked Host can deny another
/// workload's key.
#[test]
fn a_report_naming_another_workloads_key_is_refused() {
    let root = scratch("report");
    let host = TestHost::new(root.join("host"));
    let stranger = TestHost::new(root.join("stranger"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let data = RingKey(Arc::clone(&host.data));
    enroll(&coordinator, &host);
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (first, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        None,
        challenge,
    );
    let first = signed(&host, &space, first, &signers);
    register(&coordinator, &space, &first, &Live::default(), NOW).expect("registered");
    let enrollment = coordinator
        .registrar
        .registry()
        .expect("read")
        .hosts
        .values()
        .next()
        .expect("enrolled")
        .enrollment
        .clone();
    let report = |attestation: serde_json::Value, enrollment: String| KeyReport {
        host: host.host_identifier().to_string(),
        enrollment,
        registrations: vec![report::ReportedRegistration {
            registration: URL_SAFE_NO_PAD.encode(first.bytes()),
            attestation,
        }],
    };
    let (_, denied) = report::verify(&report(space.key.jwk().clone(), enrollment.clone()))
        .expect("the Host's own key");
    assert_eq!(denied, BTreeSet::from([space.key.thumbprint().to_owned()]));
    // Another workload's key named in place of the one that signed.
    let (_, someone) = stranger.attest(
        "someone",
        "permguard://acme.com/global/eu-west-1/application/orders",
    );
    assert!(report::verify(&report(someone.jwk().clone(), enrollment)).is_err());
    // Another Host's enrollment beside this Host's registration.
    let challenge = crate::first_contact::challenge().expect("a challenge");
    let theirs = Enrollment::sign(&stranger.identity, &challenge, NOW).expect("signed");
    assert!(
        report::verify(&KeyReport {
            host: format!("{ORG}/host/{}", stranger.identity.host_id_text()),
            ..report(
                space.key.jwk().clone(),
                URL_SAFE_NO_PAD.encode(theirs.bytes())
            )
        })
        .is_err()
    );
    let _ = std::fs::remove_dir_all(root);
}

/// SEC-027 (`req1-iam-community.md` Restore and clone): every enrollment, registration, Host
/// revoked and report acknowledged is a security mutation of the coordinating space: it takes the
/// next number of its `security_seq`, in the space's records, the change whole; a refused one
/// takes none.
#[tokio::test]
async fn sec_027_every_registration_change_takes_the_next_security_seq_of_the_coordinating_space() {
    let root = scratch("sec-027");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let data = RingKey(Arc::clone(&host.data));
    let live = Live::default();
    enroll(&coordinator, &host);
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (first, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        None,
        challenge,
    );
    let first = signed(&host, &space, first, &signers);
    // Refused: no number.
    let challenge = coordinator.registrar.challenge(NOW).expect("a challenge");
    let (skip, skip_signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        Some(first.digest()),
        challenge,
    );
    register(
        &coordinator,
        &space,
        &signed(&host, &space, skip, &skip_signers),
        &live,
        NOW,
    )
    .expect_err("skips");
    register(&coordinator, &space, &first, &live, NOW).expect("registered");
    let operator = principal(&format!(
        "{ORG}/authority-plane/tenants/administration/identity/mario"
    ));
    coordinator
        .registrar
        .revoke_host(&operator, &host.identity.host_id(), NOW)
        .expect("revoked");
    report::send(
        &coordinator.registrar,
        &AuthorityPlane::default(),
        &operator,
    )
    .await
    .expect("sent");
    assert_eq!(
        coordinator.numbered(),
        [
            ("enrolled".to_owned(), 0, 1),
            ("registered".to_owned(), 0, 2),
            ("host_revoked".to_owned(), 0, 3),
            ("reported".to_owned(), 0, 4),
        ]
    );
    // Each record replays: its change, whole, decodes.
    let after = coordinator
        .records
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|(action, _, _)| action == super::registrar::AUDIT_RECORDED)
        .map(|(_, _, facts)| {
            facts
                .iter()
                .find(|(name, _)| name == "after")
                .map(|(_, value)| value.clone())
                .expect("after")
        })
        .collect::<Vec<_>>();
    let mut replayed = super::registrar::Registry::default();
    for change in after {
        super::registrar::decode_change(change.as_bytes())
            .expect("decodes")
            .apply(&mut replayed)
            .expect("applies");
    }
    let held = coordinator.registrar.registry().expect("read");
    assert_eq!(replayed.hosts, held.hosts);
    assert_eq!(replayed.spaces, held.spaces);
    assert_eq!(replayed.keys, held.keys);
    let _ = std::fs::remove_dir_all(root);
}

/// A coordinator stand-in: the real registrar, each call made with the credential its registrant
/// proves, a call that may be lost after the registrar answered it.
struct Link<'a> {
    coordinator: &'a TestCoordinator,
    name: Identifier,
    host: Identifier,
    space: &'a TestSpace,
    live: Live,
    /// Lose the answer of the next registration, once the registrar took it.
    lose_answer: std::sync::atomic::AtomicBool,
    sent: Mutex<Vec<Vec<u8>>>,
    now: std::sync::atomic::AtomicU64,
}

impl Coordinator for Link<'_> {
    fn identifier(&self) -> &Identifier {
        &self.name
    }

    fn challenge(&self, _registrant: Registrant) -> BoxFuture<'_, Result<String, Refusal>> {
        let now = self.now.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { self.coordinator.registrar.challenge(now) })
    }

    fn enroll<'a>(&'a self, enrollment: &'a [u8]) -> BoxFuture<'a, Result<(), Refusal>> {
        let now = self.now.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            self.coordinator
                .registrar
                .enroll(
                    Caller {
                        principal: &principal(&self.host.to_string()),
                        attestation: None,
                    },
                    enrollment,
                    now,
                )
                .map(|_| ())
        })
    }

    fn register<'a>(
        &'a self,
        _registrant: Registrant,
        registration: &'a [u8],
    ) -> BoxFuture<'a, Result<String, Refusal>> {
        let now = self.now.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            self.sent
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(registration.to_vec());
            let answer = self.coordinator.registrar.register(
                Caller {
                    principal: &principal(&self.space.identifier.to_string()),
                    attestation: Some(&self.space.key),
                },
                registration,
                &self.live,
                now,
            )?;
            if self
                .lose_answer
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(Refusal {
                    code: codes::common::UNAVAILABLE,
                    reason: "the connection dropped before the answer".to_owned(),
                });
            }
            Ok(answer.digest)
        })
    }
}

/// The Host's side toward the Audit Plane its record names: enrolled once, each space registered
/// at the first join and again at every rotation, the chain continued from what the coordinator
/// acknowledged, nothing sent when nothing changed.
#[tokio::test]
async fn the_host_registers_at_first_join_and_at_every_rotation_continuing_its_chain() {
    let root = scratch("host-side");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let link = Link {
        coordinator: &coordinator,
        name: identifier(AUDIT_PLANE),
        host: host.host_identifier(),
        space: &space,
        live: Live::default(),
        lose_answer: std::sync::atomic::AtomicBool::new(false),
        sent: Mutex::new(Vec::new()),
        now: std::sync::atomic::AtomicU64::new(NOW),
    };
    let store = VolumeRegistered::new(&host.root);
    let registering = Registering::new(
        &host.identity,
        &store,
        Generation::Claim(host.identity.generation()),
    );
    let data = RingKey(Arc::clone(&host.data));
    let registered = Space {
        registrant: Registrant::Space(space.plane_id),
        identifier: space.identifier.clone(),
        attestation: &space.attesting,
        keys: vec![&data],
    };
    let first = registering
        .register(&link, &registered, NOW)
        .await
        .expect("registered")
        .expect("a registration");
    // Nothing changed: nothing is sent.
    assert_eq!(
        registering
            .register(&link, &registered, NOW)
            .await
            .expect("held"),
        None
    );
    assert_eq!(
        link.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len(),
        1
    );
    // A renewed certificate is the next in the chain, under the same generation.
    let (renewed, _) = host.attest("data-plane", DATA_PLANE);
    let rotated = Space {
        attestation: &renewed,
        ..registered
    };
    let renewed_space = TestSpace {
        identifier: space.identifier.clone(),
        plane_id: space.plane_id,
        attesting: Attesting::at(
            host.root.join("data-plane.pem"),
            host.root.join("data-plane.key"),
        ),
        key: AttestationKey::of_certificate(
            &crate::x509::pem_certificates(
                &std::fs::read_to_string(host.root.join("data-plane.pem")).expect("read"),
            )
            .expect("pem")[0],
        )
        .expect("its key"),
    };
    let link = Link {
        space: &renewed_space,
        ..link
    };
    let second = registering
        .register(&link, &rotated, NOW)
        .await
        .expect("registered again")
        .expect("a registration");
    let sent = link
        .sent
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let last = Registration::decode(sent.last().expect("sent")).expect("reads");
    assert_eq!(
        last.body().previous.as_ref().map(ToString::to_string),
        Some(first)
    );
    assert_eq!(
        coordinator.registrar.registry().expect("read").spaces[&space.plane_id.to_string()].digest,
        second
    );
    // The Host's own space at the Audit Plane, its operations key with its own attestation, and
    // the Host enrolled at the Inventory Plane: both the Planes its record names.
    let (host_attesting, host_key) = host.attest("host", &host.host_identifier().to_string());
    let host_space = TestSpace {
        identifier: host.host_identifier(),
        plane_id: PlaneId::HOST,
        attesting: host_attesting,
        key: host_key,
    };
    let audit = Link {
        space: &host_space,
        ..link
    };
    let inventory_plane = TestCoordinator::new(root.join("inventory"));
    let inventory = Link {
        coordinator: &inventory_plane,
        name: identifier("permguard://acme.com/global/eu-west-1/inventory-plane"),
        host: host.host_identifier(),
        space: &host_space,
        live: Live::default(),
        lose_answer: std::sync::atomic::AtomicBool::new(false),
        sent: Mutex::new(Vec::new()),
        now: std::sync::atomic::AtomicU64::new(NOW),
    };
    let operations = RingKey(Arc::clone(&host.operations));
    let own = Space {
        registrant: Registrant::Host,
        identifier: host.host_identifier(),
        attestation: &host_space.attesting,
        keys: vec![&operations],
    };
    let refused = registering
        .at_shared_planes(&audit, &inventory, std::slice::from_ref(&own), NOW)
        .await;
    assert!(refused.is_empty(), "{refused:?}");
    let held = coordinator.registrar.registry().expect("read");
    assert_eq!(
        held.spaces[&PlaneId::HOST.to_string()].identifier,
        host.host_identifier().to_string()
    );
    let enrolled = inventory_plane.registrar.registry().expect("read");
    assert!(enrolled.hosts.contains_key(&host.identity.host_id_text()));
    assert!(
        enrolled.spaces.is_empty(),
        "the Inventory Plane takes the enrollment alone"
    );
    let _ = (renewed_space, second);
    let _ = std::fs::remove_dir_all(root);
}

/// SEC-006 (`req1-iam-community.md` One identifier, one writer): nothing is signed for a state not
/// yet durable. A registration is kept as pending before it leaves, and its successor names only
/// what the coordinator acknowledged: an answer lost after the coordinator committed is learnt by
/// sending the same bytes again, never by signing a successor over a state it did not see; and a
/// coordinator whose store did not commit acknowledges nothing.
#[tokio::test]
async fn sec_006_nothing_is_signed_or_acknowledged_before_the_registration_it_states_is_committed()
{
    let root = scratch("sec-006");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let link = Link {
        coordinator: &coordinator,
        name: identifier(AUDIT_PLANE),
        host: host.host_identifier(),
        space: &space,
        live: Live::default(),
        lose_answer: std::sync::atomic::AtomicBool::new(true),
        sent: Mutex::new(Vec::new()),
        now: std::sync::atomic::AtomicU64::new(NOW),
    };
    let store = VolumeRegistered::new(&host.root);
    let registering = Registering::new(
        &host.identity,
        &store,
        Generation::Claim(host.identity.generation()),
    );
    let data = RingKey(Arc::clone(&host.data));
    let registered = Space {
        registrant: Registrant::Space(space.plane_id),
        identifier: space.identifier.clone(),
        attestation: &space.attesting,
        keys: vec![&data],
    };
    let lost = registering
        .register(&link, &registered, NOW)
        .await
        .expect_err("the answer was lost");
    assert_eq!(lost.code, codes::common::UNAVAILABLE);
    let kept = super::host::RegisteredStore::load(&store).expect("loads");
    let at = &kept.coordinators[AUDIT_PLANE].spaces[&space.plane_id.to_string()];
    assert!(at.acknowledged.is_none(), "nothing acknowledged is assumed");
    assert!(at.pending.is_some(), "kept before it left");
    // Sent again as it is: the coordinator answers it as held.
    let digest = registering
        .register(&link, &registered, NOW)
        .await
        .expect("learnt")
        .unwrap_or_else(|| {
            super::host::RegisteredStore::load(&store)
                .expect("loads")
                .coordinators[AUDIT_PLANE]
                .spaces[&space.plane_id.to_string()]
                .acknowledged
                .clone()
                .expect("acknowledged")
        });
    let sent = link
        .sent
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(sent.len(), 2);
    assert_eq!(
        sent[0], sent[1],
        "the same bytes, never a successor signed over an unseen state"
    );
    assert_eq!(
        digest,
        permguard_objects::digest::Digest::compute(&sent[0]).to_string()
    );

    // A coordinator whose store does not commit acknowledges nothing, and holds nothing.
    struct Failing(VolumeRegistrations);
    impl super::registrar::RegistrationStore for Failing {
        fn load(&self) -> Result<super::registrar::Registry, String> {
            self.0.load()
        }
        fn store(
            &self,
            expected: u64,
            registry: &super::registrar::Registry,
        ) -> Result<(), String> {
            if registry.spaces.is_empty() {
                self.0.store(expected, registry)
            } else {
                Err("the disk is full".to_owned())
            }
        }
    }
    let other_root = root.join("failing");
    let volume = Volume::claim(&other_root, AssuranceProfile::Development).expect("claimed");
    let engine = Arc::new(
        Mutations::open(
            &volume,
            Arc::new(Records::default()) as Arc<_>,
            Arc::new(TimeGuard::system(Duration::from_secs(30))),
        )
        .expect("a transaction"),
    );
    let failing = Registrar::open(
        PlaneId::from_bytes([8; 16]),
        Arc::new(Failing(VolumeRegistrations::new(
            &other_root,
            PlaneId::from_bytes([8; 16]),
        ))),
        MutationHandle::new(engine, super::registrar::DOMAIN),
    )
    .expect("opens");
    let challenge = failing.challenge(NOW).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
    failing
        .enroll(
            Caller {
                principal: &principal(&host.host_identifier().to_string()),
                attestation: None,
            },
            enrollment.bytes(),
            NOW,
        )
        .expect("enrolled");
    let challenge = failing.challenge(NOW).expect("a challenge");
    let (body, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        None,
        challenge,
    );
    let registration = signed(&host, &space, body, &signers);
    let refused = failing
        .register(
            Caller {
                principal: &principal(DATA_PLANE),
                attestation: Some(&space.key),
            },
            registration.bytes(),
            &Live::default(),
            NOW,
        )
        .expect_err("not committed");
    assert_eq!(refused.code, codes::common::UNAVAILABLE, "{refused}");
    assert!(failing.registry().expect("read").spaces.is_empty());
    assert!(
        failing
            .check_key(
                space.plane_id.as_bytes(),
                DATA_ATTEST,
                &data.prepare().expect("prepared").0.public
            )
            .is_err()
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_registration_is_its_own_bytes_and_refuses_another_signer_set() {
    let root = scratch("decode");
    let host = TestHost::new(root.join("host"));
    let space = data_space(&host);
    let data = RingKey(Arc::clone(&host.data));
    let (body, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Lease(3),
        None,
        crate::first_contact::challenge().expect("a challenge"),
    );
    let registration = signed(&host, &space, body.clone(), &signers);
    let decoded = Registration::decode(registration.bytes()).expect("decodes");
    assert_eq!(decoded.body(), &body);
    assert_eq!(decoded.digest(), registration.digest());
    // A body with no key, or a key twice, is refused.
    let mut empty = body.clone();
    empty.keys.clear();
    assert!(empty.encode().is_ok() && Body::decode(&empty.encode().expect("encodes")).is_err());
    let mut twice = body;
    twice.keys.push(twice.keys[0].clone());
    assert!(Body::decode(&twice.encode().expect("encodes")).is_err());
    let _ = uuid_text(&[0; 16]);
    let _ = std::fs::remove_dir_all(root);
}
