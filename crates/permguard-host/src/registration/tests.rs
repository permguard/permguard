// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Key registration end to end: the Host's real identity, rings and credential, the coordinator's
//! real registrar on a volume, and a coordinator link that hands each message over with the
//! credential its call proves.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::BoxFuture;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::codes;
use permguard_core::identifier::{PermguardId, Uuid};

use super::host::{
    Coordinator, RegisteredStore as _, Registering, RegisteringKey, Registrant, RingKey, Space,
};
use super::keys::CredentialKey;
use super::record::{Body, Countersigner, Enrollment, Generation, Registration};
use super::registrar::{Caller, Registrar};
use super::report::{self, KeyReport, KeyReports};
use super::revocations::Revoked;
use super::store::{VolumeRegistered, VolumeRegistrations};
use crate::composition::MutationHandle;
use crate::first_contact::SigningCredential;
use crate::operations::mutation::{Mutations, Projection};
use crate::refusal::Refusal;
use crate::spaces::SecurityCounter;
use crate::time::TimeGuard;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::rings::HOST_OPERATIONS;
use permguard_host_core::storage::volume::Volume;

use super::testing::{
    self, Countersigning, DATA_PLANE, Live, NOW, ORG, TestHost, TestSpace, asker, body, data_space,
    identifier, principal, scratch, signed,
};

const AUDIT_PLANE: &str = "permguard://acme.com/global/eu-west-1/platform/audit-plane/default";

/// Every record that carries facts: its action, its space and its facts.
type Recorded = (String, Option<[u8; 16]>, Vec<(String, String)>);

#[derive(Default)]
struct Records(Mutex<Vec<Recorded>>);

impl Projection for Records {
    fn registry(&self) -> &[crate::audit::ActionSchema] {
        crate::audit::REGISTRY
    }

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

/// A coordinating space: its registrar on a volume, and what its trail took.
/// What a coordinator counted, by the metric's name and its one label's value.
#[derive(Debug, Default)]
struct Counted(Mutex<std::collections::HashMap<(&'static str, String), f64>>);

impl Counted {
    fn get(&self, metric: &str, label: &str) -> f64 {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|((name, value), _)| *name == metric && value == label)
            .map_or(0.0, |(_, count)| *count)
    }
}

impl permguard_core::Recorder for Counted {
    fn record(
        &self,
        metric: &permguard_core::Metric,
        labels: &[permguard_core::Label<'_>],
        value: f64,
    ) {
        let label = labels
            .first()
            .map(|(_, value)| (*value).to_owned())
            .unwrap_or_default();
        *self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry((metric.name(), label))
            .or_default() += value;
    }

    fn snapshot(&self) -> Vec<permguard_core::Sample> {
        Vec::new()
    }
}

struct TestCoordinator {
    registrar: Arc<Registrar>,
    records: Arc<Records>,
    space: PlaneId,
    root: std::path::PathBuf,
}

impl TestCoordinator {
    fn new(root: std::path::PathBuf) -> Self {
        Self::metered(root, permguard_core::Metrics::none())
    }

    /// A coordinator counting what its registrar answers in `metrics`.
    fn metered(root: std::path::PathBuf, metrics: permguard_core::Metrics) -> Self {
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
        .expect("opens")
        .metered(metrics);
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

fn enroll(coordinator: &TestCoordinator, host: &TestHost) {
    testing::enroll(&coordinator.registrar, host);
}

fn register(
    coordinator: &TestCoordinator,
    space: &TestSpace,
    registration: &Registration,
    live: &Live,
    now: u64,
) -> Result<super::registrar::Registered, Refusal> {
    testing::register(&coordinator.registrar, space, registration, live, now)
}

/// Audit Plane (2. keys, One per Host; `req1-iam-community.md`): every Host registers its own
/// space, under the nil plane id, at the one Audit Plane of the partition: two Hosts' own spaces
/// are held apart, each under its Host, and neither takes the other's place.
#[test]
fn two_hosts_register_their_own_spaces_at_one_coordinator() {
    let root = scratch("two-hosts");
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let live = Live::default();
    let mut held = Vec::new();
    for name in ["one", "two"] {
        let host = TestHost::new(root.join(name));
        enroll(&coordinator, &host);
        let (credential, key) = host.issue("host", &host.host_identifier().to_string());
        let space = TestSpace {
            identifier: host.host_identifier(),
            plane_id: PlaneId::HOST,
            credential,
            key,
        };
        let operations = RingKey(
            Arc::clone(&host.operations),
            crate::composition::HOST_OPERATIONS.as_str(),
        );
        let challenge = coordinator
            .registrar
            .challenge(&asker(), NOW)
            .expect("a challenge");
        let (body, signers) = body(
            &host,
            &space,
            &[&operations],
            Generation::Claim(1),
            None,
            challenge,
        );
        let registration = signed(&host, &space, body, &signers);
        register(&coordinator, &space, &registration, &live, NOW).expect("registered");
        held.push((host.identity.host_id(), registration.digest().to_string()));
    }
    let registry = coordinator.registrar.registry().expect("read");
    for (host_id, digest) in held {
        let key = super::registrar::space_key(&host_id, &PlaneId::HOST.to_string());
        assert_eq!(registry.spaces[&key].host_id, host_id);
        assert_eq!(registry.spaces[&key].digest, digest);
    }
    let _ = std::fs::remove_dir_all(root);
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
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let live = Live::default();

    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
    let refused = coordinator
        .registrar
        .enroll(
            Caller {
                principal: &principal(DATA_PLANE),
                credential: None,
                stands: None,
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
                principal: &principal(&format!(
                    "{ORG}/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf"
                )),
                credential: None,
                stands: None,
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
/// Host and its keys signed: every signature is checked, the identifier and the credential are the
/// call's, and a call proving a key no registration held here names is refused.
#[test]
fn sec_002_no_instance_works_without_a_registration_its_host_and_its_keys_signed() {
    let root = scratch("sec-002");
    let host = TestHost::new(root.join("host"));
    let stranger = TestHost::new(root.join("stranger"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let live = Live::default();
    enroll(&coordinator, &host);

    // Signed by another Host's identity: refused.
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
        &Countersigning(&space.credential, space.key.thumbprint().to_owned()),
        &signers_refs,
    )
    .expect("signed");
    let refused = register(&coordinator, &space, &by_stranger, &live, NOW).expect_err("forged");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");

    // A registered key that did not sign: another ring's key named, this one signing.
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
    let other = RingKey(
        Arc::clone(&stranger.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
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

    // A credential other than the one the call proves, and a registration for another
    // workload than the token's `sub`.
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
    let (body_ok, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        None,
        challenge,
    );
    let registration = signed(&host, &space, body_ok, &signers);
    let (_, other_key) = host.issue("other", DATA_PLANE);
    let refused = coordinator
        .registrar
        .register(
            Caller {
                principal: &principal(DATA_PLANE),
                credential: Some(&other_key),
                stands: None,
            },
            registration.bytes(),
            &live,
            NOW,
        )
        .expect_err("another credential");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");
    let refused = coordinator
        .registrar
        .register(
            Caller {
                principal: &principal(&format!("{ORG}/platform/data-plane/billing-dp-02")),
                credential: Some(&space.key),
                stands: None,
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
            .check_key(
                space.plane_id.as_bytes(),
                permguard_host_core::rings::DATA_ATTEST,
                &held_key.public
            )
            .is_err()
    );
    register(&coordinator, &space, &registration, &live, NOW).expect("registered");
    coordinator
        .registrar
        .check_key(
            space.plane_id.as_bytes(),
            permguard_host_core::rings::DATA_ATTEST,
            &held_key.public,
        )
        .expect("the key registered works");
    assert!(
        coordinator
            .registrar
            .check_key(space.plane_id.as_bytes(), HOST_OPERATIONS, &held_key.public)
            .is_err(),
        "never for another purpose"
    );
    let (unregistered, _) = RingKey(
        Arc::clone(&host.operations),
        crate::composition::HOST_OPERATIONS.as_str(),
    )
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
/// refused; once that session ended, the new boot registers under the claim generation held, the
/// owner's restart, or a higher one, a fenced takeover, never below it nor under the other kind.
#[test]
fn sec_007_a_live_clone_is_refused_at_registration() {
    let root = scratch("sec-007");
    let host = TestHost::new(root.join("host"));
    let counted = Arc::new(Counted::default());
    let coordinator = TestCoordinator::metered(
        root.join("coordinator"),
        permguard_core::Metrics::new(Arc::clone(&counted) as Arc<dyn permguard_core::Recorder>),
    );
    let space = data_space(&host);
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let live = Live::default();
    enroll(&coordinator, &host);

    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
        let challenge = coordinator
            .registrar
            .challenge(&asker(), NOW)
            .expect("a challenge");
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
    // Counted, so a clone shows in the coordinator's metrics, not only in its answer.
    assert_eq!(
        counted.get(
            super::registrar::REGISTRATIONS_REFUSED.name(),
            codes::iam::REGISTRATION_CLONE
        ),
        1.0
    );
    assert_eq!(
        counted.get(super::registrar::REGISTRATIONS.name(), "accepted"),
        1.0
    );

    // The held boot's session ended: the new boot registers under the claim held or a higher one,
    // never a lower one nor one of the other kind.
    live.0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    for stale in [Generation::Claim(3), Generation::Lease(9)] {
        let refused = register(&coordinator, &space, &copy(stale), &live, NOW)
            .expect_err("below the claim held, or of the other kind");
        assert_eq!(refused.code, codes::iam::REGISTRATION_STALE, "{refused}");
    }
    let restarted = copy(Generation::Claim(4));
    register(&coordinator, &space, &restarted, &live, NOW).expect("the owner's restart");
    // A fenced takeover, a third boot under a raised claim, continues the chain.
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
    let (mut taken_over, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(5),
        Some(restarted.digest()),
        challenge,
    );
    taken_over.boot_id = [0xb3; 16];
    let taken_over = signed(&host, &space, taken_over, &signers);
    register(&coordinator, &space, &taken_over, &live, NOW).expect("a fenced takeover");
    // The old boot, back, is stale: its claim went down, and its `previous` forks.
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let live = Live::default();
    enroll(&coordinator, &host);
    enroll(&coordinator, &other);

    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
        credential: other.issue("data-plane", DATA_PLANE).0,
        key: other.issue("data-plane-2", DATA_PLANE).1,
    };
    let (other_credential, other_key) = other.issue("data-plane-3", DATA_PLANE);
    let other_space = TestSpace {
        credential: other_credential,
        key: other_key,
        ..other_space
    };
    let other_data = RingKey(
        Arc::clone(&other.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
        .get_mut(&host.identity.host_id())
        .expect("enrolled")
        .host_key =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned();
    registry.revision += 1;
    super::registrar::RegistrationStore::store(&store, expected, &registry).expect("stored");
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
    let refused = coordinator
        .registrar
        .enroll(
            Caller {
                principal: &principal(&host.host_identifier().to_string()),
                credential: None,
                stands: None,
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
    /// How many reports it reads before it answers no more; every one when absent.
    answers: Mutex<Option<usize>>,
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
            // Less than a server reads of one body, `limits.body_bytes`: 1 MiB as it ships.
            let bytes = serde_json::to_vec(report).expect("JSON").len();
            if bytes > 300 * 1024 {
                return Err(Refusal {
                    code: codes::common::INVALID_ARGUMENT,
                    reason: format!("a body of {bytes} bytes"),
                });
            }
            if let Some(left) = self
                .answers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_mut()
            {
                *left = left.checked_sub(1).ok_or_else(|| Refusal {
                    code: codes::common::UNAVAILABLE,
                    reason: "unreachable".to_owned(),
                })?;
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
/// refused, every call proving a key it registered too, and its credential keys are reported to
/// the Authority Plane until it acknowledges them, a report that verifies under the Host's identity
/// and under each key.
#[tokio::test]
async fn sec_003_a_revoked_host_and_its_instances_can_no_longer_register_join_or_ship() {
    let root = scratch("sec-003");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let live = Live::default();
    enroll(&coordinator, &host);
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
        "{ORG}/platform/identity-pool/default/identity/mario"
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
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
    let refused = coordinator
        .registrar
        .enroll(
            Caller {
                principal: &principal(&host.host_identifier().to_string()),
                credential: None,
                stands: None,
            },
            enrollment.bytes(),
            NOW,
        )
        .expect_err("revoked");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
        .check_key(
            space.plane_id.as_bytes(),
            permguard_host_core::rings::DATA_ATTEST,
            &held_key.public,
        )
        .expect_err("its keys");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");

    // The report: pending until the Authority Plane acknowledges it.
    let authority = AuthorityPlane::default();
    authority
        .refuse
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        report::send(
            &coordinator.registrar,
            &authority,
            &operator,
            &Revoked::default()
        )
        .await
        .expect("a pass"),
        0
    );
    assert_eq!(
        coordinator
            .registrar
            .pending_reports(&Revoked::default())
            .expect("read")
            .len(),
        1
    );
    authority
        .refuse
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        report::send(
            &coordinator.registrar,
            &authority,
            &operator,
            &Revoked::default()
        )
        .await
        .expect("a pass"),
        1
    );
    assert!(
        coordinator
            .registrar
            .pending_reports(&Revoked::default())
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

/// ISO-017 (`req-005-plane-isolation.md`): an Authority Plane that starts with new state lists a
/// revoked Host once it is revoked there, and none of its keys: the coordinator that had them
/// acknowledged by another reports them again, and stops once they are listed. To one that does
/// not list the Host nothing is sent: it denies the keys of a Host it revoked itself.
#[tokio::test]
async fn iso_017_a_revoked_host_is_reported_to_an_authority_plane_that_does_not_list_its_keys() {
    let root = scratch("reported-again");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    enroll(&coordinator, &host);
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
    // A Host that registered no key: revoked too, and there is nothing to report of it.
    let bare = TestHost::new(root.join("bare"));
    enroll(&coordinator, &bare);

    let operator = principal(&format!(
        "{ORG}/platform/identity-pool/default/identity/mario"
    ));
    for host in [&host, &bare] {
        coordinator
            .registrar
            .revoke_host(&operator, &host.identity.host_id(), NOW)
            .expect("revoked");
    }
    let listed = |hosts: &[&TestHost], keys: &[&str]| Revoked {
        hosts: hosts.iter().map(|host| host.host_identifier()).collect(),
        keys: keys.iter().map(|key| (*key).to_owned()).collect(),
    };
    let key = space.key.thumbprint();
    let denied = |authority: &AuthorityPlane| {
        authority
            .denied
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    };
    let pending = coordinator
        .registrar
        .pending_reports(&Revoked::default())
        .expect("read");
    assert_eq!(pending.len(), 1, "a Host with no key has nothing to report");
    let (old, new) = (AuthorityPlane::default(), AuthorityPlane::default());
    for (authority, listed, sent, why) in [
        (&old, listed(&[&host, &bare], &[]), 1, "never reported"),
        (&old, listed(&[&host, &bare], &[key]), 0, "listed"),
        (
            &new,
            listed(&[], &[]),
            0,
            "another, before it revokes the Host",
        ),
        (
            &new,
            listed(&[&host, &bare], &[]),
            1,
            "another, which lists no key",
        ),
        (&new, listed(&[&host, &bare], &[key]), 0, "listed there too"),
        (
            &new,
            listed(&[&host, &bare], &[key]),
            0,
            "and no more after",
        ),
    ] {
        assert_eq!(
            report::send(&coordinator.registrar, authority, &operator, &listed)
                .await
                .expect("a pass"),
            sent,
            "{why}"
        );
    }
    for authority in [&old, &new] {
        assert_eq!(denied(authority), BTreeSet::from([key.to_owned()]));
    }
    let _ = std::fs::remove_dir_all(root);
}

/// Revocation: a Host registers a new credential key at each renewal and the coordinator keeps
/// them all, so a Host of some years holds more than one body does: its keys go in as many reports
/// as they need, and are acknowledged once every one is.
#[tokio::test]
async fn sec_003_the_keys_of_a_host_that_renewed_for_years_are_all_denied() {
    let root = scratch("many-keys");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    enroll(&coordinator, &host);
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    // Written in the registry as the coordinator keeps them, and not registered one by one: each
    // is a mutation. They are more bytes than one report has.
    let store = VolumeRegistrations::new(&coordinator.root, coordinator.space);
    let mut registry = super::registrar::RegistrationStore::load(&store).expect("loads");
    let mut keys = BTreeSet::new();
    for _ in 0..300 {
        let space = data_space(&host);
        let (renewed, signers) = body(
            &host,
            &space,
            &[&data],
            Generation::Claim(1),
            None,
            crate::first_contact::challenge().expect("random"),
        );
        let renewed = signed(&host, &space, renewed, &signers);
        let key = space.key.thumbprint().to_owned();
        registry.credentials.insert(
            key.clone(),
            super::registrar::ProvedCredential {
                host_id: host.identity.host_id(),
                registration: URL_SAFE_NO_PAD.encode(renewed.bytes()),
                credential: space.key.jwk().clone(),
            },
        );
        keys.insert(key);
    }
    let held = registry.revision;
    registry.revision += 1;
    super::registrar::RegistrationStore::store(&store, held, &registry).expect("stored");
    let operator = principal(&format!(
        "{ORG}/platform/identity-pool/default/identity/mario"
    ));
    coordinator
        .registrar
        .revoke_host(&operator, &host.identity.host_id(), NOW + 2_000)
        .expect("revoked");
    let listed = Revoked::default();
    let send = |authority| report::send(&coordinator.registrar, authority, &operator, &listed);

    let stopping = AuthorityPlane::default();
    *stopping
        .answers
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(1);
    assert_eq!(send(&stopping).await.expect("a pass"), 0, "one of several");
    let whole = AuthorityPlane::default();
    assert_eq!(send(&whole).await.expect("a pass"), 1);
    let denied = |authority: &AuthorityPlane| {
        authority
            .denied
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    };
    assert_eq!(denied(&whole), keys);
    assert!(!denied(&stopping).is_empty() && denied(&stopping).len() < keys.len());
    assert_eq!(send(&whole).await.expect("a pass"), 0, "acknowledged");
    let _ = std::fs::remove_dir_all(root);
}

/// A report in parts carries every registration once and in order, each part within what one
/// report takes: the count for small ones, the bytes for large ones, one at least.
#[test]
fn a_report_in_parts_keeps_every_registration() {
    let host = TestHost::new(scratch("in-parts"));
    for (count, bytes, parts) in [
        (1, 10, 1),
        (1_024, 10, 1),
        (1_025, 10, 2),
        (5, 100_000, 3),
        (2, 300_000, 2),
    ] {
        let registrations: Vec<_> = (0..count)
            .map(|at| report::ReportedRegistration {
                registration: format!("{at} {}", "a".repeat(bytes)),
                credential: serde_json::json!({}),
            })
            .collect();
        let whole = KeyReport {
            host: host.host_identifier(),
            enrollment: "an enrollment".to_owned(),
            registrations: registrations.clone(),
        };
        let split = whole.in_parts();
        assert_eq!(split.len(), parts, "{count} of {bytes} bytes");
        assert!(split.iter().all(|part| part.enrollment == "an enrollment"
            && !part.registrations.is_empty()
            && part.registrations.len() <= report::MAX_REGISTRATIONS));
        let carried: Vec<_> = split
            .into_iter()
            .flat_map(|part| part.registrations)
            .collect();
        assert_eq!(carried, registrations, "{count} of {bytes} bytes");
    }
    let _ = std::fs::remove_dir_all(&host.root);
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
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    enroll(&coordinator, &host);
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
    let report = |credential: serde_json::Value, enrollment: String| KeyReport {
        host: host.host_identifier(),
        enrollment,
        registrations: vec![report::ReportedRegistration {
            registration: URL_SAFE_NO_PAD.encode(first.bytes()),
            credential,
        }],
    };
    let (_, denied) = report::verify(&report(space.key.jwk().clone(), enrollment.clone()))
        .expect("the Host's own key");
    assert_eq!(denied, BTreeSet::from([space.key.thumbprint().to_owned()]));
    // Another workload's key named in place of the one that signed.
    let (_, someone) = stranger.issue(
        "someone",
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders",
    );
    assert!(report::verify(&report(someone.jwk().clone(), enrollment)).is_err());
    // Another Host's enrollment beside this Host's registration.
    let challenge = crate::first_contact::challenge().expect("a challenge");
    let theirs = Enrollment::sign(&stranger.identity, &challenge, NOW).expect("signed");
    assert!(
        report::verify(&KeyReport {
            host: PermguardId::parse(&format!(
                "{ORG}/platform/host/{}",
                stranger.identity.host_id().hyphenated()
            ))
            .expect("an identifier"),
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
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let live = Live::default();
    enroll(&coordinator, &host);
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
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
        "{ORG}/platform/identity-pool/default/identity/mario"
    ));
    coordinator
        .registrar
        .revoke_host(&operator, &host.identity.host_id(), NOW)
        .expect("revoked");
    report::send(
        &coordinator.registrar,
        &AuthorityPlane::default(),
        &operator,
        &Revoked::default(),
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
    let changes: Vec<_> = after
        .into_iter()
        .map(|change| {
            super::registrar::decode_change(
                serde_json::json!({ "change": "replayed", "after": change })
                    .to_string()
                    .as_bytes(),
            )
            .expect("decodes")
        })
        .collect();
    let mut replayed = super::registrar::Registry::default();
    for change in &changes {
        change.apply(&mut replayed).expect("applies");
    }
    let held = coordinator.registrar.registry().expect("read");
    assert_eq!(replayed.hosts, held.hosts);
    assert_eq!(replayed.spaces, held.spaces);
    assert_eq!(replayed.keys, held.keys);

    // Past the last number proved only the revocation is applied (SEC-010): the Host is held
    // revoked, so it never enrolls again, with none of its spaces or keys.
    use permguard_core::security::Taken;
    let mut taken = super::registrar::Registry::default();
    let mut unproved = super::registrar::Unproved::default();
    let became: Vec<Taken> = changes
        .iter()
        .map(|change| unproved.take(change, &mut taken).expect("taken"))
        .collect();
    let (applied, left) = (Taken::Applied(None), Taken::Left(None));
    assert_eq!(became, [left.clone(), left.clone(), applied, left]);
    let revoked = |registry: &super::registrar::Registry| {
        let host = registry.hosts.get(&host.identity.host_id());
        host.and_then(|host| host.revoked_at)
    };
    assert_eq!(revoked(&taken), revoked(&held));
    assert!(revoked(&taken).is_some());
    assert!(taken.spaces.is_empty() && taken.keys.is_empty());
    // One whose enrollment is held nowhere is named, never made up.
    let never = super::registrar::Unproved::default().take(&changes[2], &mut Default::default());
    assert!(
        matches!(&never, Ok(Taken::Left(Some(note))) if note.contains("revoke it again")),
        "{never:?}"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// A coordinator stand-in: the real registrar, each call made with the credential its registrant
/// proves, a call that may be lost after the registrar answered it.
struct Link<'a> {
    coordinator: &'a TestCoordinator,
    name: PermguardId,
    host: PermguardId,
    space: &'a TestSpace,
    live: Live,
    /// Lose the answer of the next registration, once the registrar took it.
    lose_answer: std::sync::atomic::AtomicBool,
    sent: Mutex<Vec<Vec<u8>>>,
    now: std::sync::atomic::AtomicU64,
}

impl Coordinator for Link<'_> {
    fn identifier(&self) -> &PermguardId {
        &self.name
    }

    fn challenge(&self, _registrant: Registrant) -> BoxFuture<'_, Result<String, Refusal>> {
        let now = self.now.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { self.coordinator.registrar.challenge(&asker(), now) })
    }

    fn enroll<'a>(&'a self, enrollment: &'a [u8]) -> BoxFuture<'a, Result<(), Refusal>> {
        let now = self.now.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            self.coordinator
                .registrar
                .enroll(
                    Caller {
                        principal: &principal(&self.host.to_string()),
                        credential: None,
                        stands: None,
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
                    credential: Some(&self.space.key),
                    stands: None,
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

/// The Host's side toward the Audit Plane its record names: enrolled once a start, each space
/// registered at the first join and again at every rotation, the chain continued from what the
/// coordinator acknowledged, nothing sent when nothing changed.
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
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let registered = Space {
        registrant: Registrant::Space(space.plane_id),
        identifier: space.identifier.clone(),
        credential: &space.credential,
        keys: vec![&data],
        earlier: Vec::new(),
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
    let (renewed, _) = host.issue("data-plane", DATA_PLANE);
    let rotated = Space {
        credential: &renewed,
        ..registered
    };
    let renewed_space = TestSpace {
        identifier: space.identifier.clone(),
        plane_id: space.plane_id,
        credential: SigningCredential::at(
            host.root.join("data-plane.pem"),
            host.root.join("data-plane.key"),
        ),
        key: CredentialKey::of_certificate(
            &permguard_host_core::x509::pem_certificates(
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
    // The Host's own space at the Audit Plane, its operations key with its own credential, and
    // the Host enrolled at the Inventory Plane: both the Planes its record names.
    let (host_credential, host_key) = host.issue("host", &host.host_identifier().to_string());
    let host_space = TestSpace {
        identifier: host.host_identifier(),
        plane_id: PlaneId::HOST,
        credential: host_credential,
        key: host_key,
    };
    let audit = Link {
        space: &host_space,
        ..link
    };
    let inventory_plane = TestCoordinator::new(root.join("inventory"));
    let inventory = Link {
        coordinator: &inventory_plane,
        name: identifier("permguard://acme.com/global/eu-west-1/platform/inventory-plane/default"),
        host: host.host_identifier(),
        space: &host_space,
        live: Live::default(),
        lose_answer: std::sync::atomic::AtomicBool::new(false),
        sent: Mutex::new(Vec::new()),
        now: std::sync::atomic::AtomicU64::new(NOW),
    };
    let operations = RingKey(
        Arc::clone(&host.operations),
        crate::composition::HOST_OPERATIONS.as_str(),
    );
    let own = Space {
        registrant: Registrant::Host,
        identifier: host.host_identifier(),
        credential: &host_space.credential,
        keys: vec![&operations],
        earlier: Vec::new(),
    };
    let refused = registering
        .at_shared_planes(
            Some(&audit),
            Some(&inventory),
            std::slice::from_ref(&own),
            NOW,
        )
        .await;
    assert!(refused.is_empty(), "{refused:?}");
    let held = coordinator.registrar.registry().expect("read");
    assert_eq!(
        held.spaces
            [&super::registrar::space_key(&host.identity.host_id(), &PlaneId::HOST.to_string())]
            .identifier,
        host.host_identifier()
    );
    let enrolled = inventory_plane.registrar.registry().expect("read");
    assert!(enrolled.hosts.contains_key(&host.identity.host_id()));
    assert!(
        enrolled.spaces.is_empty(),
        "the Inventory Plane takes the enrollment alone"
    );
    let _ = (renewed_space, second);
    let _ = std::fs::remove_dir_all(root);
}

/// D-060: a coordinator whose store is new under the identifier it had, added again after a removal
/// or on another database, takes the Hosts that knew the one before: each enrolls and registers
/// there as at a first join. One that holds another registration of the space refuses it, and the
/// Host keeps what it was acknowledged.
#[tokio::test]
async fn a_coordinator_new_under_its_identifier_takes_the_hosts_that_knew_it() {
    let root = scratch("coordinator-again");
    let host = TestHost::new(root.join("host"));
    let space = data_space(&host);
    let store = VolumeRegistered::new(&host.root);
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let registered = Space {
        registrant: Registrant::Space(space.plane_id),
        identifier: space.identifier.clone(),
        credential: &space.credential,
        keys: vec![&data],
        earlier: Vec::new(),
    };
    let [first, again] = ["first", "again"].map(|name| TestCoordinator::new(root.join(name)));
    // The start of the Host's generation past its own that registers at `coordinator`.
    let at = async |coordinator: &TestCoordinator, start: u64| {
        let link = Link {
            coordinator,
            name: identifier(AUDIT_PLANE),
            host: host.host_identifier(),
            space: &space,
            live: Live::default(),
            lose_answer: std::sync::atomic::AtomicBool::new(false),
            sent: Mutex::new(Vec::new()),
            now: std::sync::atomic::AtomicU64::new(NOW),
        };
        let generation = Generation::Claim(host.identity.generation() + start);
        Registering::new(&host.identity, &store, generation)
            .register(&link, &registered, NOW)
            .await
    };
    let held = |coordinator: &TestCoordinator| {
        coordinator.registrar.registry().expect("read").spaces[&space.plane_id.to_string()]
            .digest
            .clone()
    };
    let acknowledged = || {
        store.load().expect("read").coordinators[AUDIT_PLANE].spaces[&space.plane_id.to_string()]
            .acknowledged
            .clone()
    };

    for (start, coordinator) in [(0, &first), (1, &again)] {
        let digest = at(coordinator, start).await.expect("registered");
        assert_eq!(digest, Some(held(coordinator)));
        assert_eq!(digest, acknowledged());
    }

    let (before, known) = (held(&first), acknowledged());
    let refused = at(&first, 2).await.expect_err("it holds another");
    assert_eq!(
        refused.code,
        codes::iam::REGISTRATION_STALE,
        "{}",
        refused.reason
    );
    assert_eq!(held(&first), before);
    assert_eq!(acknowledged(), known);
    let _ = std::fs::remove_dir_all(root);
}

/// D-060: an Inventory Plane, where a Host enrolls and registers no space, gets its enrollment again
/// at each start, whatever it holds. Two replicas of a shared Host keep what they made in one store,
/// each under a boot of its own, and only the holder of the job's lease runs the pass: a lease that
/// passes between them costs one enrollment each time, its next passes none. One the Plane holds
/// already changes nothing there, and adds nothing to its trail.
#[tokio::test]
async fn a_host_enrolls_again_at_each_start() {
    let root = scratch("enrolls-again");
    let one = TestHost::new(root.join("one"));
    let other = one.replica(root.join("other"));
    assert_eq!(one.identity.host_id(), other.identity.host_id());
    assert_ne!(one.identity.boot_id(), other.identity.boot_id());
    let space = data_space(&one);
    let store = VolumeRegistered::new(&one.root);
    let coordinator = TestCoordinator::new(root.join("inventory"));
    let link = Link {
        coordinator: &coordinator,
        name: identifier("permguard://acme.com/global/eu-west-1/platform/inventory-plane/default"),
        host: one.host_identifier(),
        space: &space,
        live: Live::default(),
        lose_answer: std::sync::atomic::AtomicBool::new(false),
        sent: Mutex::new(Vec::new()),
        now: std::sync::atomic::AtomicU64::new(NOW),
    };
    let mut held = None;
    for (lease, holder) in [(1, &one), (2, &other), (3, &one)] {
        let registering = Registering::new(&holder.identity, &store, Generation::Lease(lease));
        for (pass, enrolls) in [(1, true), (2, false), (3, false)] {
            let enrolled = registering.enroll(&link, NOW).await.expect("taken");
            assert_eq!(enrolled, enrolls, "lease {lease}, pass {pass}");
        }
        let changes = coordinator.numbered();
        assert_eq!(changes.len(), 1, "lease {lease}: {changes:?}");
        let registry = coordinator.registrar.registry().expect("read");
        let hosts = held.get_or_insert_with(|| registry.hosts.clone());
        assert!(*hosts == registry.hosts, "lease {lease}: as it was held");
        assert!(registry.challenges.is_empty(), "each challenge is spent");
    }
    let _ = std::fs::remove_dir_all(root);
}

/// Key registration: the Audit Plane takes a space only of a Host registered there, so a Host whose
/// `host.operations` ring is off, which registers nowhere, asks it for no space; once the Host is
/// registered there, its spaces register, and a refusal names the Plane that refused and the space.
#[tokio::test]
async fn no_space_registers_at_the_audit_plane_before_its_host() {
    let root = scratch("host-before-spaces");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let data_space = data_space(&host);
    let (credential, key) = host.issue("host", &host.host_identifier().to_string());
    let host_space = TestSpace {
        identifier: host.host_identifier(),
        plane_id: PlaneId::HOST,
        credential,
        key,
    };
    let toward_audit = |space| Link {
        coordinator: &coordinator,
        name: identifier(AUDIT_PLANE),
        host: host.host_identifier(),
        space,
        live: Live::default(),
        lose_answer: std::sync::atomic::AtomicBool::new(false),
        sent: Mutex::new(Vec::new()),
        now: std::sync::atomic::AtomicU64::new(NOW),
    };
    let sent = |link: &Link<'_>| {
        let sent = link.sent.lock().unwrap_or_else(PoisonError::into_inner);
        sent.len()
    };
    let store = VolumeRegistered::new(&host.root);
    let registering = Registering::new(
        &host.identity,
        &store,
        Generation::Claim(host.identity.generation()),
    );
    let data_key = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let data = [Space {
        registrant: Registrant::Space(data_space.plane_id),
        identifier: data_space.identifier.clone(),
        credential: &data_space.credential,
        keys: vec![&data_key],
        earlier: Vec::new(),
    }];
    let host_key = RingKey(
        Arc::clone(&host.operations),
        crate::composition::HOST_OPERATIONS.as_str(),
    );
    let own = [Space {
        registrant: Registrant::Host,
        identifier: host.host_identifier(),
        credential: &host_space.credential,
        keys: vec![&host_key],
        earlier: Vec::new(),
    }];

    let as_data = toward_audit(&data_space);
    let refused = registering
        .at_shared_planes(Some(&as_data), None, &data, NOW)
        .await;
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(sent(&as_data), 0, "its Host is not registered there");

    let as_host = toward_audit(&host_space);
    let refused = registering
        .at_shared_planes(Some(&as_host), None, &own, NOW)
        .await;
    assert!(refused.is_empty(), "{refused:?}");
    as_data
        .lose_answer
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let refused = registering
        .at_shared_planes(Some(&as_data), None, &data, NOW)
        .await;
    assert_eq!(sent(&as_data), 1, "its Host is registered there");
    let [refused] = refused.as_slice() else {
        panic!("one registration was not answered: {refused:?}");
    };
    assert_eq!(refused.coordinator, identifier(AUDIT_PLANE));
    assert_eq!(refused.space.as_ref(), Some(&data_space.identifier));
    assert_eq!(refused.refusal.code, codes::common::UNAVAILABLE);
    let _ = std::fs::remove_dir_all(root);
}

/// SEC-007 and SEC-002 (`req1-iam-community.md` Key registration, Restore and clone, Instances), on
/// a volume: a Host started again on its own volume takes a new boot under the claim it held, and
/// its spaces register again, the chain continued, once the session of the boot before has ended,
/// then rotate as before; a copy of the volume running beside it is refused as a clone, and a key
/// it brings verifies none of its batches.
#[tokio::test]
async fn sec_007_sec_002_a_restarted_host_registers_again_and_rotates_and_a_live_clone_is_refused()
{
    let root = scratch("restart");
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
    let first = {
        let registering = Registering::new(
            &host.identity,
            &store,
            Generation::Claim(host.identity.generation()),
        );
        let data = RingKey(
            Arc::clone(&host.data),
            crate::composition::DATA_ATTEST.as_str(),
        );
        let registered = Space {
            registrant: Registrant::Space(space.plane_id),
            identifier: space.identifier.clone(),
            credential: &space.credential,
            keys: vec![&data],
            earlier: Vec::new(),
        };
        registering
            .register(&link, &registered, NOW)
            .await
            .expect("registered")
            .expect("a registration")
    };
    let (before, claim) = (host.identity.boot_id(), host.identity.generation());

    // A plain restart: a new boot, the same claim generation.
    let host = host.restart();
    assert_ne!(host.identity.boot_id(), before, "a new boot");
    assert_eq!(host.identity.generation(), claim, "the claim held");
    let registering = Registering::new(&host.identity, &store, Generation::Claim(claim));
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let registered = Space {
        registrant: Registrant::Space(space.plane_id),
        identifier: space.identifier.clone(),
        credential: &space.credential,
        keys: vec![&data],
        earlier: Vec::new(),
    };
    // While the boot before still has a live session, the new one is beside it.
    let session = |boot: [u8; 16]| (*space.plane_id.as_bytes(), boot);
    link.live
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(session(before));
    let refused = registering
        .register(&link, &registered, NOW)
        .await
        .expect_err("beside the live session of the boot before");
    assert_eq!(refused.code, codes::iam::REGISTRATION_CLONE, "{refused}");
    // Its session ended: the restart registers under the claim held, the next in the chain.
    link.live
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    let again = registering
        .register(&link, &registered, NOW)
        .await
        .expect("the restart registers again")
        .expect("a registration");
    let held = &coordinator.registrar.registry().expect("read").spaces[&space.plane_id.to_string()];
    assert_eq!(held.digest, again);
    assert_eq!(
        held.boot_id,
        Uuid::from_bytes(host.identity.boot_id()).to_string()
    );
    assert_eq!(
        (held.generation_kind.as_str(), held.generation),
        ("claim", claim)
    );
    let sent = |link: &Link<'_>| {
        let sent = link.sent.lock().unwrap_or_else(PoisonError::into_inner);
        Registration::decode(sent.last().expect("sent")).expect("reads")
    };
    assert_eq!(
        sent(&link)
            .body()
            .previous
            .as_ref()
            .map(ToString::to_string),
        Some(first)
    );

    // A rotation after the restart, a renewed certificate, is the next in the chain, under the
    // same boot and claim.
    let (renewed, key) = host.issue("data-plane", DATA_PLANE);
    let renewed_space = TestSpace {
        identifier: space.identifier.clone(),
        plane_id: space.plane_id,
        credential: SigningCredential::at(
            host.root.join("data-plane.pem"),
            host.root.join("data-plane.key"),
        ),
        key,
    };
    let link = Link {
        space: &renewed_space,
        ..link
    };
    let rotated = registering
        .register(
            &link,
            &Space {
                credential: &renewed,
                ..registered
            },
            NOW,
        )
        .await
        .expect("the rotation registers")
        .expect("a registration");
    assert_eq!(
        sent(&link)
            .body()
            .previous
            .as_ref()
            .map(ToString::to_string),
        Some(again)
    );
    assert_eq!(
        coordinator.registrar.registry().expect("read").spaces[&space.plane_id.to_string()].digest,
        rotated
    );

    // A copy of the volume running beside the restarted Host: another boot under the same claim,
    // the chain continued, beside the live session of the boot held, is a clone.
    link.live
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(session(host.identity.boot_id()));
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
    let (mut copy, signers) = body(
        &host,
        &renewed_space,
        &[&data],
        Generation::Claim(claim),
        Some(permguard_objects::digest::Digest::parse(&rotated).expect("a digest")),
        challenge,
    );
    copy.boot_id = [0xc1; 16];
    let refused = register(
        &coordinator,
        &renewed_space,
        &signed(&host, &renewed_space, copy, &signers),
        &link.live,
        NOW,
    )
    .expect_err("a live clone");
    assert_eq!(refused.code, codes::iam::REGISTRATION_CLONE, "{refused}");
    assert_eq!(
        coordinator.registrar.registry().expect("read").spaces[&space.plane_id.to_string()].digest,
        rotated,
        "the registration held stays the restarted Host's"
    );
    // A clone that brings a key of its own is refused the same way, and a batch that key signs is
    // never verified: no registration of the space holds it (WP-24d3).
    let clone_key = testing::SetKey::of(0xc1, 9);
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
    let (mut copy, signers) = body(
        &host,
        &renewed_space,
        &[&clone_key],
        Generation::Claim(claim),
        Some(permguard_objects::digest::Digest::parse(&rotated).expect("a digest")),
        challenge,
    );
    copy.boot_id = [0xc2; 16];
    let refused = register(
        &coordinator,
        &renewed_space,
        &signed(&host, &renewed_space, copy, &signers),
        &link.live,
        NOW,
    )
    .expect_err("a live clone with a key of its own");
    assert_eq!(refused.code, codes::iam::REGISTRATION_CLONE, "{refused}");
    let refused = coordinator
        .registrar
        .check_key(
            space.plane_id.as_bytes(),
            crate::composition::DATA_ATTEST.as_str(),
            &clone_key.public(),
        )
        .expect_err("a live clone's key verifies nothing");
    assert_eq!(refused.code, codes::common::FORBIDDEN, "{refused}");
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
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let registered = Space {
        registrant: Registrant::Space(space.plane_id),
        identifier: space.identifier.clone(),
        credential: &space.credential,
        keys: vec![&data],
        earlier: Vec::new(),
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
    let challenge = failing.challenge(&asker(), NOW).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
    failing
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
    let challenge = failing.challenge(&asker(), NOW).expect("a challenge");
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
                credential: Some(&space.key),
                stands: None,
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
                permguard_host_core::rings::DATA_ATTEST,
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
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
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
    // A body with no key reads, a space that holds no key set of its own (the Inventory
    // Plane's); one with more than 16, or a key twice, is refused.
    let mut empty = body.clone();
    empty.keys.clear();
    assert_eq!(
        Body::decode(&empty.encode().expect("encodes")).expect("keyless"),
        empty
    );
    let mut many = body.clone();
    many.keys = (1..=17)
        .map(|epoch| {
            let mut key = body.keys[0].clone();
            key.epoch = epoch;
            key
        })
        .collect();
    assert!(Body::decode(&many.encode().expect("encodes")).is_err());
    let mut twice = body;
    twice.keys.push(twice.keys[0].clone());
    assert!(Body::decode(&twice.encode().expect("encodes")).is_err());
    let _ = Uuid::from_bytes([0; 16]).to_string();
    let _ = std::fs::remove_dir_all(root);
}

/// One semantics on both backends: the registrations' stores on a volume keep the contract
/// `postgresql-s3` keeps (`permguard-postgres` `registrations`).
#[test]
fn the_registrations_on_a_volume_keep_their_contract() {
    let root = scratch("suite");
    super::suite::registrations(&|space| Arc::new(VolumeRegistrations::new(&root, space)));
    std::fs::create_dir_all(root.join(permguard_host_core::storage::volume::HOST)).expect("host/");
    super::suite::registered(&|| Arc::new(VolumeRegistered::new(&root)));
    let _ = std::fs::remove_dir_all(root);
}

/// Which spaces register at the Audit Plane, and with which key sets (`req1-iam-community.md`
/// Keys, Audit Plane: every space's trail and the Host's own, not the Audit Plane's own space).
#[test]
fn each_space_registers_the_key_sets_of_its_kind_and_the_audit_and_platform_planes_none() {
    use crate::composition::{
        AUTHORITY_TOKENS, AUTHORITY_TRUST, CONTROL_ATTEST, DATA_ATTEST, HOST_OPERATIONS,
    };
    use permguard_core::identifier::Kind;

    use super::host::key_sets;

    assert_eq!(key_sets(Kind::Host), Some(&[HOST_OPERATIONS][..]));
    assert_eq!(key_sets(Kind::ControlPlane), Some(&[CONTROL_ATTEST][..]));
    assert_eq!(key_sets(Kind::DataPlane), Some(&[DATA_ATTEST][..]));
    assert_eq!(
        key_sets(Kind::AuthorityPlane),
        Some(&[AUTHORITY_TOKENS, AUTHORITY_TRUST][..])
    );
    assert_eq!(
        key_sets(Kind::InventoryPlane),
        Some(&[][..]),
        "registers, keyless"
    );
    for kind in [
        Kind::AuditPlane,
        Kind::PlatformPlane,
        Kind::IdentityPool,
        Kind::TenantPlane,
    ] {
        assert_eq!(key_sets(kind), None, "{kind:?}");
    }
}

/// Revocation, Key of a replica revoked ("Its registration revoked"): a key the Authority Plane
/// revoked that a registration here proved revokes that registration, as a security mutation of
/// the coordinating space; a call proving it is refused, no registration is taken under it again,
/// one under a new key is; a key no registration here proved is `not_found`, and one revoked
/// already `conflict`.
#[test]
fn a_key_revoked_revokes_the_registration_that_proved_it() {
    let root = scratch("key-revoked");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let space = data_space(&host);
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let live = Live::default();
    enroll(&coordinator, &host);
    let make = |space: &TestSpace, previous| {
        let challenge = coordinator
            .registrar
            .challenge(&asker(), NOW)
            .expect("a challenge");
        let (body, signers) = body(
            &host,
            space,
            &[&data],
            Generation::Claim(1),
            previous,
            challenge,
        );
        signed(&host, space, body, &signers)
    };
    let first = make(&space, None);
    let public = first.body().keys[0].public.clone();
    let held = register(&coordinator, &space, &first, &live, NOW)
        .expect("registered")
        .digest;
    let initiator = principal(AUDIT_PLANE);
    let refused = coordinator
        .registrar
        .revoke_key(&initiator, "no-such-key", NOW)
        .expect_err("not proved here");
    assert_eq!(refused.code, codes::common::NOT_FOUND);
    coordinator
        .registrar
        .revoke_key(&initiator, space.key.thumbprint(), NOW)
        .expect("revoked");
    let refused = coordinator
        .registrar
        .revoke_key(&initiator, space.key.thumbprint(), NOW)
        .expect_err("revoked already");
    assert_eq!(refused.code, codes::common::CONFLICT);
    let registry = coordinator.registrar.registry().expect("read");
    assert!(
        registry
            .revoked(&host.identity.host_id(), space.plane_id.as_bytes())
            .expect("read")
    );
    assert_eq!(
        coordinator
            .numbered()
            .last()
            .map(|(change, _, _)| change.as_str()),
        Some(codes::host::KEY_REVOKED),
        "a security mutation of the coordinating space"
    );
    let refused = coordinator
        .registrar
        .check_key(space.plane_id.as_bytes(), "decision.attest", &public)
        .expect_err("a call proving the revoked registration's key");
    assert_eq!(refused.code, codes::common::FORBIDDEN);

    let previous = permguard_objects::digest::Digest::parse(&held).ok();
    let refused = register(
        &coordinator,
        &space,
        &make(&space, previous.clone()),
        &live,
        NOW,
    )
    .expect_err("no registration under a revoked key");
    assert_eq!(refused.code, codes::common::FORBIDDEN);
    let (credential, key) = host.issue("data-plane-renewed", DATA_PLANE);
    let renewed = TestSpace {
        identifier: space.identifier.clone(),
        plane_id: space.plane_id,
        credential,
        key,
    };
    register(
        &coordinator,
        &renewed,
        &make(&renewed, previous),
        &live,
        NOW,
    )
    .expect("a new key registers");
    assert!(
        !coordinator
            .registrar
            .registry()
            .expect("read")
            .revoked(&host.identity.host_id(), space.plane_id.as_bytes())
            .expect("read")
    );
    let _ = std::fs::remove_dir_all(root);
}

/// Security (a caller drawing challenges evicts no other's): one caller holds at most
/// `MAX_CHALLENGES_PER_CALLER`, its own oldest dropped for the next; another caller's outstanding
/// challenge stays, and is used.
#[test]
fn a_caller_holds_at_most_its_share_of_challenges_and_drops_none_of_another() {
    let root = scratch("challenges");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let host_caller = principal(&host.host_identifier().to_string());
    let kept = coordinator
        .registrar
        .challenge(&host_caller, NOW)
        .expect("a challenge");
    let mut drawn = Vec::new();
    for _ in 0..super::registrar::MAX_CHALLENGES_PER_CALLER + 5 {
        drawn.push(
            coordinator
                .registrar
                .challenge(&asker(), NOW)
                .expect("a challenge"),
        );
    }
    let registry = coordinator.registrar.registry().expect("read");
    let held = |challenge: &String| registry.challenges.contains_key(challenge);
    assert_eq!(
        drawn.iter().filter(|challenge| held(challenge)).count(),
        super::registrar::MAX_CHALLENGES_PER_CALLER
    );
    assert!(drawn.iter().rev().take(5).all(held), "its newest kept");
    assert!(held(&kept), "another caller's stays");
    let enrollment = Enrollment::sign(&host.identity, &kept, NOW).expect("signed");
    coordinator
        .registrar
        .enroll(
            Caller {
                principal: &host_caller,
                credential: None,
                stands: None,
            },
            enrollment.bytes(),
            NOW,
        )
        .expect("enrolled on its challenge");
    let _ = std::fs::remove_dir_all(root);
}

/// Revocation (`revocation.max_staleness`; D-WP84-1): a coordinator admits nothing until its first
/// successful read of the Authority Plane's revocations since its start, and is degraded again past
/// `revocation.max_staleness` without one, refusing `unavailable`; each read makes it fresh again.
#[test]
fn sec_008_a_coordinator_admits_nothing_before_its_first_read_or_past_max_staleness() {
    use super::revocations::Freshness;
    let freshness = Freshness::new(Duration::from_secs(300));
    assert!(freshness.degraded(NOW), "nothing read since start");
    assert_eq!(
        freshness.stands(NOW).expect_err("degraded").code,
        codes::common::UNAVAILABLE
    );
    freshness.read(NOW);
    assert!(!freshness.degraded(NOW + 300));
    freshness.stands(NOW + 300).expect("fresh");
    assert!(
        freshness.degraded(NOW + 301),
        "past revocation.max_staleness"
    );
    freshness.read(NOW - 10);
    assert_eq!(freshness.read_at(), Some(NOW), "a read never goes back");
}

/// One SVID per space; Key registration (G-6): a space attested by an X.509-SVID signs its key
/// registration with the SVID and its key, as the Workload API gives them, and the coordinator
/// takes it under the key the call proves.
#[test]
fn a_space_attested_by_an_svid_registers_with_the_svid_and_its_key() {
    let root = scratch("svid");
    let host = TestHost::new(root.join("host"));
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    let (der, key) = host.ca.issue(DATA_PLANE);
    let (chain, private) = (testing::pem(&der).into_bytes(), key.serialize_pem());
    /// The Workload API as the client library reads it, counting its reads.
    struct Workload {
        held: (Vec<u8>, String),
        reads: std::sync::atomic::AtomicUsize,
    }
    impl crate::first_contact::SvidKeys for Workload {
        fn read(
            &self,
            _socket: &str,
            _id: &str,
        ) -> Result<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>), String> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok((
                self.held.0.clone(),
                zeroize::Zeroizing::new(self.held.1.clone().into_bytes()),
            ))
        }
    }
    let workload = Arc::new(Workload {
        held: (chain, private),
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let credential = |plane_id| crate::credential::SpaceCredential {
        space: Some(plane_id),
        identifier: identifier(DATA_PLANE),
        source: crate::credential::Source::Svid {
            socket: "unix:///run/spire/sockets/agent.sock".to_owned(),
            id: "spiffe://localhost/data-plane/billing-dp-01".to_owned(),
        },
    };
    let plane_id = PlaneId::from_bytes([2; 16]);
    let space = TestSpace {
        identifier: identifier(DATA_PLANE),
        plane_id,
        credential: SigningCredential::of(
            &credential(plane_id),
            Some(&crate::first_contact::SvidKeysOf(
                Arc::clone(&workload) as Arc<dyn crate::first_contact::SvidKeys>
            )),
        )
        .expect("an SVID read through the Workload API"),
        key: CredentialKey::of_certificate(&der).expect("its key"),
    };
    assert_eq!(
        space.credential.thumbprint().expect("read"),
        space.key.thumbprint(),
        "the key the SVID holds"
    );
    enroll(&coordinator, &host);
    let data = RingKey(
        Arc::clone(&host.data),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let challenge = coordinator
        .registrar
        .challenge(&asker(), NOW)
        .expect("a challenge");
    let (body, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(1),
        None,
        challenge,
    );
    let registration = signed(&host, &space, body, &signers);
    register(&coordinator, &space, &registration, &Live::default(), NOW)
        .expect("registered under the SVID's key");
    assert!(
        workload.reads.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "read from the Workload API"
    );
    assert!(
        SigningCredential::of(&credential(plane_id), None).is_none(),
        "no reader of the Workload API, no signature"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// SEC-002, SEC-018, SEC-042 (its volume half; `permguard-postgres` `registrations` proves the
/// same on PostgreSQL): a coordinator verifies a member's batches with the keys the member's
/// registrations registered: a key its registration holds, a rotation's key once its
/// registration is acknowledged and the key it replaced; never a key of a revoked registration or
/// Host, nor a stranger's.
#[test]
fn sec_002_sec_018_sec_042_a_members_batches_verify_under_the_keys_its_registrations_registered() {
    let root = scratch("member-keys");
    let coordinator = TestCoordinator::new(root.join("coordinator"));
    testing::member_keys(&coordinator.registrar, &root);
    let _ = std::fs::remove_dir_all(root);
}
