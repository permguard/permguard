// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use permguard_core::encoding::hex;
use std::time::Duration;

use permguard_core::KeyManager as _;

use super::record::{Action, MembershipAnswer, MembershipRequest};
use super::*;
use crate::keys::ring::Policy;
use crate::storage::volume::Volume;
use crate::time::TimeGuard;

/// One Host: a volume, an identity, its rings bound by the identity, its membership store, and
/// the attestations its spaces hold on the volume: its Data Plane's, a client's, and its Control
/// Plane's, a server's, both signed by its own test CA, `ca`.
pub(crate) struct Host {
    root: std::path::PathBuf,
    _volume: Volume,
    pub(crate) identity: Arc<Identity>,
    pub(crate) rings: Vec<Arc<Ring>>,
    pub(crate) store: Arc<Store>,
    /// The test CA's certificate, DER: what a member verifies this Host's Control Plane under.
    pub(crate) ca: Vec<u8>,
    /// The Control Plane space this Host coordinates from.
    control: crate::spaces::Space,
}

/// The Data Plane space the Host `host_id` runs as a member: its own, so two members of a test
/// are two spaces; a copy of the Host's volume runs the same one.
fn data_space_of(host_id: &[u8; 16]) -> crate::spaces::Space {
    crate::spaces::Space::new(
        crate::spaces::PlaneId::from_bytes(*host_id),
        permguard_core::identifier::Identifier::parse(&format!(
            "permguard://localhost/global/local/data-plane/dp-{}",
            hex(&host_id[10..])
        ))
        .expect("an identifier"),
    )
    .expect("a space")
}

/// The Control Plane space the Host `host_id` coordinates from: its own, so two coordinators of a
/// test are two Control Planes.
fn control_space_of(host_id: &[u8; 16]) -> crate::spaces::Space {
    crate::spaces::Space::new(
        crate::spaces::PlaneId::from_bytes([0x25; 16]),
        permguard_core::identifier::Identifier::parse(&format!(
            "permguard://localhost/global/local/control-plane/cp-{}",
            hex(&host_id[10..])
        ))
        .expect("an identifier"),
    )
    .expect("a space")
}

/// Writes the attestations of the Host `host_id` at `root`, its Control Plane `control`'s among
/// them, under a new test CA: answers the CA's DER.
fn attest(root: &std::path::Path, host_id: &[u8; 16], control: &crate::spaces::Space) -> Vec<u8> {
    let ca = crate::x509::testing::Ca::new("acme-ca", None);
    let (data, data_key) = ca.attest(&data_space_of(host_id).identifier().to_string());
    let (control, control_key) =
        ca.attest_server(&control.identifier().to_string(), &["localhost"]);
    for (name, der, key) in [("data", data, data_key), ("control", control, control_key)] {
        std::fs::write(
            root.join(format!("{name}.pem")),
            crate::membership::registration::testing::pem(&der),
        )
        .expect("written");
        std::fs::write(root.join(format!("{name}.key")), key.serialize_pem()).expect("written");
    }
    ca.der()
}

impl Host {
    pub(crate) fn new(tag: &str) -> Self {
        Self::timed(tag, Arc::new(TimeGuard::system(Duration::from_secs(30))))
    }

    /// A Host whose rings run on `time`.
    pub(crate) fn timed(tag: &str, time: Arc<TimeGuard>) -> Self {
        Self::provisioned(tag, time, None)
    }

    /// Another Host serving the Control Plane `of` coordinates from, attested as it: what a
    /// coordinator whose identity was reset is to its members (BUG-0164).
    pub(crate) fn serving_as(tag: &str, of: &Self) -> Self {
        Self::provisioned(
            tag,
            Arc::new(TimeGuard::system(Duration::from_secs(30))),
            Some(of.control_space()),
        )
    }

    fn provisioned(tag: &str, time: Arc<TimeGuard>, control: Option<crate::spaces::Space>) -> Self {
        let root = std::env::temp_dir().join(format!(
            "permguard-host-members-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let volume = Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let provider: Arc<dyn crate::keys::KeyProvider> =
            Arc::new(crate::keys::FileKeyProvider::new(
                identity::directories(&volume).expect("the identity").1,
            ));
        let identity = Arc::new(
            Identity::provision(
                &volume,
                provider,
                Suite::Ed25519Sha256V1,
                permguard_core::time::unix_now(),
                permguard_core::time::unix_now() * 1000,
            )
            .expect("provisioned"),
        );
        let rings = [
            HOST_OPERATIONS,
            crate::keys::ring::testing::CONTROL_ATTEST,
            crate::keys::ring::testing::DATA_ATTEST,
        ]
        .into_iter()
        .map(|id| {
            let ring = Arc::new(
                Ring::open(
                    &volume,
                    id,
                    Suite::Ed25519Sha256V1,
                    Policy {
                        publish_ahead: Duration::from_secs(600),
                        rotate_every: Duration::from_secs(3600),
                        retain: Duration::from_secs(7200),
                    },
                    Arc::clone(&time),
                )
                .expect("the ring opens")
                .with_binder(identity.clone()),
            );
            ring.maintain().expect("the first key");
            ring
        })
        .collect();
        let store = Store::open(&volume, crate::membership::sides::testing::SPACE)
            .expect("the store opens");
        let control = control.unwrap_or_else(|| control_space_of(&identity.host_id()));
        let ca = attest(&root, &identity.host_id(), &control);
        Self {
            root,
            _volume: volume,
            identity,
            rings,
            store,
            ca,
            control,
        }
    }

    /// The attestation of this Host's space `name`, `data` or `control`, as its files hold it, and
    /// the key it proves.
    pub(crate) fn attestation(
        &self,
        name: &str,
    ) -> (
        crate::first_contact::Attesting,
        crate::membership::registration::keys::AttestationKey,
    ) {
        let certificate = self.root.join(format!("{name}.pem"));
        let pem = std::fs::read_to_string(&certificate).expect("the attestation reads");
        let der = crate::x509::pem_certificates(&pem).expect("PEM").remove(0);
        (
            crate::first_contact::Attesting::at(certificate, self.root.join(format!("{name}.key"))),
            crate::membership::registration::keys::AttestationKey::of_certificate(&der)
                .expect("its key"),
        )
    }

    /// The certificate this Host's Control Plane serves with, DER.
    pub(crate) fn server_certificate(&self) -> Vec<u8> {
        self.certificate("control")
    }

    /// The certificate of this Host's space `name`, `data` or `control`, DER.
    pub(crate) fn certificate(&self, name: &str) -> Vec<u8> {
        let pem = std::fs::read_to_string(self.root.join(format!("{name}.pem"))).expect("reads");
        crate::x509::pem_certificates(&pem).expect("PEM").remove(0)
    }

    /// The Control Plane space this Host coordinates from.
    pub(crate) fn control_space(&self) -> crate::spaces::Space {
        self.control.clone()
    }

    /// The Data Plane space this Host runs as a member.
    pub(crate) fn data_space(&self) -> crate::spaces::Space {
        data_space_of(&self.identity.host_id())
    }

    /// This Host's Control Plane space as a membership's coordinator.
    pub(crate) fn coordinator_ref(&self) -> SpaceRef {
        let space = self.control_space();
        SpaceRef {
            identifier: space.identifier().clone(),
            host_id: self.identity.host_id(),
            plane_id: *space.plane_id().as_bytes(),
            epoch: self.identity.epoch(),
            fingerprint: self.identity.first_fingerprint().to_owned(),
        }
    }

    /// This Host's Data Plane space as a session's registration names it.
    pub(crate) fn member(&self) -> crate::session::Member {
        crate::session::Member {
            identifier: self.data_space().identifier().clone(),
            host_id: self.identity.host_id(),
            plane_id: *self.data_space().plane_id().as_bytes(),
            boot_id: self.identity.boot_id(),
        }
    }

    pub(crate) fn volume(&self) -> &Volume {
        &self._volume
    }

    pub(crate) fn coordinator(&self) -> Coordinator<'_> {
        Coordinator {
            identity: &self.identity,
            rings: &self.rings,
        }
    }

    /// A copy of this Host's volume, claimed and opened beside it: the same Host, its rings and
    /// memberships, another boot id (F-31).
    pub(crate) fn copy(&self, tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "permguard-host-members-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        crate::storage::testing::copy_tree(&self.root, &root).expect("the volume is copied");
        let volume = Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("the copy is claimed");
        let provider: Arc<dyn crate::keys::KeyProvider> =
            Arc::new(crate::keys::FileKeyProvider::new(
                identity::directories(&volume).expect("the identity").1,
            ));
        let identity = Arc::new(Identity::open(&volume, provider).expect("the copy opens"));
        let time = Arc::new(TimeGuard::system(Duration::from_secs(30)));
        let rings = [
            HOST_OPERATIONS,
            crate::keys::ring::testing::CONTROL_ATTEST,
            crate::keys::ring::testing::DATA_ATTEST,
        ]
        .into_iter()
        .map(|id| {
            Arc::new(
                Ring::open(
                    &volume,
                    id,
                    Suite::Ed25519Sha256V1,
                    Policy {
                        publish_ahead: Duration::from_secs(600),
                        rotate_every: Duration::from_secs(3600),
                        retain: Duration::from_secs(7200),
                    },
                    Arc::clone(&time),
                )
                .expect("the ring opens")
                .with_binder(identity.clone()),
            )
        })
        .collect();
        let store = Store::open(&volume, crate::membership::sides::testing::SPACE)
            .expect("the store opens");
        // The copy holds the volume's attestations, its CA the original's.
        Self {
            root,
            _volume: volume,
            identity,
            rings,
            store,
            ca: self.ca.clone(),
            control: self.control.clone(),
        }
    }

    pub(crate) fn verified(&self) -> identity::Verified {
        identity::verify_published(
            &self.identity.document(),
            &self.identity.successions(),
            self.identity.first_public_key(),
        )
        .expect("verifies")
    }

    /// The presentation its sessions open with.
    pub(crate) fn presentation(&self) -> Vec<u8> {
        crate::session::record::Presentation {
            document: self.identity.document(),
            successions: self.identity.successions(),
            first_public_key: self.identity.first_public_key().to_vec(),
        }
        .encode()
        .expect("a presentation")
    }

    /// This Host's Data Plane space as a membership's member.
    pub(crate) fn host_ref(&self) -> SpaceRef {
        SpaceRef {
            identifier: self.data_space().identifier().clone(),
            host_id: self.identity.host_id(),
            plane_id: *self.data_space().plane_id().as_bytes(),
            epoch: self.identity.epoch(),
            fingerprint: self.identity.first_fingerprint().to_owned(),
        }
    }

    pub(crate) fn statement(&self, ring: &str) -> RingStatement {
        statement_of(
            self.rings
                .iter()
                .find(|held| held.id() == ring || crate::keys::ring::of_kind(held.id(), ring))
                .expect("the ring"),
        )
        .expect("a statement")
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub(crate) const EXPORTER: [u8; 32] = [0xE1; 32];

thread_local! {
    /// The exporter the loopback's next task connections report instead of [`EXPORTER`]: a test
    /// that needs two connections to differ sets it (WP-4.7).
    pub(crate) static TASK_EXPORTER: std::cell::Cell<Option<[u8; 32]>> =
        const { std::cell::Cell::new(None) };
}

pub(crate) fn decisions(selector: &str) -> Task {
    Task {
        version: 1,
        task_id: "decisions".to_owned(),
        task_type: TaskType::DecisionsShip,
        selector: Selector::parse(selector).expect("a selector"),
        resource_types: vec!["decision".to_owned()],
        required: true,
        limits: record::Limits {
            max_body_bytes: 1 << 20,
            max_concurrency: 4,
            max_rate_per_minute: 600,
            max_batch_records: 1000,
            retention_seconds: 30 * 86_400,
        },
        assurance_requirements: Vec::new(),
    }
}

fn capabilities() -> Capabilities {
    Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator)
}

/// Every contract at version 1, both sides: what a member declares when a test does not care.
pub(crate) fn member_capabilities() -> Vec<crate::membership::record::Capability> {
    TaskType::ALL
        .into_iter()
        .fold(Capabilities::default(), |capabilities, task| {
            capabilities
                .declare(task, Role::Coordinator)
                .declare(task, Role::Member)
        })
        .list()
}

/// An approval that brings nothing for the tasks' controls: what a task requiring none needs.
pub(crate) fn offered_nothing() -> Offered<'static> {
    static NOTHING: std::sync::LazyLock<appraisal::Appraisal> =
        std::sync::LazyLock::new(appraisal::Appraisal::default);
    Offered {
        appraisal: &NOTHING,
        approvals: &[],
        evidence: &[],
        principal: "spiffe://acme/operators/root",
    }
}

/// An invitation from `coordinator` for decisions under `plane/data/*`, and its token.
/// An invitation from `coordinator` that expects `member`, and its token.
pub(crate) fn invite_for(coordinator: &Host, member: &Host) -> (Invitation, [u8; 32]) {
    invite(
        coordinator,
        Some(member.identity.first_fingerprint().to_owned()),
    )
}

fn invite(coordinator: &Host, expected: Option<String>) -> (Invitation, [u8; 32]) {
    coordinator
        .store
        .invite(
            &Applying::for_tests(1),
            NewInvite {
                selector: Selector::parse("plane/data/*").expect("a selector"),
                tasks: vec![decisions("plane/data/*")],
                expires: None,
                expected_fingerprint: expected,
                min_assurance: Some(AssuranceProfile::Production),
                groups: None,
                name: None,
            },
            "operator",
            permguard_core::time::unix_now(),
        )
        .expect("invited")
}

/// The request `member` sends with `token` on a connection whose exporter is `exporter`.
fn request(
    coordinator: &Host,
    member: &Host,
    invitation: &Invitation,
    token: &[u8; 32],
    exporter: &[u8; 32],
) -> EnrollRequest {
    EnrollRequest {
        endpoints: None,
        capabilities: member_capabilities(),
        invite_id: invitation.invite_id,
        token_proof: token_proof(
            token,
            &coordinator.identity.host_id(),
            &member.identity.host_id(),
            exporter,
        ),
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![decisions("plane/data/*")],
        member: member.host_ref(),
        ring_statements: vec![member.statement(DATA_ATTEST)],
        groups: None,
        name: None,
        authority: None,
    }
}

/// Enrolls `member` with `coordinator`: the pending membership on both sides. The member's
/// store records it whatever it holds already, as a build before the `control` rule did: the
/// tests calling this are the coordinator's, which approves what its operators decide
/// (iteration 05, decision C4); the member's rule is tested apart.
fn enroll(coordinator: &Host, member: &Host) -> Pending {
    member.store.join_as_before_the_rule();
    let (invitation, token) = invite(
        coordinator,
        Some(member.identity.first_fingerprint().to_owned()),
    );
    let request = request(coordinator, member, &invitation, &token, &EXPORTER);
    let verified = member.verified();
    let pending = coordinator
        .store
        .check_enroll(
            &coordinator.coordinator(),
            &Enrolling {
                member: &member.member(),
                space: &coordinator.control_space(),
                peer: &verified,
                presentation: &member.presentation(),
                declared_assurance: AssuranceProfile::Production,
                exporter: &EXPORTER,
            },
            &request,
            permguard_core::time::unix_now(),
        )
        .expect("the enrollment checks");
    coordinator
        .store
        .enroll(
            &Applying::for_tests(2),
            &pending,
            permguard_core::time::unix_now(),
        )
        .expect("enrolled");
    member
        .store
        .join(
            &Applying::for_tests(3),
            &Pending {
                coordinator_address: Some("https://coordinator:7443".to_owned()),
                ..pending.clone()
            },
            permguard_core::time::unix_now(),
        )
        .expect("joined");
    pending
}

/// The pending membership `id` of `member` with `coordinator`, granting `tasks`, as a join
/// records it.
pub(crate) fn pending_of(id: u8, coordinator: &Host, member: &Host, tasks: Vec<Task>) -> Pending {
    Pending {
        membership_id: [id; 16],
        invite_id: [id; 16],
        coordinator: coordinator.coordinator_ref(),
        member: member.host_ref(),
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks,
        member_assurance: AssuranceProfile::Production,
        ring_statements: Vec::new(),
        requested_at: permguard_core::time::unix_now(),
        coordinator_address: Some("https://coordinator:7443".to_owned()),
        identity: None,
        capabilities: member_capabilities(),
        name: None,
        groups: None,
        authority: None,
    }
}

/// A task of `task_type` under `selector`, as [`decisions`] makes one.
pub(crate) fn granting(task_type: TaskType, selector: &str) -> Task {
    Task {
        task_id: task_type.as_str().replace('.', "-"),
        task_type,
        ..decisions(selector)
    }
}

/// C3: the live `control` memberships of a member name one coordinator and grant no task twice
/// over overlapping selectors; the two memberships of one relationship and a membership of no
/// kind stay allowed (iteration 05, WP-38.1).
#[test]
fn a_member_records_one_control_coordinator() {
    let coordinator = Host::new("kind-c");
    let other = Host::new("kind-o");
    let member = Host::new("kind-m");
    let joining =
        |id: u8, coordinator: &Host, tasks: Vec<Task>| pending_of(id, coordinator, &member, tasks);
    let join = |pending: Pending| {
        member.store.join(
            &Applying::for_tests(pending.membership_id[0]),
            &pending,
            permguard_core::time::unix_now(),
        )
    };
    let first = joining(0x20, &coordinator, vec![decisions("plane/data/*")]);
    join(first.clone()).expect("the first `control` membership");
    let refused = join(joining(0x21, &other, vec![decisions("plane/data/*")]))
        .expect_err("another coordinator");
    assert!(
        matches!(&refused, MembershipError::MembershipConflict(why)
            if why.contains(&uuid_text(&first.membership_id))
                && why.contains(&coordinator.control_space().identifier().to_string())),
        "{refused}"
    );
    assert_eq!(
        super::service::code_of(&refused),
        permguard_core::codes::host::MEMBERSHIP_CONFLICT
    );
    let refused = join(joining(
        0x22,
        &coordinator,
        vec![decisions(
            "plane/data/tenant/application/profile/native/zone/z1/*",
        )],
    ))
    .expect_err("the same task over an overlapping selector");
    assert!(
        matches!(&refused, MembershipError::MembershipConflict(why) if why.contains("decisions.ship")),
        "{refused}"
    );
    join(joining(
        0x23,
        &coordinator,
        vec![granting(TaskType::PolicyMirror, "plane/control/*")],
    ))
    .expect("the second membership of one relationship");
    join(joining(
        0x24,
        &other,
        vec![granting(TaskType::AuditCheckpoints, "plane/data/*")],
    ))
    .expect("a membership of no kind, with another Host");
    assert!(
        member
            .store
            .control_conflict(
                other.control_space().identifier(),
                &[decisions("plane/data/*")],
            )
            .is_some(),
        "a second control coordinator is a conflict"
    );
}

/// C4: of two joins of two coordinators racing on one member, one is recorded.
#[test]
fn two_control_joins_racing_record_one() {
    let (left, right, member) = (
        Host::new("race-l"),
        Host::new("race-r"),
        Host::new("race-m"),
    );
    let pending = |id: u8, coordinator: &Host| {
        pending_of(id, coordinator, &member, vec![decisions("plane/data/*")])
    };
    let barrier = std::sync::Barrier::new(2);
    let joined: Vec<bool> = std::thread::scope(|scope| {
        [pending(0x31, &left), pending(0x32, &right)]
            .map(|pending| {
                let (member, barrier) = (&member, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    member
                        .store
                        .join(
                            &Applying::for_tests(pending.membership_id[0]),
                            &pending,
                            permguard_core::time::unix_now(),
                        )
                        .is_ok()
                })
            })
            .into_iter()
            .map(|joining| joining.join().expect("joined"))
            .collect()
    });
    assert_eq!(
        joined.iter().filter(|recorded| **recorded).count(),
        1,
        "{joined:?}"
    );
    assert_eq!(member.store.memberships().len(), 1);
}

#[test]
fn a_coordinator_verification_schedule_survives_reopen_replays_and_only_the_proven_member_consumes_it()
 {
    let coordinator = Host::new("verify-schedule-c");
    let member = Host::new("verify-schedule-m");
    let pending = enroll(&coordinator, &member);
    let id = pending.membership_id;
    let scheduled_at = permguard_core::time::unix_now();

    assert_eq!(
        coordinator
            .store
            .schedule_verification(&id, scheduled_at)
            .expect("scheduled"),
        scheduled_at
    );
    assert_eq!(
        coordinator
            .store
            .schedule_verification(&id, scheduled_at + 1)
            .expect("an exact replay is idempotent"),
        scheduled_at
    );
    assert!(
        member
            .store
            .schedule_verification(&id, scheduled_at)
            .is_err(),
        "the member side proves immediately instead of scheduling a coordinator challenge"
    );

    let reopened = Store::open(
        coordinator.volume(),
        crate::membership::sides::testing::SPACE,
    )
    .expect("the store reopens");
    assert_eq!(
        reopened.verification_scheduled(&id).expect("readable"),
        Some(scheduled_at)
    );
    assert!(
        !reopened
            .satisfy_verification(&id, &coordinator.member())
            .expect("a different proven Host changes nothing")
    );
    assert_eq!(
        reopened
            .verification_scheduled(&id)
            .expect("still readable"),
        Some(scheduled_at)
    );
    assert!(
        reopened
            .satisfy_verification(&id, &member.member())
            .expect("the member's proven session consumes the schedule")
    );
    assert_eq!(
        reopened.verification_scheduled(&id).expect("readable"),
        None
    );
}

#[test]
fn verification_recovery_keeps_the_exact_result_after_consumption_and_a_later_schedule() {
    let coordinator = Host::new("verify-recovery-c");
    let member = Host::new("verify-recovery-m");
    let pending = enroll(&coordinator, &member);
    let id = pending.membership_id;
    let first_at = permguard_core::time::unix_now();
    let first_result = "the exact first answer".to_owned();
    let first_revision = coordinator.store.membership(&id).expect("held").revision;
    let mutations = crate::operations::mutation::Mutations::open_offline(
        coordinator.volume(),
        "verification-recovery-test",
    )
    .expect("the mutation engine opens");
    let request_id = "verify-recovery-request".to_owned();
    let begin = crate::operations::mutation::Begin {
        domain: DOMAIN,
        operation: VERIFY,
        action: AUDIT_VERIFIED,
        initiator: crate::operations::journal::Initiator::named(
            "spiffe://acme/operators/root".to_owned(),
        ),
        request: Some(crate::operations::journal::RequestKey {
            request_id,
            digest: "the same request digest".to_owned(),
        }),
        target: Some(uuid_text(&id)),
    };
    let interrupted = mutations.run::<String, String>(begin.clone(), |applying| {
        coordinator
            .store
            .schedule_verification_mutation(applying, &id, first_at)
            .expect("applied before the simulated crash");
        coordinator
            .store
            .record_verification_result(applying, &id, first_revision, &first_result)
            .expect("the exact result is durable before the simulated crash");
        Err(crate::operations::mutation::Failure::Indeterminate(
            "the process crashed after domain apply".to_owned(),
        ))
    });
    assert!(matches!(
        interrupted,
        Err(crate::operations::mutation::MutationError::Indeterminate(_))
    ));
    assert!(
        coordinator
            .store
            .satisfy_verification(&id, &member.member())
            .expect("the first pending marker is consumed")
    );

    let later = Applying::for_tests(42);
    let later_at = first_at + 1;
    coordinator
        .store
        .schedule_verification_mutation(&later, &id, later_at)
        .expect("a later verification is scheduled");
    coordinator
        .store
        .record_verification_result(&later, &id, first_revision, &"the later answer".to_owned())
        .expect("the later exact result is durable");
    assert!(
        coordinator
            .store
            .record_verification_result(
                &later,
                &id,
                first_revision,
                &"a different answer".to_owned(),
            )
            .is_err(),
        "an operation's exact result is immutable"
    );

    let recovered = mutations
        .recover(&Memberships(coordinator.store.as_ref()))
        .expect("the interrupted operation recovers");
    assert_eq!(recovered.reconciled.len(), 1);
    let replayed = mutations
        .run::<String, String>(begin, |_| unreachable!("recovery already applied it"))
        .expect("the recovered request replays");
    let operation_id = match replayed {
        crate::operations::mutation::Outcome::Reconciled {
            operation_id,
            revision,
            target,
        } => {
            assert_eq!(revision, first_revision);
            assert_eq!(target.as_deref(), Some(uuid_text(&id).as_str()));
            operation_id
        }
        other => panic!("the interrupted apply reconciles, not {other:?}"),
    };
    assert_eq!(
        coordinator
            .store
            .verification_result::<String>(&operation_id)
            .expect("the first exact result reads"),
        first_result
    );
    assert_eq!(
        Memberships(coordinator.store.as_ref())
            .observe(&operation_id, Some(&uuid_text(&[0x55; 16])))
            .expect("the domain answers"),
        None,
        "the immutable result belongs only to its original target"
    );
    assert_eq!(
        coordinator
            .store
            .verification_scheduled(&id)
            .expect("the later marker reads"),
        Some(later_at)
    );
}

/// What the member's sync would receive, and accepts.
fn sync(coordinator: &Host, member: &Host, id: &[u8; 16]) -> Status {
    let held = member.store.membership(id).expect("held").epoch();
    let answer = coordinator
        .store
        .answer(
            &coordinator.coordinator(),
            id,
            &member.member(),
            Some(held),
            None,
        )
        .expect("answered");
    let accepted = member
        .store
        .check_sync(
            id,
            &coordinator.verified(),
            &answer,
            permguard_core::time::unix_now(),
        )
        .expect("the manifests verify");
    for (manifest, envelope, digest) in accepted {
        member
            .store
            .accept(
                &Applying::for_tests(9),
                &manifest,
                &envelope,
                &digest,
                permguard_core::time::unix_now(),
            )
            .expect("accepted");
    }
    member.store.membership(id).expect("held").status
}

#[test]
fn the_lifecycle_between_two_hosts() {
    let (c, m) = (Host::new("life-c"), Host::new("life-m"));
    let pending = enroll(&c, &m);
    let id = pending.membership_id;
    assert_eq!(
        c.store.membership(&id).expect("held").status,
        Status::Pending
    );
    assert_eq!(sync(&c, &m, &id), Status::Pending, "nothing to accept yet");

    let (manifest, _, _) = c
        .store
        .check_approve(
            &c.coordinator(),
            &capabilities(),
            &id,
            None,
            None,
            &offered_nothing(),
            Some(1),
            permguard_core::time::unix_now(),
        )
        .expect("approvable");
    c.store
        .approve(
            &Applying::for_tests(4),
            &c.coordinator(),
            &manifest,
            permguard_core::time::unix_now(),
        )
        .expect("approved");
    assert_eq!(sync(&c, &m, &id), Status::Active);

    for (to, op) in [
        (Status::Suspended, 5u8),
        (Status::Active, 6),
        (Status::Active, 7),
        (Status::Revoked, 8),
    ] {
        let next = c
            .store
            .check_successor(
                &c.coordinator(),
                &id,
                to,
                None,
                permguard_core::time::unix_now(),
            )
            .expect("a successor");
        c.store
            .transition(
                &Applying::for_tests(op),
                &c.coordinator(),
                &next,
                permguard_core::time::unix_now(),
            )
            .expect("issued");
        assert_eq!(sync(&c, &m, &id), to);
    }
    let held = c.store.membership(&id).expect("held");
    assert_eq!(held.epoch(), 5, "every manifest revision is a new epoch");
    assert_eq!(m.store.membership(&id).expect("held").epoch(), 5);

    // A membership that ended is still answered to its member: how it ended is its receipt.
    assert_eq!(
        c.store
            .answer(&c.coordinator(), &id, &m.member(), Some(4), None)
            .expect("answered")
            .status,
        Status::Revoked
    );

    // Terminal: nothing leaves `revoked`.
    assert!(matches!(
        c.store.check_successor(
            &c.coordinator(),
            &id,
            Status::Active,
            None,
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::Transition { .. })
    ));

    // The files the blueprint lays out, and a reopened store rebuilt from the journal.
    let members = c.root.join(format!(
        "spaces/{}/members",
        crate::membership::sides::testing::SPACE
    ));
    for file in [FORMAT, JOURNAL, SNAPSHOT] {
        assert!(members.join(file).is_file(), "{file}");
    }
    let dir = members.join(MANIFESTS).join(hex(&id));
    assert!(dir.join(CURRENT).is_file());
    assert_eq!(
        std::fs::read_dir(dir.join(HISTORY))
            .expect("history")
            .count(),
        5
    );
    let reopened =
        Store::open(&c._volume, crate::membership::sides::testing::SPACE).expect("reopens");
    assert_eq!(reopened.membership(&id), c.store.membership(&id));
    let reopened =
        Store::open(&m._volume, crate::membership::sides::testing::SPACE).expect("reopens");
    assert_eq!(reopened.membership(&id), m.store.membership(&id));
}

#[test]
fn a_token_enrolls_once_and_its_proof_binds_the_connection() {
    let (c, m) = (Host::new("token-c"), Host::new("token-m"));
    let (invitation, token) = invite(&c, None);
    let verified = m.verified();
    let check = |request: &EnrollRequest, declared: AssuranceProfile, exporter: &[u8; 32]| {
        c.store.check_enroll(
            &c.coordinator(),
            &Enrolling {
                member: &m.member(),
                space: &c.control_space(),
                peer: &verified,
                presentation: &m.presentation(),
                declared_assurance: declared,
                exporter,
            },
            request,
            permguard_core::time::unix_now(),
        )
    };
    let good = request(&c, &m, &invitation, &token, &EXPORTER);
    // A proof computed for another connection, or with another token, is refused.
    assert!(matches!(
        check(&good, AssuranceProfile::Production, &[0xE2; 32]),
        Err(MembershipError::Enrollment(_))
    ));
    assert!(matches!(
        check(
            &request(&c, &m, &invitation, &[7; 32], &EXPORTER),
            AssuranceProfile::Production,
            &EXPORTER
        ),
        Err(MembershipError::Enrollment(_))
    ));
    // Below the invitation's floor.
    assert!(matches!(
        check(&good, AssuranceProfile::Development, &EXPORTER),
        Err(MembershipError::Enrollment(_))
    ));
    // Asking for more than offered.
    let mut wider = good.clone();
    wider.selector = Selector::parse("plane/control/*").expect("a selector");
    assert!(check(&wider, AssuranceProfile::Production, &EXPORTER).is_err());

    let pending = check(&good, AssuranceProfile::Production, &EXPORTER).expect("checks");
    c.store
        .enroll(
            &Applying::for_tests(2),
            &pending,
            permguard_core::time::unix_now(),
        )
        .expect("enrolled");
    assert!(
        matches!(
            check(&good, AssuranceProfile::Production, &EXPORTER),
            Err(MembershipError::Enrollment(_))
        ),
        "a second use"
    );
    assert_eq!(
        c.store.invitations(permguard_core::time::unix_now())[0].1,
        "consumed"
    );

    // The token never reaches the volume.
    for entry in walk(&c.root) {
        let bytes = crate::storage::testing::read_held(&entry).expect("reads");
        assert!(
            !bytes.windows(token.len()).any(|window| window == token),
            "{} holds the token",
            entry.display()
        );
    }
    assert!(
        c.root
            .join(format!(
                "spaces/{}/members/invites/{}.cbor",
                crate::membership::sides::testing::SPACE,
                hex(&invitation.invite_id)
            ))
            .is_file()
    );
}

fn walk(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("lists").flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

#[test]
fn an_expected_fingerprint_refuses_another_member() {
    let (c, m, other) = (Host::new("fp-c"), Host::new("fp-m"), Host::new("fp-o"));
    let (invitation, token) = invite(&c, Some(m.identity.first_fingerprint().to_owned()));
    let verified = other.verified();
    let refused = c.store.check_enroll(
        &c.coordinator(),
        &Enrolling {
            member: &other.member(),
            space: &c.control_space(),
            peer: &verified,
            presentation: &other.presentation(),
            declared_assurance: AssuranceProfile::Production,
            exporter: &EXPORTER,
        },
        &request(&c, &other, &invitation, &token, &EXPORTER),
        permguard_core::time::unix_now(),
    );
    assert!(matches!(refused, Err(MembershipError::Enrollment(_))));
}

#[test]
fn approval_narrows_and_never_widens() {
    let (c, m) = (Host::new("narrow-c"), Host::new("narrow-m"));
    let id = enroll(&c, &m).membership_id;
    let approve = |narrow: Option<Narrow>, capabilities: &Capabilities| {
        c.store.check_approve(
            &c.coordinator(),
            capabilities,
            &id,
            narrow.as_ref(),
            None,
            &offered_nothing(),
            None,
            permguard_core::time::unix_now(),
        )
    };
    let wider = Narrow {
        selector: Selector::parse("plane/control/*").expect("a selector"),
        tasks: vec![decisions("plane/control/*")],
        groups: None,
        name: None,
    };
    assert!(matches!(
        approve(Some(wider), &capabilities()),
        Err(MembershipError::Widened(_))
    ));
    let mut more = decisions("plane/data/*");
    more.limits.max_concurrency += 1;
    assert!(matches!(
        approve(
            Some(Narrow {
                selector: Selector::parse("plane/data/*").expect("a selector"),
                tasks: vec![more],
                groups: None,
                name: None,
            }),
            &capabilities()
        ),
        Err(MembershipError::Widened(_))
    ));
    let narrower = Narrow {
        selector: Selector::parse("plane/data/tenant/application/profile/native/zone/z1/*")
            .expect("a selector"),
        tasks: vec![decisions(
            "plane/data/tenant/application/profile/native/zone/z1/*",
        )],
        groups: None,
        name: None,
    };
    let (manifest, _, _) = approve(Some(narrower), &capabilities()).expect("narrowed");
    assert_eq!(
        manifest.selector.to_string(),
        "plane/data/tenant/application/profile/native/zone/z1/*"
    );
    assert!(
        manifest
            .ring_pins
            .iter()
            .any(|pin| pin.owner == Role::Member
                && crate::keys::ring::of_kind(&pin.ring, DATA_ATTEST)),
        "the member's data ring is pinned for decisions.ship"
    );
    assert!(matches!(
        approve(None, &Capabilities::default()),
        Err(MembershipError::TaskUnserved(_))
    ));
}

/// WP-4.2: a requirement names a registered control, the coordinator's policy must appraise it,
/// and an approval stands only on the evidence the policy wants; the member accepts the manifest
/// carrying the binding.
#[test]
fn a_task_requiring_a_control_is_approved_only_on_the_evidence_the_policy_wants() {
    let (c, m) = (Host::new("assurance-c"), Host::new("assurance-m"));
    let mut task = decisions("plane/data/*");
    let offer = |task: &Task| NewInvite {
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![task.clone()],
        expires: None,
        expected_fingerprint: None,
        min_assurance: None,
        groups: None,
        name: None,
    };
    task.assurance_requirements = vec!["hsm".to_owned()];
    assert!(matches!(
        c.store.invite(
            &Applying::for_tests(1),
            offer(&task),
            "operator",
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::Invalid(_))
    ));
    task.assurance_requirements = vec![permguard_core::domains::assurance::CUSTODY_HSM.to_owned()];
    let (invitation, token) = c
        .store
        .invite(
            &Applying::for_tests(1),
            offer(&task),
            "operator",
            permguard_core::time::unix_now(),
        )
        .expect("invited");
    let mut asked = request(&c, &m, &invitation, &token, &EXPORTER);
    asked.tasks = vec![task];
    let verified = m.verified();
    let pending = c
        .store
        .check_enroll(
            &c.coordinator(),
            &Enrolling {
                member: &m.member(),
                space: &c.control_space(),
                peer: &verified,
                presentation: &m.presentation(),
                declared_assurance: AssuranceProfile::Regulated,
                exporter: &EXPORTER,
            },
            &asked,
            permguard_core::time::unix_now(),
        )
        .expect("checks");
    c.store
        .enroll(
            &Applying::for_tests(2),
            &pending,
            permguard_core::time::unix_now(),
        )
        .expect("enrolled");
    m.store
        .join(
            &Applying::for_tests(3),
            &Pending {
                coordinator_address: Some("https://coordinator:7443".to_owned()),
                ..pending.clone()
            },
            permguard_core::time::unix_now(),
        )
        .expect("joined");
    let id = pending.membership_id;
    let approve = |offered: &Offered<'_>| {
        c.store.check_approve(
            &c.coordinator(),
            &capabilities(),
            &id,
            None,
            None,
            offered,
            None,
            permguard_core::time::unix_now(),
        )
    };
    // A policy that appraises nothing: unapprovable.
    assert!(matches!(
        approve(&offered_nothing()),
        Err(MembershipError::AssuranceRefused(_))
    ));
    // The test policy wants `custody.hsm` attested: the `regulated` declaration is not enough.
    let appraisal = appraisal::tests::appraisal();
    let with = |evidence: &[appraisal::Evidence]| {
        approve(&Offered {
            appraisal: &appraisal,
            approvals: &[],
            evidence,
            principal: "operator",
        })
    };
    assert!(matches!(
        with(&[]),
        Err(MembershipError::AssuranceRefused(_))
    ));
    // Evidence bound to the pending request's nonce is accepted.
    let state = Digest::compute(&pending.encode().expect("encodes"));
    let nonce = appraisal::nonce(&c.identity.host_id(), &id, &state);
    let evidence = [appraisal::Evidence {
        verifier: appraisal::tests::VERIFIER.to_owned(),
        evidence: appraisal::tests::evidence(
            &nonce,
            &[permguard_core::assurance::Control::CustodyHsm],
        ),
    }];
    let (manifest, _, approvals) = with(&evidence).expect("approvable");
    assert!(approvals.is_empty());
    let binding = manifest.assurance_binding.clone().expect("a binding");
    assert_eq!(binding.task_ids, ["decisions"]);
    c.store
        .approve(
            &Applying::for_tests(4),
            &c.coordinator(),
            &manifest,
            permguard_core::time::unix_now(),
        )
        .expect("approved");
    // The member verifies and keeps the manifest with its binding.
    assert_eq!(sync(&c, &m, &id), Status::Active);
    let held = m.store.membership(&id).expect("held");
    assert_eq!(
        held.manifest.expect("a manifest").0.assurance_binding,
        Some(binding)
    );
}

#[test]
fn same_epoch_other_digest_is_equivocation_and_a_skipped_revision_is_refused() {
    let (c, m) = (Host::new("equiv-c"), Host::new("equiv-m"));
    let id = enroll(&c, &m).membership_id;
    let (manifest, _, _) = c
        .store
        .check_approve(
            &c.coordinator(),
            &capabilities(),
            &id,
            None,
            None,
            &offered_nothing(),
            None,
            permguard_core::time::unix_now(),
        )
        .expect("approvable");
    c.store
        .approve(
            &Applying::for_tests(4),
            &c.coordinator(),
            &manifest,
            permguard_core::time::unix_now(),
        )
        .expect("approved");
    assert_eq!(sync(&c, &m, &id), Status::Active);

    // The coordinator's key signs another epoch-1 manifest: equivocation.
    let operations = c
        .rings
        .iter()
        .find(|ring| ring.id() == HOST_OPERATIONS)
        .expect("the ring");
    let other = Manifest {
        issued_at: manifest.issued_at + 1,
        ..manifest.clone()
    };
    let envelope = sign_manifest(operations, &other).expect("signed");
    let answer = c
        .store
        .answer(&c.coordinator(), &id, &m.member(), Some(0), None)
        .expect("answered");
    let forged = MembershipAnswer {
        manifests: vec![envelope],
        ..answer.clone()
    };
    assert!(matches!(
        m.store.check_sync(
            &id,
            &c.verified(),
            &forged,
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::Equivocation(_))
    ));

    // An epoch-3 manifest when the member holds 1: not the successor.
    let skipped = Manifest {
        epoch: 3,
        previous: Some(Digest::compute(b"elsewhere")),
        ..manifest.clone()
    };
    let skipped = MembershipAnswer {
        manifests: vec![sign_manifest(operations, &skipped).expect("signed")],
        ..answer.clone()
    };
    assert!(matches!(
        m.store.check_sync(
            &id,
            &c.verified(),
            &skipped,
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::NotSuccessor(_))
    ));

    // A manifest signed by a key outside the bound operations set does not verify.
    let data = c
        .rings
        .iter()
        .find(|ring| crate::keys::ring::of_kind(ring.id(), DATA_ATTEST))
        .expect("the ring");
    let foreign = MembershipAnswer {
        manifests: vec![sign_manifest(data, &other).expect("signed")],
        ..answer
    };
    assert!(matches!(
        m.store.check_sync(
            &id,
            &c.verified(),
            &foreign,
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::Unverified(_))
    ));
}

/// BUG-0199: a coordinator restored for disaster recovery from a snapshot older than a revision
/// its member holds re-anchors the chain at its first revision since: the manifest names the
/// restore and leaps past any epoch the member may hold, the member adopts it in place of the
/// exact successor, and the coordinator's later revisions are ordinary successors again.
#[test]
fn a_coordinator_restored_from_an_older_snapshot_re_anchors_the_chain_its_member_adopts() {
    let (c, m) = (Host::new("reanchor-c"), Host::new("reanchor-m"));
    let id = enroll(&c, &m).membership_id;
    let now = permguard_core::time::unix_now();
    let (manifest, _, _) = c
        .store
        .check_approve(
            &c.coordinator(),
            &capabilities(),
            &id,
            None,
            None,
            &offered_nothing(),
            None,
            now,
        )
        .expect("approvable");
    c.store
        .approve(&Applying::for_tests(4), &c.coordinator(), &manifest, now)
        .expect("approved");
    assert_eq!(sync(&c, &m, &id), Status::Active);
    let snapshot = c.copy("reanchor-snapshot");

    // Past the snapshot, the coordinator moves the membership to epoch 2, which the member holds.
    let next = c
        .store
        .check_successor(&c.coordinator(), &id, Status::Suspended, None, now)
        .expect("a successor");
    c.store
        .transition(&Applying::for_tests(5), &c.coordinator(), &next, now)
        .expect("issued");
    assert_eq!(sync(&c, &m, &id), Status::Suspended);
    assert_eq!(m.store.membership(&id).expect("held").epoch(), 2);

    // The coordinator is lost and restored `dr` from the snapshot.
    let marker = crate::restore::Marker {
        mode: crate::restore::Mode::Dr,
        at: now + 1,
        generation: 2,
        previous_boot_id: [0xB0; 16],
        plan_id: [0xA1; 16],
        awaiting: Vec::new(),
        settled: Vec::new(),
    };
    crate::storage::write::replace_view(
        snapshot.volume().host(),
        crate::restore::MARKER,
        crate::storage::format::VIEW,
        &marker.encode().expect("encodes"),
    )
    .expect("marked");
    let restored = snapshot.copy("reanchor-restored");
    let later = now + 5;
    let reanchor = restored
        .store
        .check_successor(&restored.coordinator(), &id, Status::Suspended, None, later)
        .expect("a successor");
    assert_eq!(reanchor.epoch, 1 + REANCHOR_EPOCHS);
    let anchor = reanchor.restore.clone().expect("it names the restore");
    assert_eq!(anchor.plan_id, marker.plan_id);
    restored
        .store
        .transition(
            &Applying::for_tests(6),
            &restored.coordinator(),
            &reanchor,
            later,
        )
        .expect("issued");

    // The member, holding epoch 2 of the chain the snapshot lost, adopts the re-anchor.
    assert_eq!(sync(&restored, &m, &id), Status::Suspended);
    assert_eq!(
        m.store.membership(&id).expect("held").epoch(),
        1 + REANCHOR_EPOCHS
    );

    // The restored coordinator's next revision is an ordinary successor, adopted as one.
    let ordinary = restored
        .store
        .check_successor(
            &restored.coordinator(),
            &id,
            Status::Active,
            None,
            later + 1,
        )
        .expect("a successor");
    assert_eq!(ordinary.epoch, 2 + REANCHOR_EPOCHS);
    assert!(ordinary.restore.is_none());
    // What a mirror verified at epoch 2 learns of it, and what it does not (BUG-0445).
    assert!(reanchored_since(2, 1 + REANCHOR_EPOCHS));
    assert!(!reanchored_since(1 + REANCHOR_EPOCHS, ordinary.epoch));
    assert!(!reanchored_since(1, 2));
    restored
        .store
        .transition(
            &Applying::for_tests(7),
            &restored.coordinator(),
            &ordinary,
            later + 1,
        )
        .expect("issued");
    assert_eq!(sync(&restored, &m, &id), Status::Active);

    // A coordinator's diverged chain without a re-anchor is refused, naming what happened.
    let diverged = Manifest {
        epoch: 5 + REANCHOR_EPOCHS,
        previous: Some(Digest::compute(b"elsewhere")),
        restore: None,
        ..ordinary.clone()
    };
    let error = super::succession(
        Some((2 + REANCHOR_EPOCHS, &Digest::compute(b"held"))),
        &diverged,
        &Digest::compute(b"diverged"),
    )
    .expect_err("not the successor");
    assert!(error.to_string().contains("diverged"), "{error}");
}

#[test]
fn a_tampered_journal_does_not_open() {
    let (c, m) = (Host::new("tamper-c"), Host::new("tamper-m"));
    enroll(&c, &m);
    let journal = c
        .root
        .join(format!(
            "spaces/{}/members",
            crate::membership::sides::testing::SPACE
        ))
        .join(JOURNAL);
    // An earlier entry changed: the next one's chain no longer names it. (The last entry has no
    // successor to name it; its bytes still have to decode as an entry the history allows.)
    let mut bytes = std::fs::read(&journal).expect("reads");
    bytes[40] ^= 1;
    std::fs::write(&journal, bytes).expect("written");
    assert!(Store::open(&c._volume, crate::membership::sides::testing::SPACE).is_err());
}

#[test]
fn a_member_may_be_orphaned_and_a_terminal_membership_may_not() {
    let (c, m) = (Host::new("orphan-c"), Host::new("orphan-m"));
    let id = enroll(&c, &m).membership_id;
    m.store
        .orphan(
            &Applying::for_tests(5),
            &id,
            permguard_core::time::unix_now(),
        )
        .expect("orphaned");
    assert_eq!(
        m.store.membership(&id).expect("held").status,
        Status::Orphaned
    );
    assert!(
        m.store
            .orphan(
                &Applying::for_tests(6),
                &id,
                permguard_core::time::unix_now()
            )
            .is_err()
    );
}

#[test]
fn the_request_actions_read_back() {
    let request = MembershipRequest {
        endpoints: None,
        action: Action::Fetch,
        membership_id: [1; 16],
        held_epoch: None,
        authority: None,
    };
    assert_eq!(
        MembershipRequest::decode(&request.encode().expect("e")).expect("d"),
        request
    );
}

pub(crate) mod protocol {
    //! The whole protocol through real sessions: the member's `Initiator`, the coordinator's
    //! `Responder` serving `Coordinating`, one in-memory connection whose exporter both sides
    //! read.

    use super::*;
    use crate::api::testing::Recording;
    use crate::membership::member::{Connector, Exchange, Exchanged, Join, Member, Target};
    use crate::membership::registration::control::ControlRegistrations;
    use crate::membership::service::Coordinating;
    use crate::operations::journal::Initiator as Who;
    use crate::operations::mutation::Mutations;
    use crate::session::{Context, CoordinatingSpace, Frame, Responder};

    /// A task handler that answers each body with `echo:` before it.
    pub(crate) struct Echo;

    impl crate::membership::task::TaskHandler for Echo {
        fn handle(
            &self,
            _context: &crate::membership::task::TaskContext,
            body: &[u8],
        ) -> Result<Vec<u8>, crate::session::Refusal> {
            // How often it was reached, so a test tells a replay from a second answer (WP-4.4).
            if body == b"count?" {
                static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                return Ok(format!("count={count}").into_bytes());
            }
            // An answer over the task message bound, which the router never sends.
            if body == b"big?" {
                return Ok(vec![0; crate::membership::record::MAX_BODY_BYTES + 1]);
            }
            // What the handler is told: the version and the limits it applies (WP-4.4).
            if body == b"context?" {
                return Ok(format!(
                    "version={} batch={} retention={}",
                    _context.version,
                    _context.limits.max_batch_records,
                    _context.limits.retention_seconds
                )
                .into_bytes());
            }
            // A store the handler cannot reach now (WP-5.4).
            if body == b"unavailable?" {
                return Err(crate::session::Refusal {
                    code: permguard_core::codes::stream::STORE_UNAVAILABLE,
                    reason: "the store cannot answer now".to_owned(),
                });
            }
            Ok([b"echo:".as_slice(), body].concat())
        }

        // A fork, reported through the session's incidents (WP-5.3).
        fn handle_with(
            &self,
            context: &crate::membership::task::TaskContext,
            body: &[u8],
            incidents: &dyn crate::membership::task::Incidents,
        ) -> Result<Vec<u8>, crate::session::Refusal> {
            // Two reports in one message: the second, the membership suspended, does nothing.
            if body == b"fork twice?" {
                for _ in 0..2 {
                    incidents
                        .stream_forked("data/decisions/forked/run", 3)
                        .map_err(|reason| crate::session::Refusal {
                            code: permguard_core::codes::common::UNAVAILABLE,
                            reason,
                        })?;
                }
                return Ok(b"forked".to_vec());
            }
            if body == b"fork?" {
                incidents
                    .stream_forked("data/decisions/forked/run", 3)
                    .map_err(|reason| crate::session::Refusal {
                        code: permguard_core::codes::common::UNAVAILABLE,
                        reason,
                    })?;
                return Ok(b"forked".to_vec());
            }
            self.handle(context, body)
        }
    }

    /// What the protocol harness registers on `role`'s side: `decisions.ship` at versions 1 and
    /// 2 and `events.ship` at 1 (WP-4.4).
    pub(crate) fn harness(role: Role) -> Capabilities {
        [
            (TaskType::DecisionsShip, 1),
            (TaskType::DecisionsShip, 2),
            (TaskType::EventsShip, 1),
            (TaskType::EventsImport, 1),
        ]
        .into_iter()
        .fold(Capabilities::default(), |capabilities, (task, version)| {
            capabilities.register(record::Capability {
                task_type: task,
                version,
                role: record::ContractRole::of(task, role),
            })
        })
    }

    pub(crate) struct Side {
        pub(crate) host: Host,
        pub(crate) mutations: Arc<Mutations>,
        pub(crate) context: Context,
        pub(crate) tasks: Arc<crate::membership::task::Tasks>,
        pub(crate) trail: Arc<Recording>,
        /// What a coordinator's Peer API routes a session to: its Control Plane space, its
        /// registrations, its side of the memberships and its attestation; none on a member's.
        pub(crate) coordinating: Option<CoordinatingSpace>,
    }

    impl Side {
        pub(crate) fn new(tag: &str, service: bool) -> Self {
            Self::of(Host::new(tag), service)
        }

        /// The side of `host`, serving as a coordinator when `service`.
        pub(crate) fn of(host: Host, service: bool) -> Self {
            Self::timed(
                host,
                service,
                Arc::new(TimeGuard::system(Duration::from_secs(30))),
            )
        }

        /// The side of `host` on `time`.
        pub(crate) fn timed(host: Host, service: bool, time: Arc<TimeGuard>) -> Self {
            Self::handling(host, service, time, |_, _| {
                crate::membership::task::TaskHandlers::default()
            })
        }

        /// [`Side::timed`], its coordinator serving the handlers `handlers` builds besides the
        /// harness's echo (WP-4.7).
        pub(crate) fn handling(
            host: Host,
            service: bool,
            time: Arc<TimeGuard>,
            handlers: impl FnOnce(&Host, &Arc<TimeGuard>) -> crate::membership::task::TaskHandlers,
        ) -> Self {
            Self::built(
                host,
                service,
                time,
                handlers,
                Duration::ZERO,
                Arc::new(crate::authz::Authorization::closed()),
                UNREAD_FOR,
            )
        }

        /// A coordinator on `time` whose registrations read a token's standing with
        /// `authorization` and degrade `max_staleness` without a read of the Authority Plane's
        /// revocations: what a test of a revoked, expired or stale token builds.
        pub(crate) fn authorized(
            host: Host,
            time: Arc<TimeGuard>,
            authorization: Arc<crate::authz::Authorization>,
            max_staleness: Duration,
        ) -> Self {
            Self::built(
                host,
                true,
                time,
                |_, _| crate::membership::task::TaskHandlers::default(),
                Duration::ZERO,
                authorization,
                max_staleness,
            )
        }

        /// A coordinator on `time` that waits `clone_grace` on another incarnation's open session
        /// before its clone alarm (BUG-0411).
        pub(crate) fn graced(host: Host, time: Arc<TimeGuard>, clone_grace: Duration) -> Self {
            Self::built(
                host,
                true,
                time,
                |_, _| crate::membership::task::TaskHandlers::default(),
                clone_grace,
                Arc::new(crate::authz::Authorization::closed()),
                UNREAD_FOR,
            )
        }

        fn built(
            host: Host,
            service: bool,
            time: Arc<TimeGuard>,
            handlers: impl FnOnce(&Host, &Arc<TimeGuard>) -> crate::membership::task::TaskHandlers,
            clone_grace: Duration,
            authorization: Arc<crate::authz::Authorization>,
            max_staleness: Duration,
        ) -> Self {
            let trail = Arc::new(Recording::default());
            let mutations = Arc::new(
                Mutations::open(
                    &host._volume,
                    Arc::clone(&trail) as Arc<dyn crate::operations::mutation::Projection>,
                    Arc::clone(&time),
                )
                .expect("the engine opens"),
            );
            let registry = Arc::new(crate::keys::registry::Registry::new(
                Some(Arc::clone(&host.identity)),
                host.rings.clone(),
            ));
            let tasks = Arc::new(crate::membership::task::Tasks {
                appraisal: Arc::new(appraisal::tests::appraisal()),
                handlers: handlers(&host, &time)
                    .register(TaskType::DecisionsShip, 1, Arc::new(Echo))
                    .expect("one handler"),
                clone_grace,
                ..crate::membership::task::Tasks::default()
            });
            let coordinating = service.then(|| {
                let service = Arc::new(Coordinating {
                    space: host.control_space(),
                    store: Arc::clone(&host.store),
                    mutations: Arc::clone(&mutations) as _,
                    identity: Arc::clone(&host.identity),
                    keys: registry,
                    capabilities: capabilities(),
                    time: Arc::clone(&time),
                    tasks: Arc::clone(&tasks),
                }) as Arc<dyn crate::session::Service>;
                let handle = crate::composition::MutationHandle::new(
                    Arc::clone(&mutations),
                    crate::membership::registration::registrar::DOMAIN,
                )
                .numbered_by(crate::spaces::SecurityCounter::new(
                    Arc::clone(&mutations) as Arc<dyn crate::operations::mutation::Engine>,
                    host.control_space().plane_id(),
                ));
                let registrar = crate::membership::registration::registrar::Registrar::open(
                    host.control_space().plane_id(),
                    Arc::new(
                        crate::membership::registration::store::VolumeRegistrations::new(
                            host._volume.root(),
                            host.control_space().plane_id(),
                        ),
                    ),
                    handle,
                )
                .expect("the registrar opens");
                let registrations = Arc::new(ControlRegistrations::new(
                    host.control_space().identifier().clone(),
                    registrar,
                    Arc::clone(&tasks.live)
                        as Arc<dyn crate::membership::registration::registrar::Sessions>,
                    authorization,
                    Arc::clone(&time),
                    max_staleness,
                ));
                // A coordinator takes nothing before its first read of the Authority Plane's
                // revocations: the test's revoked nothing, read at start.
                registrations
                    .learn(
                        &crate::membership::registration::revocations::Revoked::default(),
                        &permguard_core::authz::Principal::identified(
                            crate::authz::testing::ISSUER.to_owned(),
                            host.control_space().identifier().clone(),
                        ),
                    )
                    .expect("the revocations read");
                let slot = Arc::new(crate::composition::RegistrationSlot::default());
                slot.fill(registrations).expect("filled once");
                CoordinatingSpace {
                    identifier: host.control_space().identifier().clone(),
                    registrations: slot,
                    service,
                    attesting: host.attestation("control").0,
                }
            });
            let context = Context {
                time,
                audit: None,
                metrics: permguard_core::Metrics::none(),
            };
            Self {
                host,
                mutations,
                context,
                tasks,
                trail,
                coordinating,
            }
        }

        /// The coordinator's Control Plane space, as its Peer API routes to it.
        pub(crate) fn coordinating(&self) -> &CoordinatingSpace {
            self.coordinating.as_ref().expect("a coordinator's side")
        }

        /// The coordinator's registrations.
        pub(crate) fn registrations(&self) -> Arc<ControlRegistrations> {
            self.coordinating()
                .registrations
                .get()
                .expect("the registrations are open")
        }
    }

    /// How long a test coordinator goes without reading the Authority Plane's revocations before
    /// it degrades, unless the test is about it: longer than any test moves its clocks.
    const UNREAD_FOR: Duration = Duration::from_secs(10 * 365 * 86_400);

    /// How long the harness's tokens stand: past any lease and manifest a test signs, so only a
    /// test about a token's bound meets it.
    const TOKEN_LIFETIME: u64 = 10 * 365 * 86_400;

    /// Enrolls `m`'s Host at `c` and registers its Data Plane space there, as a member does before
    /// any session: once per boot. A copy of a volume beside its original is refused its own
    /// registration while the original's session runs; it keeps the registration its volume's
    /// attestation names, and its lease meets the clone alarm.
    pub(crate) fn registered(m: &Side, c: &Side) {
        let registrations = c.registrations();
        let now = permguard_core::time::unix_now();
        let registry = registrations
            .registrar()
            .registry()
            .expect("the registry reads");
        let held = registry
            .spaces
            .get(&uuid_text(m.host.data_space().plane_id().as_bytes()))
            .cloned();
        if held
            .as_ref()
            .is_some_and(|held| held.boot_id == uuid_text(&m.host.identity.boot_id()))
        {
            return;
        }
        if !registry
            .hosts
            .contains_key(&uuid_text(&m.host.identity.host_id()))
        {
            crate::session::testing::enroll(&registrations, &m.host.identity, now);
        }
        let (attesting, key) = m.host.attestation("data");
        let data = crate::membership::registration::host::RingKey(
            m.host
                .rings
                .iter()
                .find(|ring| ring.id() == crate::keys::ring::testing::DATA_ATTEST)
                .cloned()
                .expect("the data ring"),
            crate::composition::DATA_ATTEST.as_str(),
        );
        let _ = crate::session::testing::register(
            &registrations,
            &m.host.identity,
            &m.host.data_space(),
            &attesting,
            &key,
            &[&data],
            crate::membership::registration::record::Generation::Claim(
                held.as_ref().map_or(0, |held| held.generation + 1),
            ),
            held.as_ref()
                .map(|held| Digest::parse(&held.digest).expect("a digest")),
            now,
        );
    }

    /// The member's connection to the coordinator, in memory; `tamper` builds the request
    /// against another connection's exporter than the one the session runs on, and reports a task
    /// session's connection as another than its lease's.
    pub(crate) struct Loopback<'a> {
        pub(crate) member: &'a Side,
        pub(crate) coordinator: &'a Side,
        pub(crate) tamper: bool,
    }

    /// An open task session in memory: the coordinator's responder, kept with the session, and
    /// the watch it became.
    struct LoopTask {
        responder: Responder,
        watch: Option<Box<dyn crate::session::Watching>>,
    }

    impl crate::membership::member::TaskChannel for LoopTask {
        fn exchange(
            &mut self,
            message: Vec<u8>,
        ) -> permguard_core::BoxFuture<'_, Result<Vec<u8>, crate::session::Refusal>> {
            let result = match self.responder.receive(Frame::Task(message)) {
                Ok(mut frames) => match frames.pop() {
                    Some(Frame::Task(answer)) => Ok(answer),
                    Some(Frame::Refusal { code }) => Err(crate::session::Refusal {
                        code: Box::leak(code.into_boxed_str()),
                        reason: "refused".to_owned(),
                    }),
                    other => panic!("an answer, not {other:?}"),
                },
                Err(refusal) => Err(refusal),
            };
            if let Some(watch) = self.responder.take_watch() {
                self.watch = Some(watch);
            }
            Box::pin(std::future::ready(result))
        }

        /// What the watch yields now: its hints, else a heartbeat, as the transport would send
        /// them without waiting.
        fn receive(
            &mut self,
        ) -> permguard_core::BoxFuture<'_, Result<Vec<u8>, crate::session::Refusal>> {
            let result = match self.watch.as_mut() {
                Some(watch) => match watch.poll() {
                    Ok(Some(frame)) => Ok(frame),
                    Ok(None) => watch.heartbeat(),
                    Err(refusal) => Err(refusal),
                },
                None => Err(crate::session::Refusal {
                    code: permguard_core::codes::common::INVALID_ARGUMENT,
                    reason: "no watch".to_owned(),
                }),
            };
            Box::pin(std::future::ready(result))
        }
    }

    impl Loopback<'_> {
        /// A session of `operation` toward `target` on a connection exporting `exporter`: the
        /// coordinator's responder, its `proved` answer checked as a member checks it, and the
        /// coordinator Host it proved.
        fn opened(
            &self,
            target: &Target,
            operation: crate::session::record::Operation,
            membership_id: Option<String>,
            task: Option<String>,
            exporter: [u8; 32],
        ) -> Result<(Responder, crate::identity::Verified), crate::session::Refusal> {
            registered(self.member, self.coordinator);
            let now = permguard_core::time::unix_now();
            let space = target.space.map_or_else(
                || crate::session::testing::host_identifier(&self.member.host.identity),
                |_| self.member.host.data_space().identifier().clone(),
            );
            let actor = crate::session::testing::space_token(
                &space,
                &target.identifier,
                now + TOKEN_LIFETIME,
            );
            let (_, key) = self.member.host.attestation("data");
            let keys = Arc::new(crate::keys::registry::Registry::new(
                Some(Arc::clone(&self.coordinator.host.identity)),
                self.coordinator.host.rings.clone(),
            ));
            let mut responder = Responder::new(
                self.coordinator.context.clone(),
                self.coordinator.coordinating().clone(),
                keys,
                actor,
                key,
                exporter,
            );
            let (challenge, open) = crate::session::open_frame(
                operation,
                membership_id,
                task,
                AssuranceProfile::Production,
            )?;
            let proved = match responder.receive(open)?.pop() {
                Some(Frame::Proved(proved)) => proved,
                other => panic!("a proved frame, not {other:?}"),
            };
            let peer = crate::session::check_proved(
                &proved,
                &challenge,
                &target.identifier,
                &self.coordinator.host.server_certificate(),
                &crate::session::testing::UnderCa {
                    anchor: self.coordinator.host.ca.clone(),
                    expected: target.identifier.clone(),
                },
                now,
            )?;
            Ok((responder, peer))
        }
    }

    impl Connector for Loopback<'_> {
        fn prove(
            &self,
            target: Target,
        ) -> permguard_core::BoxFuture<
            '_,
            Result<crate::membership::member::ProvedPeer, crate::session::Refusal>,
        > {
            let result = self
                .opened(
                    &target,
                    crate::session::record::Operation::Prove,
                    None,
                    None,
                    EXPORTER,
                )
                .map(|(_, peer)| crate::membership::member::ProvedPeer {
                    identifier: target.identifier.clone(),
                    host_id: peer.host_id,
                    epoch: peer.epoch,
                    fingerprint: peer.fingerprint().to_owned(),
                    first_fingerprint: peer.first_fingerprint().to_owned(),
                });
            Box::pin(std::future::ready(result))
        }

        fn exchange(
            &self,
            target: Target,
            exchange: Exchange,
        ) -> permguard_core::BoxFuture<'_, Result<Exchanged, crate::session::Refusal>> {
            let result = (|| {
                let (mut responder, peer) = self.opened(
                    &target,
                    exchange.operation,
                    exchange.membership_id.as_ref().map(uuid_text),
                    None,
                    EXPORTER,
                )?;
                let bytes =
                    (exchange.build)(&peer, &if self.tamper { [0xE2; 32] } else { EXPORTER })?;
                let answer = match responder.receive(Frame::Task(bytes))?.pop() {
                    Some(Frame::Task(answer)) => answer,
                    Some(Frame::Refusal { code }) => {
                        return Err(crate::session::Refusal {
                            code: Box::leak(code.into_boxed_str()),
                            reason: "refused".to_owned(),
                        });
                    }
                    other => panic!("an answer, not {other:?}"),
                };
                Ok(Exchanged { peer, answer })
            })();
            Box::pin(std::future::ready(result))
        }

        fn open_task(
            &self,
            target: Target,
            open: crate::membership::member::TaskOpen,
        ) -> permguard_core::BoxFuture<
            '_,
            Result<crate::membership::member::TaskOpened, crate::session::Refusal>,
        > {
            let result = (|| {
                let exporter = super::TASK_EXPORTER
                    .with(std::cell::Cell::get)
                    .unwrap_or(EXPORTER);
                let (mut responder, peer) = self.opened(
                    &target,
                    crate::session::record::Operation::Task,
                    Some(uuid_text(&open.membership_id)),
                    Some(open.task_id.clone()),
                    exporter,
                )?;
                let request = (open.build)(&peer, &exporter)?;
                let answer = match responder.receive(Frame::Task(request))?.pop() {
                    Some(Frame::Task(answer)) => answer,
                    other => panic!("a lease answer, not {other:?}"),
                };
                Ok(crate::membership::member::TaskOpened {
                    peer,
                    // `tamper` reports another connection than the one the lease was bound to.
                    exporter: if self.tamper { [0xE2; 32] } else { exporter },
                    answer,
                    channel: Box::new(LoopTask {
                        responder,
                        watch: None,
                    }),
                })
            })();
            Box::pin(std::future::ready(result))
        }
    }

    pub(crate) fn member<'a>(side: &'a Side, connector: &'a dyn Connector) -> Member<'a> {
        Member {
            space: Box::leak(Box::new(side.host.data_space())),
            store: &side.host.store,
            mutations: side.mutations.as_ref(),
            identity: &side.host.identity,
            rings: &side.host.rings,
            capabilities: Box::leak(Box::new(harness(Role::Member))),
            connector,
            declared_assurance: AssuranceProfile::Production,
            time: &side.context.time,
            streams: None,
            shipping: None,
        }
    }

    /// A membership of `m` with `c`, joined over the loopback, approved with `lease_policy` and
    /// synced: active on both sides.
    pub(crate) async fn active(c: &Side, m: &Side, lease_policy: Option<LeasePolicy>) -> [u8; 16] {
        let (invitation, token) = invite(
            &c.host,
            Some(m.host.identity.first_fingerprint().to_owned()),
        );
        let loopback = Loopback {
            member: m,
            coordinator: c,
            tamper: false,
        };
        let member = member(m, &loopback);
        let who = || Who::named("spiffe://acme/operators/member".to_owned());
        let id = member
            .join(who(), join_of(c, &invitation, &token))
            .await
            .expect("joined")
            .request
            .membership_id;
        let (manifest, _, _) = c
            .host
            .store
            .check_approve(
                &c.host.coordinator(),
                &capabilities(),
                &id,
                None,
                lease_policy,
                &offered_nothing(),
                None,
                permguard_core::time::unix_now(),
            )
            .expect("approvable");
        c.host
            .store
            .approve(
                &Applying::for_tests(41),
                &c.host.coordinator(),
                &manifest,
                permguard_core::time::unix_now(),
            )
            .expect("approved");
        member.sync(who(), &id).await.expect("synced");
        id
    }

    /// [`active`], its task requiring `controls`, approved on an attestation of them by the test
    /// verifier against the pending request's nonce (WP-4.2).
    pub(crate) async fn active_requiring(
        c: &Side,
        m: &Side,
        controls: &[permguard_core::assurance::Control],
    ) -> [u8; 16] {
        let mut task = decisions("plane/data/*");
        task.assurance_requirements = controls.iter().map(|c| c.name().to_owned()).collect();
        active_with(c, m, task, controls, &[]).await
    }

    /// A membership of `m` with `c` granting `task`, approved on an attestation of `attested`
    /// against the pending request's nonce and on the operator's `approvals`.
    pub(crate) async fn active_with(
        c: &Side,
        m: &Side,
        task: Task,
        attested: &[permguard_core::assurance::Control],
        approvals: &[appraisal::Approval],
    ) -> [u8; 16] {
        let controls = attested;
        let (invitation, token) = c
            .host
            .store
            .invite(
                &Applying::for_tests(1),
                NewInvite {
                    selector: Selector::parse("plane/data/*").expect("a selector"),
                    tasks: vec![task.clone()],
                    expires: None,
                    expected_fingerprint: Some(m.host.identity.first_fingerprint().to_owned()),
                    min_assurance: None,
                    groups: None,
                    name: None,
                },
                "operator",
                permguard_core::time::unix_now(),
            )
            .expect("invited");
        let loopback = Loopback {
            member: m,
            coordinator: c,
            tamper: false,
        };
        let member = member(m, &loopback);
        let who = || Who::named("spiffe://acme/operators/member".to_owned());
        let id = member
            .join(
                who(),
                Join {
                    tasks: vec![task],
                    ..join_of(c, &invitation, &token)
                },
            )
            .await
            .expect("joined")
            .request
            .membership_id;
        let pending = c.host.store.membership(&id).expect("held").request;
        let nonce = appraisal::nonce(
            &c.host.identity.host_id(),
            &id,
            &Digest::compute(&pending.encode().expect("encodes")),
        );
        let evidence: Vec<appraisal::Evidence> = if controls.is_empty() {
            Vec::new()
        } else {
            vec![appraisal::Evidence {
                verifier: appraisal::tests::VERIFIER.to_owned(),
                evidence: appraisal::tests::evidence(&nonce, controls),
            }]
        };
        let (manifest, _, _) = c
            .host
            .store
            .check_approve(
                &c.host.coordinator(),
                &harness(Role::Coordinator),
                &id,
                None,
                None,
                &Offered {
                    appraisal: &c.tasks.appraisal,
                    approvals,
                    evidence: &evidence,
                    principal: "operator",
                },
                None,
                permguard_core::time::unix_now(),
            )
            .expect("approvable");
        c.host
            .store
            .approve(
                &Applying::for_tests(43),
                &c.host.coordinator(),
                &manifest,
                permguard_core::time::unix_now(),
            )
            .expect("approved");
        member.sync(who(), &id).await.expect("synced");
        id
    }

    /// Moves `id` to `to` on the coordinator: a successor, a new epoch.
    pub(crate) fn move_to(c: &Side, id: &[u8; 16], to: Status, operation: u8) {
        let manifest = c
            .host
            .store
            .check_successor(
                &c.host.coordinator(),
                id,
                to,
                None,
                permguard_core::time::unix_now(),
            )
            .expect("a successor");
        c.host
            .store
            .transition(
                &Applying::for_tests(operation),
                &c.host.coordinator(),
                &manifest,
                permguard_core::time::unix_now(),
            )
            .expect("issued");
    }

    pub(crate) fn join_of(c: &Side, invitation: &Invitation, token: &[u8; 32]) -> Join {
        Join {
            coordinator: Target {
                address: "https://coordinator:7443".to_owned(),
                identifier: c.coordinating().identifier.clone(),
                // The joining member names its own space.
                space: None,
                coordinator: None,
            },
            invite_id: invitation.invite_id,
            token: token.to_vec(),
            selector: Selector::parse("plane/data/*").expect("a selector"),
            tasks: vec![decisions("plane/data/*")],
            groups: None,
            name: None,
            authority: c.host.store.authority(),
        }
    }

    /// Makes `side` trust the Authority Plane of `issuer` and `audience`, as its runtime holds it.
    fn trusting(side: &Side, issuer: Option<&str>, audience: &str) {
        side.host
            .store
            .hold_authority(Arc::new(crate::authz::AuthorityTrust::in_memory(
                issuer, audience,
            )));
    }

    /// C7: a member trusting another Authority Plane than the coordinator its invitation names
    /// refuses the join before it sends anything (iteration 05, WP-38.3).
    #[tokio::test]
    async fn a_member_refuses_a_coordinator_trusting_another_authority_plane() {
        let (c, m) = (
            Side::new("pair-join-c", true),
            Side::new("pair-join-m", false),
        );
        trusting(&c, Some("https://authority.acme/"), "permguard");
        trusting(&m, Some("https://authority.other"), "permguard");
        let (invitation, token) = invite(
            &c.host,
            Some(m.host.identity.first_fingerprint().to_owned()),
        );
        let loopback = Loopback {
            member: &m,
            coordinator: &c,
            tamper: false,
        };
        let refused = member(&m, &loopback)
            .join(
                Who::named("spiffe://acme/operators/member".to_owned()),
                join_of(&c, &invitation, &token),
            )
            .await
            .expect_err("another Authority Plane");
        assert!(
            matches!(&refused, MembershipError::AuthorityMismatch(why)
                if why.contains("https://authority.acme (audience permguard)")
                    && why.contains("https://authority.other (audience permguard)")),
            "{refused}"
        );
        assert!(
            c.host.store.memberships().is_empty(),
            "the coordinator received no enrollment"
        );
        assert!(
            m.host.store.memberships().is_empty(),
            "the member holds nothing"
        );

        // The same issuer, its trailing slash aside, and another audience: still another.
        trusting(&m, Some("https://authority.acme"), "other");
        let refused = member(&m, &loopback)
            .join(
                Who::named("spiffe://acme/operators/member".to_owned()),
                join_of(&c, &invitation, &token),
            )
            .await
            .expect_err("another audience");
        assert!(
            matches!(&refused, MembershipError::AuthorityMismatch(_)),
            "{refused}"
        );
    }

    /// C7: the coordinator compares the pair the enrollment shows, whatever the handoff said: a
    /// member whose handoff named a pair the coordinator no longer trusts is refused there, and
    /// nothing is held (iteration 05, WP-38.3).
    #[tokio::test]
    async fn a_coordinator_refuses_an_enrollment_showing_another_authority_plane() {
        let (c, m) = (
            Side::new("pair-enroll-c", true),
            Side::new("pair-enroll-m", false),
        );
        trusting(&c, Some("https://authority.other"), "permguard");
        trusting(&m, Some("https://authority.acme"), "permguard");
        let (invitation, token) = invite(
            &c.host,
            Some(m.host.identity.first_fingerprint().to_owned()),
        );
        let loopback = Loopback {
            member: &m,
            coordinator: &c,
            tamper: false,
        };
        let refused = member(&m, &loopback)
            .join(
                Who::named("spiffe://acme/operators/member".to_owned()),
                Join {
                    // A handoff written before the coordinator's configuration changed.
                    authority: m.host.store.authority(),
                    ..join_of(&c, &invitation, &token)
                },
            )
            .await
            .expect_err("refused at enrollment");
        assert!(
            refused
                .to_string()
                .contains(permguard_core::codes::host::AUTHORITY_MISMATCH),
            "{refused}"
        );
        assert!(c.host.store.memberships().is_empty(), "nothing is pending");

        // A member that shows no pair, as an older one, is not refused for it.
        let (invitation, token) = invite(
            &c.host,
            Some(m.host.identity.first_fingerprint().to_owned()),
        );
        member(&m, &loopback)
            .join(
                Who::named("spiffe://acme/operators/member".to_owned()),
                Join {
                    authority: None,
                    ..join_of(&c, &invitation, &token)
                },
            )
            .await
            .expect("an older member joins");
    }

    /// C7: the approval compares the member's pair with the one the coordinator trusts then: a
    /// coordinator reconfigured while the membership was pending refuses it, and approves it once
    /// the two agree again (iteration 05, WP-38.3).
    #[tokio::test]
    async fn an_approval_refuses_a_member_whose_authority_plane_is_no_longer_the_coordinators() {
        let (c, m) = (
            Side::new("pair-approve-c", true),
            Side::new("pair-approve-m", false),
        );
        trusting(&c, Some("https://authority.acme"), "permguard");
        trusting(&m, Some("https://authority.acme"), "permguard");
        let (invitation, token) = invite(
            &c.host,
            Some(m.host.identity.first_fingerprint().to_owned()),
        );
        let loopback = Loopback {
            member: &m,
            coordinator: &c,
            tamper: false,
        };
        let id = member(&m, &loopback)
            .join(
                Who::named("spiffe://acme/operators/member".to_owned()),
                join_of(&c, &invitation, &token),
            )
            .await
            .expect("joined")
            .request
            .membership_id;
        assert_eq!(
            c.host
                .store
                .membership(&id)
                .expect("pending")
                .request
                .authority,
            m.host.store.authority(),
            "the coordinator holds the member's pair"
        );
        assert_eq!(
            m.host
                .store
                .membership(&id)
                .expect("pending")
                .request
                .authority,
            c.host.store.authority(),
            "the member holds the coordinator's pair"
        );
        let approvable = |c: &Side| {
            c.host.store.check_approve(
                &c.host.coordinator(),
                &harness(Role::Coordinator),
                &id,
                None,
                None,
                &offered_nothing(),
                None,
                permguard_core::time::unix_now(),
            )
        };

        trusting(&c, None, "permguard");
        let refused = approvable(&c).expect_err("another Authority Plane");
        assert!(
            matches!(&refused, MembershipError::AuthorityMismatch(why)
                if why.contains("no Authority Plane (audience permguard)")),
            "{refused}"
        );

        trusting(&c, Some("https://authority.acme"), "permguard");
        approvable(&c).expect("approvable once the two agree");
    }

    /// C7: a pass compares the two pairs again; a difference is held on both Hosts, by
    /// membership, stops no task, and is cleared by the pass that finds them equal (iteration
    /// 05, WP-38.3).
    #[tokio::test]
    async fn a_drift_of_the_authority_plane_is_reported_on_both_hosts_and_stops_nothing() {
        let (c, m) = (
            Side::new("pair-drift-c", true),
            Side::new("pair-drift-m", false),
        );
        trusting(&c, Some("https://authority.acme"), "permguard");
        trusting(&m, Some("https://authority.acme"), "permguard");
        let id = active_with(&c, &m, decisions("plane/data/*"), &[], &[]).await;
        assert!(c.host.store.authority_drift().is_empty());
        assert!(m.host.store.authority_drift().is_empty());

        let loopback = Loopback {
            member: &m,
            coordinator: &c,
            tamper: false,
        };
        let who = || Who::named("spiffe://acme/operators/member".to_owned());
        trusting(&m, Some("https://authority.other"), "permguard");
        let held = member(&m, &loopback)
            .sync(who(), &id)
            .await
            .expect("a drift stops no sync");
        assert_eq!(held.status, Status::Active);
        for (side, theirs) in [
            (&c, "https://authority.other"),
            (&m, "https://authority.acme"),
        ] {
            let drift = side.host.store.authority_drift();
            assert_eq!(drift.keys().collect::<Vec<_>>(), vec![&id]);
            assert!(drift[&id].contains(theirs), "{}", drift[&id]);
        }

        trusting(&m, Some("https://authority.acme"), "permguard");
        member(&m, &loopback)
            .sync(who(), &id)
            .await
            .expect("synced");
        assert!(c.host.store.authority_drift().is_empty(), "cleared");
        assert!(m.host.store.authority_drift().is_empty(), "cleared");
    }

    /// C7 and I5: a membership of no kind is not compared, though its invitation names the pair:
    /// an auditor may live in another cluster (iteration 05, WP-38.3).
    #[tokio::test]
    async fn a_membership_of_no_kind_joins_a_host_trusting_another_authority_plane() {
        let (c, m) = (
            Side::new("pair-audit-c", true),
            Side::new("pair-audit-m", false),
        );
        trusting(&c, Some("https://authority.auditor"), "audit");
        trusting(&m, Some("https://authority.acme"), "permguard");
        let audit = granting(TaskType::AuditCheckpoints, "plane/data/*");
        let (invitation, token) = c
            .host
            .store
            .invite(
                &Applying::for_tests(1),
                NewInvite {
                    selector: Selector::parse("plane/data/*").expect("a selector"),
                    tasks: vec![audit.clone()],
                    expires: None,
                    expected_fingerprint: Some(m.host.identity.first_fingerprint().to_owned()),
                    min_assurance: None,
                    groups: None,
                    name: None,
                },
                "operator",
                permguard_core::time::unix_now(),
            )
            .expect("invited");
        let loopback = Loopback {
            member: &m,
            coordinator: &c,
            tamper: false,
        };
        let capabilities = harness(Role::Member).declare(TaskType::AuditCheckpoints, Role::Member);
        let id = Member {
            capabilities: &capabilities,
            ..member(&m, &loopback)
        }
        .join(
            Who::named("spiffe://acme/operators/member".to_owned()),
            Join {
                tasks: vec![audit],
                ..join_of(&c, &invitation, &token)
            },
        )
        .await
        .expect("not compared")
        .request
        .membership_id;
        let other = record::Authority::new(Some("https://authority.other"), "permguard");
        c.host.store.note_authority(&id, Some(&other));
        m.host.store.note_authority(&id, Some(&other));
        assert!(c.host.store.authority_drift().is_empty());
        assert!(m.host.store.authority_drift().is_empty());
    }

    /// C8: a member reports where it is reached at its enrollment and at every fetch, and its
    /// coordinator keeps the last report; a coordinator that named no pair, an older one, is sent
    /// none (iteration 05, WP-38.4).
    #[tokio::test]
    async fn a_member_reports_where_it_is_reached_at_enrollment_and_every_fetch() {
        let (c, m) = (Side::new("reach-c", true), Side::new("reach-m", false));
        trusting(&c, Some("https://authority.acme"), "permguard");
        trusting(&m, Some("https://authority.acme"), "permguard");
        let first = record::Endpoints::dialable(
            Some("https://member.acme.example:5444".to_owned()),
            Some("http://member.acme.example:5443".to_owned()),
        );
        m.host.store.hold_endpoints(first.clone());
        let (invitation, token) = invite(
            &c.host,
            Some(m.host.identity.first_fingerprint().to_owned()),
        );
        let loopback = Loopback {
            member: &m,
            coordinator: &c,
            tamper: false,
        };
        let who = || Who::named("spiffe://acme/operators/member".to_owned());
        let id = member(&m, &loopback)
            .join(who(), join_of(&c, &invitation, &token))
            .await
            .expect("joined")
            .request
            .membership_id;
        assert_eq!(
            c.host
                .store
                .reported_endpoints(&id)
                .map(|(endpoints, _)| endpoints),
            Some(first),
            "reported at the enrollment"
        );

        let moved =
            record::Endpoints::dialable(Some("https://member.acme.example:6444".to_owned()), None);
        m.host.store.hold_endpoints(moved.clone());
        member(&m, &loopback)
            .sync(who(), &id)
            .await
            .expect("synced");
        assert_eq!(
            c.host
                .store
                .reported_endpoints(&id)
                .map(|(endpoints, _)| endpoints),
            Some(moved),
            "the last report kept"
        );

        // A coordinator that named no pair reads no label of iteration 05: nothing is sent.
        let (older, m2) = (Side::new("reach-older", true), Side::new("reach-m2", false));
        m2.host.store.hold_endpoints(record::Endpoints::dialable(
            Some("https://m2.acme.example:5444".to_owned()),
            None,
        ));
        let (invitation, token) = invite(
            &older.host,
            Some(m2.host.identity.first_fingerprint().to_owned()),
        );
        let loopback = Loopback {
            member: &m2,
            coordinator: &older,
            tamper: false,
        };
        let id = member(&m2, &loopback)
            .join(who(), join_of(&older, &invitation, &token))
            .await
            .expect("joined")
            .request
            .membership_id;
        member(&m2, &loopback)
            .sync(who(), &id)
            .await
            .expect("synced");
        assert_eq!(older.host.store.reported_endpoints(&id), None);
    }

    /// C3 and C4: a member holding a `control` membership sends a second coordinator nothing:
    /// the join is refused before the enrollment, and that coordinator holds no membership
    /// (iteration 05, WP-38.1).
    #[tokio::test]
    async fn a_second_control_coordinator_receives_no_enrollment() {
        let (c, other, m) = (
            Side::new("second-c", true),
            Side::new("second-o", true),
            Side::new("second-m", false),
        );
        let first = active_with(&c, &m, decisions("plane/data/*"), &[], &[]).await;
        let (invitation, token) = invite(
            &other.host,
            Some(m.host.identity.first_fingerprint().to_owned()),
        );
        let loopback = Loopback {
            member: &m,
            coordinator: &other,
            tamper: false,
        };
        let refused = member(&m, &loopback)
            .join(
                Who::named("spiffe://acme/operators/member".to_owned()),
                join_of(&other, &invitation, &token),
            )
            .await
            .expect_err("a second coordinator");
        assert!(
            matches!(&refused, MembershipError::MembershipConflict(why)
                if why.contains(&uuid_text(&first))),
            "{refused}"
        );
        assert!(
            other.host.store.memberships().is_empty(),
            "the second coordinator received no enrollment"
        );
    }

    /// C5: a Host that runs a Control Plane is its own `control` coordinator and joins no
    /// other; nothing is sent (iteration 05, WP-38.1).
    #[tokio::test]
    async fn a_host_running_a_control_plane_joins_no_remote_coordinator() {
        let (c, m) = (
            Side::new("all-in-one-c", true),
            Side::new("all-in-one-m", false),
        );
        let (invitation, token) = invite(
            &c.host,
            Some(m.host.identity.first_fingerprint().to_owned()),
        );
        let loopback = Loopback {
            member: &m,
            coordinator: &c,
            tamper: false,
        };
        let capabilities = harness(Role::Member).declare(TaskType::PolicyMirror, Role::Coordinator);
        let refused = Member {
            capabilities: &capabilities,
            ..member(&m, &loopback)
        }
        .join(
            Who::named("spiffe://acme/operators/member".to_owned()),
            join_of(&c, &invitation, &token),
        )
        .await
        .expect_err("a remote coordinator");
        assert!(
            matches!(&refused, MembershipError::MembershipConflict(why)
                if why.contains("runs a Control Plane")),
            "{refused}"
        );
        assert!(c.host.store.memberships().is_empty());
    }

    #[tokio::test]
    async fn a_member_joins_syncs_and_revokes_through_proven_sessions() {
        let (c, m) = (Side::new("proto-c", true), Side::new("proto-m", false));
        let (invitation, token) = invite(
            &c.host,
            Some(m.host.identity.first_fingerprint().to_owned()),
        );
        let loopback = Loopback {
            member: &m,
            coordinator: &c,
            tamper: false,
        };
        let member = member(&m, &loopback);
        let who = || Who::named("spiffe://acme/operators/member".to_owned());
        let held = member
            .join(who(), join_of(&c, &invitation, &token))
            .await
            .expect("joined");
        let id = held.request.membership_id;
        assert_eq!(held.status, Status::Pending);
        assert_eq!(
            c.host.store.membership(&id).expect("enrolled").status,
            Status::Pending
        );
        // A join retried after it was recorded answers the membership, not a spent token.
        let again = member
            .join(who(), join_of(&c, &invitation, &token))
            .await
            .expect("the retry answers");
        assert_eq!(again.request.membership_id, id);
        assert_eq!(c.host.store.memberships().len(), 1);
        // Both sides name the same parties: the coordinator's Control Plane space on the Host
        // the session proved, the member's space its registration names.
        let (held_c, held_m) = (
            c.host.store.membership(&id).expect("held").request,
            m.host.store.membership(&id).expect("held").request,
        );
        assert_eq!(held_c.coordinator, held_m.coordinator);
        assert_eq!(held_c.member, held_m.member);
        assert_eq!(
            held_m.coordinator.identifier,
            *c.host.control_space().identifier()
        );
        assert_eq!(held_m.coordinator.host_id, c.host.identity.host_id());
        assert!(held_c.member.is(&m.host.member()));

        let (manifest, _, _) = c
            .host
            .store
            .check_approve(
                &c.host.coordinator(),
                &capabilities(),
                &id,
                None,
                None,
                &offered_nothing(),
                None,
                permguard_core::time::unix_now(),
            )
            .expect("approvable");
        c.host
            .store
            .approve(
                &Applying::for_tests(40),
                &c.host.coordinator(),
                &manifest,
                permguard_core::time::unix_now(),
            )
            .expect("approved");
        assert_eq!(
            member.sync(who(), &id).await.expect("synced").status,
            Status::Active
        );
        let fenced = c
            .host
            .store
            .check_successor(
                &c.host.coordinator(),
                &id,
                Status::Active,
                None,
                permguard_core::time::unix_now(),
            )
            .expect("a fence");
        c.host
            .store
            .transition(
                &Applying::for_tests(41),
                &c.host.coordinator(),
                &fenced,
                permguard_core::time::unix_now(),
            )
            .expect("fenced");
        let synced = member.sync(who(), &id).await.expect("synced");
        assert_eq!((synced.status, synced.epoch()), (Status::Active, 2));
        // A second sync is a retry: nothing new.
        assert_eq!(member.sync(who(), &id).await.expect("again").epoch(), 2);

        // BUG-0152: the periodic pass adopts what the coordinator decided, with no operator
        // action on the member: a suspension, then a resumption, each within one pass.
        assert_eq!(member.sync_due(who()).await, 0, "nothing moved yet");
        for (applying, to, epoch) in [(42, Status::Suspended, 3), (43, Status::Active, 4)] {
            let next = c
                .host
                .store
                .check_successor(
                    &c.host.coordinator(),
                    &id,
                    to,
                    None,
                    permguard_core::time::unix_now(),
                )
                .expect("a successor");
            c.host
                .store
                .transition(
                    &Applying::for_tests(applying),
                    &c.host.coordinator(),
                    &next,
                    permguard_core::time::unix_now(),
                )
                .expect("moved");
            assert_eq!(member.sync_due(who()).await, 1, "adopted in one pass");
            let held = m.host.store.membership(&id).expect("held");
            assert_eq!((held.status, held.epoch()), (to, epoch));
            assert_eq!(
                member.sync_due(who()).await,
                0,
                "a second pass moves nothing"
            );
        }

        let revoked = member
            .revoke(who(), &id)
            .await
            .expect("revoked at the coordinator");
        assert_eq!(revoked.status, Status::Revoked);
        assert_eq!(
            c.host.store.membership(&id).expect("held").status,
            Status::Revoked
        );
        // A join retried now answers the membership held, revoked: the spent token goes nowhere.
        let retried = member
            .join(who(), join_of(&c, &invitation, &token))
            .await
            .expect("answered locally");
        assert_eq!(retried.status, Status::Revoked);
        assert_eq!(c.host.store.memberships().len(), 1);
    }

    #[tokio::test]
    /// An enrollment's token proof binds the connection it is made on, its exporter: one made for
    /// another connection, what a relay presents, is refused, and nothing is consumed.
    async fn a_token_proof_made_for_another_connection_is_refused() {
        let (c, m) = (
            Side::new("proto-tamper-c", true),
            Side::new("proto-tamper-m", false),
        );
        let (invitation, token) = invite(&c.host, None);
        let loopback = Loopback {
            member: &m,
            coordinator: &c,
            tamper: true,
        };
        let refused = member(&m, &loopback)
            .join(
                Who::named("operator".to_owned()),
                join_of(&c, &invitation, &token),
            )
            .await
            .expect_err("tampered");
        assert!(
            matches!(&refused, MembershipError::Remote { code, .. }
                if code == permguard_core::codes::host::ENROLLMENT_REFUSED),
            "{refused}"
        );
        assert_eq!(
            c.host.store.invitations(permguard_core::time::unix_now())[0].1,
            "issued",
            "nothing consumed"
        );
    }

    #[tokio::test]
    async fn a_pending_membership_revoked_by_its_member_ends_by_a_rejection() {
        let (c, m) = (Side::new("pending-c", true), Side::new("pending-m", false));
        let (invitation, token) = invite(&c.host, None);
        let loopback = Loopback {
            member: &m,
            coordinator: &c,
            tamper: false,
        };
        let member = member(&m, &loopback);
        let who = || Who::named("spiffe://acme/operators/member".to_owned());
        let held = member
            .join(who(), join_of(&c, &invitation, &token))
            .await
            .expect("joined");
        let id = held.request.membership_id;
        // Never approved: the coordinator ends it by a genesis in `rejected`, the receipt.
        let revoked = member.revoke(who(), &id).await.expect("a receipt");
        assert_eq!(revoked.status, Status::Rejected);
        assert_eq!(revoked.epoch(), 1);
        assert_eq!(
            c.host.store.membership(&id).expect("held").status,
            Status::Rejected
        );
        // A join retried with another request is refused, not answered with the membership.
        let mut other = join_of(&c, &invitation, &token);
        other.selector = Selector::parse("plane/data/tenant/application/profile/native/zone/z/*")
            .expect("a selector");
        other.tasks = vec![decisions(
            "plane/data/tenant/application/profile/native/zone/z/*",
        )];
        assert!(matches!(
            member.join(who(), other).await,
            Err(MembershipError::Invalid(_))
        ));
    }
}

#[test]
fn every_membership_action_is_a_registered_mutation() {
    for action in [
        AUDIT_INVITED,
        AUDIT_INVITE_REVOKED,
        AUDIT_ENROLLED,
        AUDIT_APPROVED,
        AUDIT_REJECTED,
        AUDIT_SUSPENDED,
        AUDIT_RESUMED,
        AUDIT_FENCED,
        AUDIT_REVOKE_PLANNED,
        AUDIT_REVOKED,
        AUDIT_JOINED,
        AUDIT_SYNCED,
        AUDIT_ORPHANED,
        repin::AUDIT_REPINNED,
        repin::AUDIT_CUTOVER,
        repin::AUDIT_ACKNOWLEDGED,
        repin::AUDIT_PIN_RETIRED,
    ] {
        let schema = crate::audit::REGISTRY
            .iter()
            .find(|schema| schema.action == action)
            .unwrap_or_else(|| panic!("`{action}` is not registered"));
        assert!(schema.phases, "`{action}` is recorded at each phase");
        // An operator's reason is the one fact a change may carry (BUG-0153); never a token,
        // a proof or a key.
        let reasoned = [
            AUDIT_REJECTED,
            AUDIT_SUSPENDED,
            AUDIT_RESUMED,
            AUDIT_FENCED,
            AUDIT_REVOKE_PLANNED,
            AUDIT_REVOKED,
        ]
        .contains(&action);
        let expected: &[(&str, crate::audit::FactType)] = if reasoned {
            &[("reason", crate::audit::FactType::Text(256))]
        } else {
            &[]
        };
        assert_eq!(schema.facts, expected, "`{action}` facts");
    }
}

#[test]
fn an_invitation_lives_at_most_seven_days_and_an_expired_one_enrolls_nobody() {
    let (c, m) = (Host::new("expiry-c"), Host::new("expiry-m"));
    let offer = |expires: Option<u64>| NewInvite {
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![decisions("plane/data/*")],
        expires,
        expected_fingerprint: None,
        min_assurance: None,
        groups: None,
        name: None,
    };
    let at = permguard_core::time::unix_now();
    for expires in [Some(at), Some(at + INVITE_MAX_SECONDS + 1)] {
        assert!(matches!(
            c.store
                .invite(&Applying::for_tests(1), offer(expires), "operator", at),
            Err(MembershipError::Invalid(_))
        ));
    }
    let (invitation, token) = c
        .store
        .invite(
            &Applying::for_tests(2),
            offer(Some(at + 60)),
            "operator",
            at,
        )
        .expect("invited");
    assert_eq!(invitation.expires, at + 60);
    let (default, _) = c
        .store
        .invite(&Applying::for_tests(3), offer(None), "operator", at)
        .expect("invited");
    assert_eq!(default.expires, at + INVITE_DEFAULT_SECONDS);

    // Past its expiry the invitation is listed as expired and enrolls nobody.
    let verified = m.verified();
    let enrolling = Enrolling {
        member: &m.member(),
        space: &c.control_space(),
        peer: &verified,
        presentation: &m.presentation(),
        declared_assurance: AssuranceProfile::Production,
        exporter: &EXPORTER,
    };
    let request = request(&c, &m, &invitation, &token, &EXPORTER);
    assert!(matches!(
        c.store
            .check_enroll(&c.coordinator(), &enrolling, &request, at + 61),
        Err(MembershipError::Enrollment(_))
    ));
    assert!(
        c.store
            .invitations(at + 61)
            .iter()
            .any(|(held, status)| held.invite_id == invitation.invite_id && *status == "expired")
    );
    // Before it, the same request enrolls, under a UUIDv7 membership id.
    let pending = c
        .store
        .check_enroll(&c.coordinator(), &enrolling, &request, at + 1)
        .expect("enrolls");
    assert!(crate::identity::record::is_uuid_v7(&pending.membership_id));
    assert_eq!(
        pending.identity.as_deref(),
        Some(m.presentation().as_slice())
    );
    // A presentation of another Host than the session proved is refused.
    let other = Host::new("expiry-other");
    let impostor = Enrolling {
        member: &m.member(),
        space: &c.control_space(),
        presentation: &other.presentation(),
        ..enrolling
    };
    assert!(matches!(
        c.store
            .check_enroll(&c.coordinator(), &impostor, &request, at + 1),
        Err(MembershipError::Enrollment(_))
    ));
}

#[test]
fn recovery_sees_the_operation_that_wrote_a_membership_and_no_other() {
    let (c, m) = (Host::new("observe-c"), Host::new("observe-m"));
    let pending = enroll(&c, &m);
    // `enroll` wrote under the test token 2.
    let written = Applying::for_tests(2).operation_id();
    let observed = Memberships(&c.store)
        .observe(&written, None)
        .expect("the domain answers")
        .expect("the enrollment is observed");
    assert_eq!(
        observed.target,
        Some(crate::identity::record::uuid_text(&pending.membership_id))
    );
    assert!(
        Memberships(&c.store)
            .observe(&Applying::for_tests(42).operation_id(), None)
            .expect("the domain answers")
            .is_none()
    );
    // After a reopen, from the journal alone.
    let reopened =
        Store::open(&c._volume, crate::membership::sides::testing::SPACE).expect("reopens");
    assert!(
        Memberships(&reopened)
            .observe(&written, None)
            .expect("the domain answers")
            .is_some()
    );
}

#[test]
fn two_enrollments_racing_for_one_invitation_leave_one_and_a_store_that_opens() {
    let (c, m) = (Host::new("race-c"), Host::new("race-m"));
    let (invitation, token) = invite(&c, None);
    let verified = m.verified();
    let presentation = m.presentation();
    let (enrolling_member, enrolling_space) = (m.member(), c.control_space());
    let enrolling = || Enrolling {
        member: &enrolling_member,
        space: &enrolling_space,
        peer: &verified,
        presentation: &presentation,
        declared_assurance: AssuranceProfile::Production,
        exporter: &EXPORTER,
    };
    let request = request(&c, &m, &invitation, &token, &EXPORTER);
    // Both checked before either writes, as two sessions would.
    let first = c
        .store
        .check_enroll(
            &c.coordinator(),
            &enrolling(),
            &request,
            permguard_core::time::unix_now(),
        )
        .expect("checks");
    let second = c
        .store
        .check_enroll(
            &c.coordinator(),
            &enrolling(),
            &request,
            permguard_core::time::unix_now(),
        )
        .expect("checks too");
    c.store
        .enroll(
            &Applying::for_tests(2),
            &first,
            permguard_core::time::unix_now(),
        )
        .expect("the first enrolls");
    assert!(matches!(
        c.store.enroll(
            &Applying::for_tests(3),
            &second,
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::Enrollment(_))
    ));
    assert_eq!(c.store.memberships().len(), 1);
    // Nothing refused reached the journal: the store opens as it was.
    let reopened =
        Store::open(&c._volume, crate::membership::sides::testing::SPACE).expect("reopens");
    assert_eq!(reopened.memberships().len(), 1);
}

#[test]
fn an_invitation_naming_a_task_twice_is_refused_before_anything_is_written() {
    let c = Host::new("twice-c");
    let refused = c.store.invite(
        &Applying::for_tests(1),
        NewInvite {
            selector: Selector::parse("plane/data/*").expect("a selector"),
            tasks: vec![decisions("plane/data/*"), decisions("plane/data/*")],
            expires: None,
            expected_fingerprint: None,
            min_assurance: None,
            groups: None,
            name: None,
        },
        "operator",
        permguard_core::time::unix_now(),
    );
    assert!(matches!(refused, Err(MembershipError::Invalid(_))));
    assert!(
        Store::open(&c._volume, crate::membership::sides::testing::SPACE)
            .expect("reopens")
            .invitations(permguard_core::time::unix_now())
            .is_empty()
    );
}

/// SEC-025 (member half): a membership's manifests are answered only to the space its member
/// names, by its identifier, its Host and its plane id: another space, even of the same Host, or
/// another Host's same space, is answered as if none existed.
#[test]
fn sec_025_a_membership_is_answered_to_its_own_member_space_only() {
    let (c, m) = (Host::new("gate-c"), Host::new("gate-m"));
    let pending = enroll(&c, &m);
    let id = pending.membership_id;
    assert_eq!(
        c.store
            .answer(&c.coordinator(), &id, &m.member(), None, None)
            .expect("its own member")
            .status,
        Status::Pending
    );
    let other_space = crate::session::Member {
        plane_id: [0x99; 16],
        ..m.member()
    };
    let other_identifier = crate::session::Member {
        identifier: permguard_core::identifier::Identifier::parse(
            "permguard://localhost/global/local/data-plane/other",
        )
        .expect("an identifier"),
        ..m.member()
    };
    let other_host = crate::session::Member {
        host_id: c.identity.host_id(),
        ..m.member()
    };
    for other in [other_space, other_identifier, other_host] {
        assert!(
            matches!(
                c.store.answer(&c.coordinator(), &id, &other, None, None),
                Err(MembershipError::Unknown(_))
            ),
            "{other:?}"
        );
    }
}

#[test]
fn a_member_refuses_a_genesis_wider_than_its_request() {
    let (c, m) = (Host::new("strict-c"), Host::new("strict-m"));
    let pending = enroll(&c, &m);
    let id = pending.membership_id;
    let (mut wider, _, _) = c
        .store
        .check_approve(
            &c.coordinator(),
            &capabilities(),
            &id,
            None,
            None,
            &offered_nothing(),
            None,
            permguard_core::time::unix_now(),
        )
        .expect("approvable");
    // Signed by the coordinator's real key, but wider than the member asked.
    wider.tasks[0].limits.max_concurrency += 1;
    let envelope = sign_manifest(
        c.rings
            .iter()
            .find(|ring| ring.id() == HOST_OPERATIONS)
            .expect("the operations ring"),
        &wider,
    )
    .expect("signed");
    let statements = wider
        .ring_pins
        .iter()
        .filter(|pin| pin.owner == Role::Coordinator)
        .map(|pin| c.statement(&pin.ring))
        .collect();
    let answer = MembershipAnswer {
        status: Status::Active,
        manifests: vec![envelope],
        ring_statements: statements,
        authority: None,
    };
    assert!(matches!(
        m.store.check_sync(
            &id,
            &c.verified(),
            &answer,
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::Widened(_))
    ));
}

#[test]
fn a_member_refuses_a_manifest_already_past_its_not_after() {
    let (c, m) = (Host::new("late-c"), Host::new("late-m"));
    let pending = enroll(&c, &m);
    let id = pending.membership_id;
    let (genesis, _, _) = c
        .store
        .check_approve(
            &c.coordinator(),
            &capabilities(),
            &id,
            None,
            None,
            &offered_nothing(),
            None,
            permguard_core::time::unix_now(),
        )
        .expect("approvable");
    let envelope = sign_manifest(
        c.rings
            .iter()
            .find(|ring| ring.id() == HOST_OPERATIONS)
            .expect("the operations ring"),
        &genesis,
    )
    .expect("signed");
    let statements = genesis
        .ring_pins
        .iter()
        .filter(|pin| pin.owner == Role::Coordinator)
        .map(|pin| c.statement(&pin.ring))
        .collect();
    let answer = MembershipAnswer {
        status: Status::Active,
        manifests: vec![envelope],
        ring_statements: statements,
        authority: None,
    };
    // The same answer is taken before its `not_after` and refused from it on.
    assert!(
        m.store
            .check_sync(&id, &c.verified(), &answer, genesis.not_after - 1)
            .is_ok()
    );
    assert!(matches!(
        m.store
            .check_sync(&id, &c.verified(), &answer, genesis.not_after),
        Err(MembershipError::Unverified(_))
    ));
}

#[test]
fn a_selector_is_within_another_only_when_everything_it_covers_is() {
    let within = |inner: &str, outer: &str| {
        selector_within(
            &Selector::parse(inner).expect("a selector"),
            &Selector::parse(outer).expect("a selector"),
        )
    };
    assert!(within(
        "plane/data/tenant/application/profile/native/zone/a",
        "plane/data/tenant/application/profile/native/zone/a"
    ));
    assert!(within(
        "plane/data/tenant/application/profile/native/zone/a",
        "plane/data/*"
    ));
    assert!(within(
        "plane/data/tenant/application/profile/native/zone/a/*",
        "plane/data/*"
    ));
    assert!(within("plane/data/*", "plane/data/*"));
    // What lies below `plane/data` is not in a selector of `plane/data` alone.
    assert!(!within("plane/data/*", "plane/data"));
    assert!(!within(
        "plane/data/tenant/application/profile/native/zone/a/*",
        "plane/data/tenant/application/profile/native/zone/a"
    ));
    assert!(!within(
        "plane/data/*",
        "plane/data/tenant/application/profile/native/zone/a/*"
    ));
    assert!(!within("plane/control", "plane/data/*"));
}

#[test]
fn an_enrollment_too_large_to_keep_is_refused_before_anything_is_written() {
    let (c, m) = (Host::new("large-c"), Host::new("large-m"));
    let (invitation, token) = invite(&c, None);
    let verified = m.verified();
    let presentation = m.presentation();
    let enrolling = Enrolling {
        member: &m.member(),
        space: &c.control_space(),
        peer: &verified,
        presentation: &presentation,
        declared_assurance: AssuranceProfile::Production,
        exporter: &EXPORTER,
    };
    let mut request = request(&c, &m, &invitation, &token, &EXPORTER);
    // JSON whitespace keeps the key's thumbprint and grows the record past its bound.
    let key = request.ring_statements[0].keys[0].clone();
    request.ring_statements[0].keys[0] = format!(
        "{}{}",
        key.trim_end_matches('}'),
        " ".repeat(record::MAX_RECORD_BYTES)
    ) + "}";
    assert!(matches!(
        c.store.check_enroll(
            &c.coordinator(),
            &enrolling,
            &request,
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::Enrollment(_))
    ));
    assert!(c.store.memberships().is_empty());
    assert!(
        Store::open(&c._volume, crate::membership::sides::testing::SPACE)
            .expect("reopens")
            .memberships()
            .is_empty()
    );
}

/// Enrolls `member` with `coordinator` for `task` alone, the member declaring `declared`: the
/// pending membership's id (WP-4.4).
fn enroll_task(
    coordinator: &Host,
    member: &Host,
    task: Task,
    declared: Vec<record::Capability>,
) -> [u8; 16] {
    let (invitation, token) = coordinator
        .store
        .invite(
            &Applying::for_tests(1),
            NewInvite {
                selector: Selector::parse("plane/data/*").expect("a selector"),
                tasks: vec![task.clone()],
                expires: None,
                expected_fingerprint: Some(member.identity.first_fingerprint().to_owned()),
                min_assurance: Some(AssuranceProfile::Production),
                groups: None,
                name: None,
            },
            "operator",
            permguard_core::time::unix_now(),
        )
        .expect("invited");
    let statements = rings_needed(std::slice::from_ref(&task))
        .into_iter()
        .filter(|(owner, _)| *owner == Role::Member)
        .map(|(_, ring)| member.statement(ring))
        .collect();
    let request = EnrollRequest {
        endpoints: None,
        capabilities: declared,
        invite_id: invitation.invite_id,
        token_proof: token_proof(
            &token,
            &coordinator.identity.host_id(),
            &member.identity.host_id(),
            &EXPORTER,
        ),
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![task],
        member: member.host_ref(),
        ring_statements: statements,
        groups: None,
        name: None,
        authority: None,
    };
    let verified = member.verified();
    let pending = coordinator
        .store
        .check_enroll(
            &coordinator.coordinator(),
            &Enrolling {
                member: &member.member(),
                space: &coordinator.control_space(),
                peer: &verified,
                presentation: &member.presentation(),
                declared_assurance: AssuranceProfile::Production,
                exporter: &EXPORTER,
            },
            &request,
            permguard_core::time::unix_now(),
        )
        .expect("the enrollment checks");
    coordinator
        .store
        .enroll(
            &Applying::for_tests(2),
            &pending,
            permguard_core::time::unix_now(),
        )
        .expect("enrolled");
    pending.membership_id
}

fn unserved(result: Result<impl std::fmt::Debug, MembershipError>) -> String {
    match result {
        Err(MembershipError::TaskUnserved(detail)) => detail,
        other => panic!("refused `task_unserved`, not {other:?}"),
    }
}

/// F-29 (WP-4.4): a Host whose Planes register no `policy.mirror` provider, no Control Plane,
/// refuses the task at approval; the Control Plane's declaration registers it.
#[test]
fn a_host_without_the_policy_mirror_provider_is_refused_at_approval() {
    let (c, m) = (Host::new("f29-c"), Host::new("f29-m"));
    let mut mirror = decisions("plane/data/*");
    mirror.task_id = "mirror".to_owned();
    mirror.task_type = TaskType::PolicyMirror;
    mirror.resource_types = vec!["ledger".to_owned()];
    let id = enroll_task(&c, &m, mirror, member_capabilities());
    let approve = |capabilities: &Capabilities| {
        c.store.check_approve(
            &c.coordinator(),
            capabilities,
            &id,
            None,
            None,
            &offered_nothing(),
            None,
            permguard_core::time::unix_now(),
        )
    };
    // The Host's own contracts and a Data Plane's: nothing provides `policy.mirror`.
    let data_only = Capabilities::host().with_declared(
        &crate::composition::Declaration::new("data")
            .uses_task(TaskType::PolicyMirror, 1)
            .handles_task(TaskType::DecisionsShip, 1),
    );
    let refused = unserved(approve(&data_only));
    assert!(
        refused.contains("provider of `policy.mirror` version 1"),
        "{refused}"
    );
    // With the Control Plane's declaration the capability holds; whatever else approval checks
    // comes after it.
    let with_control = data_only.with_declared(
        &crate::composition::Declaration::new("control").handles_task(TaskType::PolicyMirror, 1),
    );
    assert!(
        !matches!(
            approve(&with_control),
            Err(MembershipError::TaskUnserved(_))
        ),
        "the provider is registered"
    );
}

/// WP-4.4: the member's side of a task is what it declared in its request: none, or the wrong
/// side, refuses the approval.
#[test]
fn approval_refuses_a_member_without_the_matching_client_contract() {
    let side = |role| record::Capability {
        task_type: TaskType::DecisionsShip,
        version: 1,
        role,
    };
    for declared in [Vec::new(), vec![side(record::ContractRole::Consumer)]] {
        let (c, m) = (Host::new("client-c"), Host::new("client-m"));
        let id = enroll_task(&c, &m, decisions("plane/data/*"), declared);
        let refused = unserved(c.store.check_approve(
            &c.coordinator(),
            &capabilities(),
            &id,
            None,
            None,
            &offered_nothing(),
            None,
            permguard_core::time::unix_now(),
        ));
        assert!(
            refused.contains("the member registered no provider of `decisions.ship` version 1"),
            "{refused}"
        );
    }
    let (c, m) = (Host::new("client-ok-c"), Host::new("client-ok-m"));
    let id = enroll_task(
        &c,
        &m,
        decisions("plane/data/*"),
        vec![side(record::ContractRole::Provider)],
    );
    c.store
        .check_approve(
            &c.coordinator(),
            &capabilities(),
            &id,
            None,
            None,
            &offered_nothing(),
            None,
            permguard_core::time::unix_now(),
        )
        .expect("both sides registered");
}

/// WP-4.4: the version is the task's, signed: a side registered at another version serves
/// nothing, and an approval may not change it.
#[test]
fn approval_refuses_a_version_the_provider_did_not_register() {
    let (c, m) = (Host::new("version-c"), Host::new("version-m"));
    let mut second = decisions("plane/data/*");
    second.version = 2;
    let member_side = |version| record::Capability {
        task_type: TaskType::DecisionsShip,
        version,
        role: record::ContractRole::Provider,
    };
    let id = enroll_task(&c, &m, second.clone(), vec![member_side(1), member_side(2)]);
    let approve = |capabilities: &Capabilities, narrow: Option<&Narrow>| {
        c.store.check_approve(
            &c.coordinator(),
            capabilities,
            &id,
            narrow,
            None,
            &offered_nothing(),
            None,
            permguard_core::time::unix_now(),
        )
    };
    // The coordinator consumes version 1 only.
    let refused = unserved(approve(&capabilities(), None));
    assert!(
        refused.contains("consumer of `decisions.ship` version 2"),
        "{refused}"
    );
    let both = capabilities().register(record::Capability {
        task_type: TaskType::DecisionsShip,
        version: 2,
        role: record::ContractRole::Consumer,
    });
    let (manifest, _, _) = approve(&both, None).expect("version 2 on both sides");
    assert_eq!(manifest.tasks[0].version, 2);
    // A narrowing that changes the version widens it.
    assert!(matches!(
        approve(
            &both,
            Some(&Narrow {
                selector: Selector::parse("plane/data/*").expect("a selector"),
                tasks: vec![decisions("plane/data/*")],
                groups: None,
                name: None,
            })
        ),
        Err(MembershipError::Widened(_))
    ));
}

/// WP-7.2b: the `control.attest` set a mirror verifies under is the coordinator's pin in force,
/// never a retiring one nor a member's, with the held statement that matches it, whatever else is
/// held beside it.
#[test]
fn the_control_attest_pin_in_force_is_chosen_with_its_matching_statement() {
    let c = Host::new("pin-pick");
    let held = c.statement(CONTROL_ATTEST);
    let pin = |owner: Role, retiring: bool, epoch: u64| RingPin {
        owner,
        ring: held.ring.clone(),
        epoch,
        key_set_digest: super::keys_digest(&held).expect("a digest"),
        binding: held.binding.clone(),
        retiring,
    };
    let current = pin(Role::Coordinator, false, held.epoch);
    let retiring = pin(Role::Coordinator, true, held.epoch + 1);
    let other = c.statement(HOST_OPERATIONS);
    let statements = vec![other.clone(), held.clone()];

    let pins = vec![retiring.clone(), current.clone()];
    let (chosen, statement) =
        super::pinned_control_attest(&pins, &statements).expect("the pin in force");
    assert_eq!(chosen, &current, "never the retiring pin");
    assert_eq!(
        statement, &held,
        "the statement that matches, not the first held"
    );

    assert!(super::pinned_control_attest(&[retiring], &statements).is_none());
    assert!(
        super::pinned_control_attest(&[pin(Role::Member, false, held.epoch)], &statements)
            .is_none(),
        "a member's pin is not the coordinator's"
    );
    assert!(
        super::pinned_control_attest(std::slice::from_ref(&current), &[other]).is_none(),
        "no statement of the pinned set held"
    );

    // Verified under the coordinator's identity, and under no other Host's.
    let ring =
        super::verified_control_attest(std::slice::from_ref(&current), &statements, &c.verified())
            .expect("the coordinator's binding");
    assert_eq!(
        (ring.epoch, ring.key_set_digest, ring.binding.clone()),
        (
            current.epoch,
            current.key_set_digest,
            current.binding.clone()
        )
    );
    assert_eq!(ring.keys, held.keys);
    let stranger = Host::new("pin-pick-stranger");
    assert!(
        super::verified_control_attest(&[current], &statements, &stranger.verified()).is_none(),
        "a binding is the coordinator's or nothing"
    );
}

/// Approves `id` on `c`, naming the member when `name` is given (WP-10.1).
fn approve_named(
    c: &Host,
    id: &[u8; 16],
    name: Option<&str>,
    groups: Option<&[&str]>,
) -> Result<Manifest, MembershipError> {
    let held = c.store.membership(id).expect("held");
    let narrow = (name.is_some() || groups.is_some()).then(|| Narrow {
        selector: held.request.selector.clone(),
        tasks: held.request.tasks.clone(),
        name: name.map(str::to_owned),
        groups: groups.map(|groups| groups.iter().map(|g| (*g).to_owned()).collect()),
    });
    let (manifest, _, _) = c.store.check_approve(
        &c.coordinator(),
        &capabilities(),
        id,
        narrow.as_ref(),
        None,
        &offered_nothing(),
        None,
        permguard_core::time::unix_now(),
    )?;
    c.store
        .approve(
            &Applying::for_tests(40),
            &c.coordinator(),
            &manifest,
            permguard_core::time::unix_now(),
        )
        .expect("approved");
    Ok(manifest)
}

#[test]
fn a_member_host_is_one_member_record_and_its_name_is_held_by_it_alone() {
    let c = Host::new("record-c");
    let (m1, m2) = (Host::new("record-m1"), Host::new("record-m2"));

    let first = enroll(&c, &m1).membership_id;
    let manifest = approve_named(&c, &first, Some("dp-a"), Some(&["eu"])).expect("approvable");
    assert_eq!(manifest.member_record.name, "dp-a");
    assert_eq!(manifest.member_record.groups, vec!["eu".to_owned()]);
    let member_id = manifest.member_record.member_id;
    assert!(
        identity::record::is_uuid_v7(&member_id),
        "the coordinator makes a UUIDv7"
    );

    // A second membership of the same Host is the same member: its record, as it stands.
    let second = enroll(&c, &m1).membership_id;
    let again = approve_named(&c, &second, None, None).expect("approvable");
    assert_eq!(again.member_record, manifest.member_record);
    let third = enroll(&c, &m1).membership_id;
    assert!(
        matches!(
            approve_named(&c, &third, Some("dp-z"), None),
            Err(MembershipError::Invalid(_))
        ),
        "an approval never renames a live member"
    );

    // Another Host may not take the name while the first holds it.
    let other = enroll(&c, &m2).membership_id;
    assert!(matches!(
        approve_named(&c, &other, Some("dp-a"), None),
        Err(MembershipError::NameTaken(name)) if name == "dp-a"
    ));
    let named = approve_named(&c, &other, Some("dp-b"), Some(&["eu", "us"])).expect("approvable");
    assert_ne!(named.member_record.member_id, member_id);
    assert_eq!(c.store.live_members().len(), 2);
}

#[test]
fn a_member_whose_memberships_all_ended_frees_its_name_and_returns_as_a_new_member() {
    let c = Host::new("retire-c");
    let (m1, m2) = (Host::new("retire-m1"), Host::new("retire-m2"));
    let id = enroll(&c, &m1).membership_id;
    let old = approve_named(&c, &id, Some("dp-a"), None).expect("approvable");
    let revoked = c
        .store
        .check_successor(
            &c.coordinator(),
            &id,
            Status::Revoked,
            None,
            permguard_core::time::unix_now(),
        )
        .expect("a successor");
    assert_eq!(
        revoked.member_record, old.member_record,
        "a successor keeps its member"
    );
    c.store
        .transition(
            &Applying::for_tests(41),
            &c.coordinator(),
            &revoked,
            permguard_core::time::unix_now(),
        )
        .expect("issued");
    assert!(c.store.live_member(&m1.identity.host_id()).is_none());

    // The name is free for another Host, and the first returns as a new member: every token
    // addressed to its old record stops being valid.
    let taken = enroll(&c, &m2).membership_id;
    approve_named(&c, &taken, Some("dp-a"), None).expect("the name is free");
    let back = enroll(&c, &m1).membership_id;
    let returned = approve_named(&c, &back, Some("dp-c"), None).expect("approvable");
    assert_ne!(
        returned.member_record.member_id,
        old.member_record.member_id
    );
}

#[test]
fn an_invitation_fixes_the_name_and_groups_an_enrollment_may_only_repeat() {
    let (c, m) = (Host::new("fixed-c"), Host::new("fixed-m"));
    let (invitation, token) = c
        .store
        .invite(
            &Applying::for_tests(1),
            NewInvite {
                selector: Selector::parse("plane/data/*").expect("a selector"),
                tasks: vec![decisions("plane/data/*")],
                expires: None,
                expected_fingerprint: None,
                min_assurance: None,
                name: Some("dp-fixed".to_owned()),
                groups: Some(vec!["eu".to_owned()]),
            },
            "operator",
            permguard_core::time::unix_now(),
        )
        .expect("invited");
    let verified = m.verified();
    let enrolling = Enrolling {
        member: &m.member(),
        space: &c.control_space(),
        peer: &verified,
        presentation: &m.presentation(),
        declared_assurance: AssuranceProfile::Production,
        exporter: &EXPORTER,
    };
    let mut asked = request(&c, &m, &invitation, &token, &EXPORTER);
    asked.name = Some("dp-other".to_owned());
    assert!(matches!(
        c.store.check_enroll(
            &c.coordinator(),
            &enrolling,
            &asked,
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::Enrollment(_))
    ));
    asked.name = None;
    asked.groups = Some(vec!["us".to_owned()]);
    assert!(matches!(
        c.store.check_enroll(
            &c.coordinator(),
            &enrolling,
            &asked,
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::Enrollment(_))
    ));
    asked.groups = None;
    let pending = c
        .store
        .check_enroll(
            &c.coordinator(),
            &enrolling,
            &asked,
            permguard_core::time::unix_now(),
        )
        .expect("what the invitation fixes is taken");
    assert_eq!(pending.name.as_deref(), Some("dp-fixed"));
    assert_eq!(pending.groups, Some(vec!["eu".to_owned()]));
    // A name or groups out of the grammar never reach an invitation.
    assert!(
        c.store
            .invite(
                &Applying::for_tests(2),
                NewInvite {
                    selector: Selector::parse("plane/data/*").expect("a selector"),
                    tasks: vec![decisions("plane/data/*")],
                    expires: None,
                    expected_fingerprint: None,
                    min_assurance: None,
                    name: Some("DP Upper".to_owned()),
                    groups: None,
                },
                "operator",
                permguard_core::time::unix_now(),
            )
            .is_err()
    );
}

/// TS-10: groups widen what a token addressed to a group reaches, so a member's request alone
/// never puts it in one: an approval that names no groups takes the invitation's, here none.
#[test]
fn the_groups_a_member_asks_for_are_never_taken_unless_the_approval_names_them() {
    let (c, m) = (Host::new("asked-c"), Host::new("asked-m"));
    let (invitation, token) = invite(&c, Some(m.identity.first_fingerprint().to_owned()));
    let mut asked = request(&c, &m, &invitation, &token, &EXPORTER);
    asked.groups = Some(vec!["admins".to_owned()]);
    let verified = m.verified();
    let pending = c
        .store
        .check_enroll(
            &c.coordinator(),
            &Enrolling {
                member: &m.member(),
                space: &c.control_space(),
                peer: &verified,
                presentation: &m.presentation(),
                declared_assurance: AssuranceProfile::Production,
                exporter: &EXPORTER,
            },
            &asked,
            permguard_core::time::unix_now(),
        )
        .expect("the enrollment checks");
    assert_eq!(
        pending.groups,
        Some(vec!["admins".to_owned()]),
        "shown to the approver"
    );
    c.store
        .enroll(
            &Applying::for_tests(2),
            &pending,
            permguard_core::time::unix_now(),
        )
        .expect("enrolled");
    let manifest = approve_named(&c, &pending.membership_id, None, None).expect("approvable");
    assert!(
        manifest.member_record.groups.is_empty(),
        "never taken from the request alone"
    );
}

#[test]
fn renaming_or_regrouping_a_member_revises_every_live_membership_of_its_host() {
    let c = Host::new("rename-c");
    let (m1, m2) = (Host::new("rename-m1"), Host::new("rename-m2"));
    let first = enroll(&c, &m1).membership_id;
    let before = approve_named(&c, &first, Some("dp-a"), Some(&["eu"])).expect("approvable");
    let second = enroll(&c, &m1).membership_id;
    approve_named(&c, &second, None, None).expect("approvable");
    // One of them suspended: a rename keeps each status as it is.
    let suspended = c
        .store
        .check_successor(
            &c.coordinator(),
            &second,
            Status::Suspended,
            None,
            permguard_core::time::unix_now(),
        )
        .expect("a successor");
    c.store
        .transition(
            &Applying::for_tests(50),
            &c.coordinator(),
            &suspended,
            permguard_core::time::unix_now(),
        )
        .expect("issued");
    let other = enroll(&c, &m2).membership_id;
    approve_named(&c, &other, Some("dp-b"), None).expect("approvable");

    assert!(matches!(
        c.store.check_member_record(
            &c.coordinator(),
            &first,
            Some("dp-b".to_owned()),
            None,
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::NameTaken(_))
    ));
    let successors = c
        .store
        .check_member_record(
            &c.coordinator(),
            &first,
            Some("dp-renamed".to_owned()),
            Some(vec!["eu".to_owned(), "us".to_owned()]),
            permguard_core::time::unix_now(),
        )
        .expect("a change");
    assert_eq!(
        successors.len(),
        2,
        "both memberships of the Host, not the other Host's"
    );
    for (op, next) in successors.iter().enumerate() {
        assert_eq!(next.member_record.member_id, before.member_record.member_id);
        c.store
            .transition(
                &Applying::for_tests(51 + u8::try_from(op).expect("small")),
                &c.coordinator(),
                next,
                permguard_core::time::unix_now(),
            )
            .expect("issued");
    }
    assert_eq!(
        c.store.membership(&second).expect("held").status,
        Status::Suspended
    );
    let record = c.store.live_member(&m1.identity.host_id()).expect("live");
    assert_eq!(record.name, "dp-renamed");
    assert_eq!(record.groups, vec!["eu".to_owned(), "us".to_owned()]);
    // Asked again, nothing is left to revise.
    assert!(
        c.store
            .check_member_record(
                &c.coordinator(),
                &first,
                Some("dp-renamed".to_owned()),
                None,
                permguard_core::time::unix_now()
            )
            .expect("a change")
            .is_empty()
    );
}

/// What an approval checked before the store's lock, issued later: what a concurrent operation
/// may find changed by then (WP-10.2, after the review of 2026-11-07).
fn check_named(c: &Host, id: &[u8; 16], name: &str) -> Manifest {
    let held = c.store.membership(id).expect("held");
    let narrow = Narrow {
        selector: held.request.selector.clone(),
        tasks: held.request.tasks.clone(),
        name: Some(name.to_owned()),
        groups: None,
    };
    c.store
        .check_approve(
            &c.coordinator(),
            &capabilities(),
            id,
            Some(&narrow),
            None,
            &offered_nothing(),
            None,
            permguard_core::time::unix_now(),
        )
        .expect("the check alone passes")
        .0
}

/// BUG-0290: a coordinator address is `https://<host>:<port>`, `grpcs://` written as such, and
/// nothing else names a listener a member can join.
#[test]
fn a_peer_address_is_a_scheme_a_host_and_a_port() {
    for (address, canonical) in [
        ("https://cp.internal:5444", "https://cp.internal:5444"),
        ("https://cp.internal:5444/", "https://cp.internal:5444"),
        ("grpcs://cp.internal:5444", "https://cp.internal:5444"),
        ("https://127.0.0.1:5444", "https://127.0.0.1:5444"),
        ("https://[::1]:5444", "https://[::1]:5444"),
        ("https://cp-1:65535", "https://cp-1:65535"),
        ("https://1.2.3.4:5444", "https://1.2.3.4:5444"),
        ("https://cp1.internal:5444", "https://cp1.internal:5444"),
        ("https://9cp.internal:5444", "https://9cp.internal:5444"),
    ] {
        assert_eq!(super::peer_address(address).as_deref(), Ok(canonical));
    }
    for address in [
        "",
        "http://cp:5444",
        "cp:5444",
        "https://",
        "https://cp",
        "https://cp:",
        "https://:5444",
        "https://cp:0",
        "https://cp:65536",
        "https://cp:+1",
        "https://cp:5444/x",
        "https://cp:5444?y",
        "https://cp:5444#z",
        "https://user@cp:5444",
        "https://::1:5444",
        "https://[::1:5444",
        "https://[cp]:5444",
        "https://c p:5444",
        "https://-cp:5444",
        "https://cp..internal:5444",
        // Numeric hosts that are not IPv4 addresses, and a label past 63 bytes: the member's TLS
        // client refuses each as a server name, so the invitation is refused too (BUG-0370).
        "https://999.1.1.1:5444",
        "https://1.2.3.4.5:5444",
        "https://127.1:5444",
        "https://0x7f.0.0.1:5444",
        "https://5444:5444",
        "https://cp.internal.1:5444",
    ] {
        let why = super::peer_address(address).expect_err(address);
        assert!(why.contains("https://<host>:<port>"), "{address}: {why}");
    }
    let long = format!("https://{}.internal:5444", "a".repeat(64));
    let why = super::peer_address(&long).expect_err("a label of 64 bytes");
    assert!(why.contains("a DNS name or an IP address"), "{why}");
    let longest = format!("https://{}.internal:5444", "a".repeat(63));
    assert!(super::peer_address(&longest).is_ok(), "a label of 63 bytes");
}

/// BUG-0289: an enrollment asking for a name another live member Host holds is refused
/// `member_name_taken`, as an approval or a rename is, never the generic `enrollment_refused`;
/// the joining Host reads it as a conflict, and every other enrollment refusal keeps its code.
#[test]
fn an_enrollment_asking_a_taken_name_is_refused_member_name_taken() {
    let c = Host::new("enroll-name-c");
    let (m1, m2) = (Host::new("enroll-name-m1"), Host::new("enroll-name-m2"));
    let first = enroll(&c, &m1).membership_id;
    let approval = check_named(&c, &first, "edge");
    c.store
        .approve(
            &Applying::for_tests(70),
            &c.coordinator(),
            &approval,
            permguard_core::time::unix_now(),
        )
        .expect("edge is m1's");

    let (invitation, token) = invite(&c, Some(m2.identity.first_fingerprint().to_owned()));
    let verified = m2.verified();
    let enrolling = Enrolling {
        member: &m2.member(),
        space: &c.control_space(),
        peer: &verified,
        presentation: &m2.presentation(),
        declared_assurance: AssuranceProfile::Production,
        exporter: &EXPORTER,
    };
    let refused = c
        .store
        .check_enroll(
            &c.coordinator(),
            &enrolling,
            &EnrollRequest {
                name: Some("edge".to_owned()),
                ..request(&c, &m2, &invitation, &token, &EXPORTER)
            },
            permguard_core::time::unix_now(),
        )
        .expect_err("edge is held");
    assert!(
        matches!(&refused, MembershipError::NameTaken(name) if name == "edge"),
        "{refused:?}"
    );
    assert_eq!(
        super::service::code_of(&refused),
        permguard_core::codes::host::MEMBER_NAME_TAKEN
    );
    let at_member = crate::api::members::refusal_of(MembershipError::Remote {
        code: super::service::code_of(&refused).to_owned(),
        reason: refused.to_string(),
    });
    let error = at_member.error().expect("an API error");
    assert_eq!(
        (error.class(), error.code()),
        (
            permguard_core::ErrorClass::Conflict,
            permguard_core::codes::host::MEMBER_NAME_TAKEN
        )
    );
    assert!(
        error
            .disclosed_message(permguard_core::api::Disclosure::Minimal)
            .contains("choose another name"),
        "{error:?}"
    );
    assert!(
        !crate::api::members::retryable(&at_member),
        "a taken name is final"
    );

    // Another refusal keeps `enrollment_refused`; the invitation is not spent by either.
    let wrong = c
        .store
        .check_enroll(
            &c.coordinator(),
            &enrolling,
            &EnrollRequest {
                token_proof: [0; 64],
                ..request(&c, &m2, &invitation, &token, &EXPORTER)
            },
            permguard_core::time::unix_now(),
        )
        .expect_err("a forged proof");
    assert_eq!(
        super::service::code_of(&wrong),
        permguard_core::codes::host::ENROLLMENT_REFUSED
    );
    c.store
        .check_enroll(
            &c.coordinator(),
            &enrolling,
            &EnrollRequest {
                name: Some("other".to_owned()),
                ..request(&c, &m2, &invitation, &token, &EXPORTER)
            },
            permguard_core::time::unix_now(),
        )
        .expect("a free name enrolls on the same invitation");
}

#[test]
fn two_approvals_checked_together_never_give_one_name_to_two_hosts() {
    let c = Host::new("race-name-c");
    let (m1, m2) = (Host::new("race-name-m1"), Host::new("race-name-m2"));
    let first = enroll(&c, &m1).membership_id;
    let second = enroll(&c, &m2).membership_id;
    let (one, two) = (
        check_named(&c, &first, "edge"),
        check_named(&c, &second, "edge"),
    );
    c.store
        .approve(
            &Applying::for_tests(60),
            &c.coordinator(),
            &one,
            permguard_core::time::unix_now(),
        )
        .expect("the first issues");
    assert!(matches!(
        c.store
            .approve(&Applying::for_tests(61), &c.coordinator(), &two, permguard_core::time::unix_now()),
        Err(MembershipError::NameTaken(name)) if name == "edge"
    ));
    assert_eq!(
        c.store.membership(&second).expect("held").status,
        Status::Pending,
        "nothing of the refused approval is written"
    );
}

#[test]
fn two_approvals_of_one_host_checked_together_never_make_two_records() {
    let c = Host::new("race-record-c");
    let m = Host::new("race-record-m");
    let first = enroll(&c, &m).membership_id;
    let second = enroll(&c, &m).membership_id;
    let (one, two) = (
        check_named(&c, &first, "edge"),
        check_named(&c, &second, "edge"),
    );
    assert_ne!(one.member_record.member_id, two.member_record.member_id);
    c.store
        .approve(
            &Applying::for_tests(62),
            &c.coordinator(),
            &one,
            permguard_core::time::unix_now(),
        )
        .expect("the first issues");
    assert!(matches!(
        c.store.approve(
            &Applying::for_tests(63),
            &c.coordinator(),
            &two,
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::RecordConflict(_))
    ));
    // Checked again, the second carries the first's record.
    let again = check_named(&c, &second, "edge");
    assert_eq!(again.member_record, one.member_record);
    c.store
        .approve(
            &Applying::for_tests(64),
            &c.coordinator(),
            &again,
            permguard_core::time::unix_now(),
        )
        .expect("issued");
}

#[test]
fn a_rename_racing_an_approval_never_leaves_a_name_on_two_hosts() {
    let c = Host::new("race-rename-c");
    let (m1, m2) = (Host::new("race-rename-m1"), Host::new("race-rename-m2"));
    let first = enroll(&c, &m1).membership_id;
    approve_named(&c, &first, Some("dp-a"), None).expect("approvable");
    let second = enroll(&c, &m2).membership_id;
    let approval = check_named(&c, &second, "edge");
    let renames = c
        .store
        .check_member_record(
            &c.coordinator(),
            &first,
            Some("edge".to_owned()),
            None,
            permguard_core::time::unix_now(),
        )
        .expect("the check alone passes");
    c.store
        .approve(
            &Applying::for_tests(65),
            &c.coordinator(),
            &approval,
            permguard_core::time::unix_now(),
        )
        .expect("the approval issues first");
    assert!(matches!(
        c.store.transition(
            &Applying::for_tests(66),
            &c.coordinator(),
            &renames[0],
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::NameTaken(_))
    ));
}

#[test]
fn a_member_with_a_held_membership_is_not_renamed_half_way() {
    let c = Host::new("rename-held-c");
    let m = Host::new("rename-held-m");
    let first = enroll(&c, &m).membership_id;
    approve_named(&c, &first, Some("dp-a"), None).expect("approvable");
    let second = enroll(&c, &m).membership_id;
    approve_named(&c, &second, None, None).expect("approvable");
    c.store
        .hold(
            &Applying::for_tests(67),
            &second,
            99,
            permguard_core::time::unix_now(),
        )
        .expect("held for review");
    assert!(matches!(
        c.store.check_member_record(
            &c.coordinator(),
            &first,
            Some("dp-b".to_owned()),
            None,
            permguard_core::time::unix_now()
        ),
        Err(MembershipError::Held(_))
    ));
    assert_eq!(
        c.store
            .membership(&first)
            .and_then(|held| held.manifest)
            .expect("a manifest")
            .0
            .member_record
            .name,
        "dp-a",
        "nothing was revised"
    );
}

#[test]
fn an_enrollment_asking_for_a_name_another_host_holds_is_refused() {
    let c = Host::new("enroll-taken-c");
    let (m1, m2) = (Host::new("enroll-taken-m1"), Host::new("enroll-taken-m2"));
    let first = enroll(&c, &m1).membership_id;
    approve_named(&c, &first, Some("edge"), None).expect("approvable");
    let (invitation, token) = invite(&c, None);
    let mut asked = request(&c, &m2, &invitation, &token, &EXPORTER);
    asked.name = Some("edge".to_owned());
    let verified = m2.verified();
    assert!(matches!(
        c.store.check_enroll(
            &c.coordinator(),
            &Enrolling {
                member: &m2.member(),
                space: &c.control_space(),
                peer: &verified,
                presentation: &m2.presentation(),
                declared_assurance: AssuranceProfile::Production,
                exporter: &EXPORTER,
            },
            &asked,
            permguard_core::time::unix_now(),
        ),
        Err(MembershipError::NameTaken(name)) if name == "edge"
    ));
}

fn store_scratch(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-host-members-store-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

/// `req1-iam-community.md` Host Space Capabilities (Membership sides), Files on the volume
/// (Memberships): two spaces of one Host keep their sides apart on a volume, each under
/// `spaces/<plane_id>/members/`, and nothing under `host/members/`.
#[test]
fn sec_018_each_space_keeps_its_own_side_of_its_memberships_on_a_volume() {
    let root = store_scratch("apart");
    let volume = Volume::claim(
        &root,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("a volume");
    suite::apart(&|plane_id| {
        Arc::new(files::FileMembers::open(&volume, plane_id).expect("the side opens"))
    });
    for plane in [[0xb1; 16], [0xb2; 16]] {
        let side = root
            .join("spaces")
            .join(crate::spaces::PlaneId::from_bytes(plane).to_string())
            .join("members");
        assert!(side.join(JOURNAL).is_file(), "{}", side.display());
        assert!(files::FileMembers::held(
            &volume,
            crate::spaces::PlaneId::from_bytes(plane)
        ));
    }
    assert!(!root.join("host").join("members").exists());
    drop(volume);
    let _ = std::fs::remove_dir_all(&root);
}

/// SEC-003 and SEC-042 (Revocation, Host compromised): a Host a coordinator recorded revoked stays
/// revoked across its restart on a volume, in its side's journal.
#[test]
fn sec_003_a_revoked_host_stays_recorded_across_a_restart_on_a_volume() {
    let root = store_scratch("revoked-hosts");
    let volume = Volume::claim(
        &root,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("a volume");
    let mutations = crate::operations::mutation::Mutations::open_offline(&volume, "revoked-hosts")
        .expect("the mutation engine opens");
    suite::revoked_hosts_survive_a_restart(
        &|| {
            Arc::new(
                files::FileMembers::open(&volume, crate::membership::sides::testing::SPACE)
                    .expect("the side opens"),
            )
        },
        &|work| {
            crate::operations::mutation::run_checked_on::<(), String>(
                &mutations,
                crate::operations::mutation::Begin {
                    domain: DOMAIN,
                    operation: RECORD_REVOKED_HOST,
                    action: AUDIT_HOST_REVOKED,
                    initiator: crate::operations::journal::Initiator::System("test".to_owned()),
                    request: None,
                    target: None,
                },
                || Ok(()),
                |applying| {
                    work(applying);
                    Ok(crate::operations::mutation::Applied {
                        revision: 0,
                        target: None,
                        value: (),
                    })
                },
            )
            .expect("the operation ran");
        },
    );
    drop(mutations);
    drop(volume);
    let _ = std::fs::remove_dir_all(&root);
}

/// The file backend passes the contract's suite, each case on a volume of its own.
#[test]
fn the_file_backend_keeps_the_contract() {
    let made = std::sync::atomic::AtomicUsize::new(0);
    let volumes = Mutex::new(Vec::new());
    suite::run(&|| {
        let case = made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let volume = Volume::claim(
            &store_scratch(&format!("suite-{case}")),
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("a volume");
        let store = Arc::new(
            files::FileMembers::open(&volume, crate::membership::sides::testing::SPACE)
                .expect("the store opens"),
        );
        volumes.lock().expect("lock").push(volume);
        store
    });
}

/// What only the file backend can prove: every document is the file it always was, a kept
/// checkpoint is the envelope itself, and what it keeps is read back by a later open, a torn
/// last entry cut.
#[test]
fn the_file_backend_keeps_each_document_in_the_file_it_always_was() {
    use std::io::Write as _;
    use store::{Doc, MemberStore as _};

    let root = store_scratch("layout");
    let volume = Volume::claim(
        &root,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("a volume");
    let members = root.join(format!(
        "spaces/{}/members",
        crate::membership::sides::testing::SPACE
    ));
    let id = [0x0a; 16];
    let m = hex(&id);
    let trail = hex(&Sha256::digest(b"security:host"));
    let receipt = hex(&Sha256::digest(b"zone/a"));
    let store =
        files::FileMembers::open(&volume, crate::membership::sides::testing::SPACE).expect("opens");
    let task = "decisions.ship";
    let kept: Vec<(Doc<'_>, String)> = vec![
        (
            Doc::Lease {
                membership: &id,
                task,
            },
            format!("leases/{m}/{task}.cose"),
        ),
        (
            Doc::Progress {
                membership: &id,
                task,
            },
            format!("progress/{m}/{task}.cbor"),
        ),
        (
            Doc::Session {
                membership: &id,
                task,
            },
            format!("progress/{m}/{task}.session"),
        ),
        (
            Doc::Delivered { membership: &id },
            format!("progress/{m}/manifest.delivered"),
        ),
        (
            Doc::ZoneReceipt {
                membership: &id,
                task,
                resource: "zone/a",
            },
            format!("progress/{m}/{task}.{receipt}.zone"),
        ),
        (
            Doc::ReplaySlot {
                membership: &id,
                task,
                slot: 7,
            },
            format!("replay/{m}/{task}/0007.cbor"),
        ),
        (
            Doc::Verification { membership: &id },
            format!("verifications/{m}"),
        ),
        (
            Doc::VerificationResult { operation: &id },
            format!("verifications/results/{m}"),
        ),
        (
            Doc::Acks {
                membership: &id,
                task,
            },
            format!("egress/{m}-{task}.cbor"),
        ),
        (
            Doc::TrailName {
                membership: &id,
                trail: "security:host",
            },
            format!("audit/{m}/{trail}/META"),
        ),
        (
            Doc::TrailLast {
                membership: &id,
                trail: "security:host",
            },
            format!("audit/{m}/{trail}/LAST"),
        ),
        (
            Doc::TrailAnchor {
                membership: &id,
                trail: "security:host",
            },
            format!("audit/{m}/{trail}/ANCHOR"),
        ),
        (
            Doc::TrailFork {
                membership: &id,
                trail: "security:host",
            },
            format!("audit/{m}/{trail}/FORKED"),
        ),
    ];
    for (doc, file) in &kept {
        store.keep(doc, b"kept").expect("kept");
        assert!(members.join(file).is_file(), "{doc:?} is {file}");
    }
    store
        .publish_checkpoint(&id, "security:host", 3, b"the envelope itself")
        .expect("published");
    assert_eq!(
        std::fs::read(members.join(format!("audit/{m}/{trail}/{:020}.cose", 3))).expect("the file"),
        b"the envelope itself"
    );
    store
        .keep_manifest(&id, 2, "bb22", b"manifest")
        .expect("kept");
    assert!(
        members
            .join(format!("manifests/{m}/current.cose"))
            .is_file()
    );
    assert!(
        members
            .join(format!("manifests/{m}/history/2-bb22.cose"))
            .is_file()
    );
    store.keep_invitation(&id, b"invitation").expect("kept");
    assert!(members.join(format!("invites/{m}.cbor")).is_file());
    store.replace_summary(b"summary").expect("written");
    assert!(members.join("snapshot.cbor").is_file());

    let whole =
        permguard_objects::cbor::encode(&permguard_objects::cbor::Value::Int(7)).expect("an item");
    store.append(1, &whole).expect("added");
    drop(store);
    let journal = members.join("journal.cborseq");
    let before = std::fs::metadata(&journal).expect("the journal").len();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&journal)
        .expect("opens")
        .write_all(&[0x82, 0x01])
        .expect("half an entry");
    let reopened = files::FileMembers::open(&volume, crate::membership::sides::testing::SPACE)
        .expect("reopens");
    assert_eq!(
        std::fs::metadata(&journal).expect("the journal").len(),
        before
    );
    assert_eq!(reopened.entries().expect("reads").len(), 1);
    reopened
        .append(2, &whole)
        .expect("the next entry follows the one kept");
    for (doc, _) in &kept {
        assert_eq!(
            reopened.doc(doc).expect("reads").as_deref(),
            Some(&b"kept"[..]),
            "{doc:?}"
        );
    }
}

/// The file store of a volume, read as a store other instances share: what a second instance of
/// a coordinator reads in the tests of WP-28.6.
struct SharedView(files::FileMembers);

impl MemberStore for SharedView {
    fn entries(&self) -> Result<Vec<permguard_objects::cbor::Value>, MembershipError> {
        self.0.entries()
    }
    fn shared(&self) -> bool {
        true
    }
    fn append(&self, seq: u64, entry: &[u8]) -> Result<(), MembershipError> {
        self.0.append(seq, entry)
    }
    fn replace_summary(&self, summary: &[u8]) -> Result<(), MembershipError> {
        self.0.replace_summary(summary)
    }
    fn keep_manifest(
        &self,
        membership: &[u8; 16],
        epoch: u64,
        digest: &str,
        envelope: &[u8],
    ) -> Result<(), MembershipError> {
        self.0.keep_manifest(membership, epoch, digest, envelope)
    }
    fn keep_invitation(&self, invite: &[u8; 16], invitation: &[u8]) -> Result<(), MembershipError> {
        self.0.keep_invitation(invite, invitation)
    }
    fn doc(&self, doc: &Doc<'_>) -> Result<Option<Vec<u8>>, MembershipError> {
        self.0.doc(doc)
    }
    fn keep(&self, doc: &Doc<'_>, bytes: &[u8]) -> Result<(), MembershipError> {
        self.0.keep(doc, bytes)
    }
    fn change(&self, doc: &Doc<'_>, change: store::Change<'_>) -> Result<(), MembershipError> {
        self.0.change(doc, change)
    }
    fn remove(&self, doc: &Doc<'_>) -> Result<bool, MembershipError> {
        self.0.remove(doc)
    }
    fn list(&self, listing: &store::Listing<'_>) -> Result<Vec<store::Listed>, MembershipError> {
        self.0.list(listing)
    }
    fn checkpoint(
        &self,
        membership: &[u8; 16],
        trail: &str,
        count: u64,
    ) -> Result<Option<Vec<u8>>, MembershipError> {
        self.0.checkpoint(membership, trail, count)
    }
    fn publish_checkpoint(
        &self,
        membership: &[u8; 16],
        trail: &str,
        count: u64,
        envelope: &[u8],
    ) -> Result<(), MembershipError> {
        self.0
            .publish_checkpoint(membership, trail, count, envelope)
    }
}

/// WP-28.6: a member joins through another instance of its coordinator than the one that issued
/// its invitation a moment ago, well within the bound a read of the memberships may lag: the
/// enrollment reads the invitation as the store holds it, and checks.
#[test]
fn an_enrollment_finds_an_invitation_another_instance_just_issued() {
    let c = Host::new("shared-enroll-c");
    let m = Host::new("shared-enroll-m");
    let other = Store::open_in(
        Arc::new(SharedView(
            files::FileMembers::open(c.volume(), crate::membership::sides::testing::SPACE)
                .expect("the volume's store"),
        )),
        None,
    )
    .expect("the other instance opens");
    assert!(
        other
            .invitations(permguard_core::time::unix_now())
            .is_empty()
    );
    let (invitation, token) = invite(&c, Some(m.identity.first_fingerprint().to_owned()));
    let request = request(&c, &m, &invitation, &token, &EXPORTER);
    let verified = m.verified();
    let pending = other
        .check_enroll(
            &c.coordinator(),
            &Enrolling {
                member: &m.member(),
                space: &c.control_space(),
                peer: &verified,
                presentation: &m.presentation(),
                declared_assurance: AssuranceProfile::Production,
                exporter: &EXPORTER,
            },
            &request,
            permguard_core::time::unix_now(),
        )
        .expect("the other instance finds the invitation at once");
    assert_eq!(pending.invite_id, invitation.invite_id);
}

/// WP-28.6: a member's next session reaches another instance than the one its enrollment made
/// the membership on, a moment later: the membership is read at once, not within the bound.
#[test]
fn a_membership_another_instance_just_made_is_found_at_once() {
    let c = Host::new("shared-found-c");
    let m = Host::new("shared-found-m");
    let other = Store::open_in(
        Arc::new(SharedView(
            files::FileMembers::open(c.volume(), crate::membership::sides::testing::SPACE)
                .expect("the volume's store"),
        )),
        None,
    )
    .expect("the other instance opens");
    assert!(other.memberships().is_empty());
    let id = enroll(&c, &m).membership_id;
    let held = other.membership(&id).expect("found at once");
    assert_eq!(held.status, Status::Pending);
}

/// Tenants on the volume (Refused, dropped): a run its coordinator refused `ledger_not_held` is
/// recorded in the Host's own security trail as it is dropped, with its task, its stream, its run
/// and how far it was dropped, under the membership it was shipped in.
#[test]
fn sec_024_a_run_dropped_on_ledger_not_held_is_recorded_in_the_hosts_trail() {
    use crate::audit::record::FactValue;

    let root = crate::api::testing::scratch("dropped-recorded");
    let volume = Volume::claim(
        &root,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("claimed");
    let time = Arc::new(TimeGuard::system(Duration::from_secs(30)));
    let stamp = crate::audit::Stamp::draw(
        volume.id(),
        "9.9.9",
        crate::audit::config_revision(std::iter::empty()),
    )
    .expect("a stamp");
    let engine = Arc::new(
        crate::audit::Engine::open(&volume, stamp, Arc::clone(&time), None).expect("opens"),
    );
    let mutations = crate::operations::mutation::Mutations::open(
        &volume,
        Arc::clone(&engine) as Arc<dyn crate::operations::mutation::Projection>,
        time,
    )
    .expect("the mutation engine opens");
    let stream = "plane/data/tenant/application/profile/native/zone/z1/ledger/l1";
    member::record_dropped(&mutations, &[9; 16], "decisions-ship", stream, "ab12", 7);
    let page = engine
        .read(
            crate::audit::Class::Security,
            crate::audit::HOST,
            &crate::audit::query::Query::default(),
        )
        .expect("read");
    let dropped = page
        .records
        .iter()
        .find(|record| record.action == member::AUDIT_STREAM_DROPPED)
        .expect("the drop is recorded");
    assert_eq!(
        dropped.target.as_deref(),
        Some(uuid_text(&[9; 16]).as_str())
    );
    assert_eq!(dropped.outcome, "ok");
    assert_eq!(
        dropped.facts.get("stream"),
        Some(&FactValue::Text(stream.to_owned()))
    );
    assert_eq!(
        dropped.facts.get("task"),
        Some(&FactValue::Text("decisions-ship".to_owned()))
    );
    assert_eq!(
        dropped.facts.get("run"),
        Some(&FactValue::Text("ab12".to_owned()))
    );
    assert_eq!(dropped.facts.get("through"), Some(&FactValue::Uint(7)));
    let _ = std::fs::remove_dir_all(root);
}

/// The fences of one tenant, as a test sets them.
struct OneFence(Mutex<permguard_core::fence::FenceState>);

impl crate::composition::TenantFences for OneFence {
    fn state(
        &self,
        tenant: permguard_core::identifier::Tenant,
    ) -> Result<permguard_core::fence::FenceState, String> {
        Ok(
            if tenant == permguard_core::identifier::Tenant::Application {
                *self.0.lock().expect("held")
            } else {
                permguard_core::fence::FenceState::Open
            },
        )
    }
}

/// SEC-039, SEC-038 (Tenants: under `deleting` "no new grant, request, approval or membership
/// naming the tenant"; under `suspended` nothing but reads, audit, `gc` and the fence): a new
/// invitation, enrollment or approval whose selector, or a task's, names a tenant whose fence is
/// not `open` is refused `tenant_fenced`; one that names no tenant, or another, is taken; a
/// coordinator whose fences cannot be read takes nothing naming a tenant.
#[test]
fn sec_039_no_new_invitation_enrollment_or_approval_names_a_fenced_tenant() {
    use permguard_core::fence::FenceState;

    let (c, m) = (Host::new("fenced-c"), Host::new("fenced-m"));
    let fence = Arc::new(OneFence(Mutex::new(FenceState::Open)));
    let gate = Arc::new(crate::composition::FenceGate::default());
    gate.fill(Arc::clone(&fence) as Arc<dyn crate::composition::TenantFences>)
        .expect("filled");
    c.store.hold_fences(gate);
    let zone = "plane/data/tenant/application/profile/native/zone/z1/*";
    let other = "plane/data/tenant/0198f2aa-0000-7000-8000-000000000099/profile/native/zone/z1/*";
    let invite = |selector: &str| {
        c.store.invite(
            &Applying::for_tests(7),
            NewInvite {
                selector: Selector::parse(selector).expect("a selector"),
                tasks: vec![decisions(selector)],
                expires: None,
                expected_fingerprint: None,
                min_assurance: None,
                groups: None,
                name: None,
            },
            "operator",
            permguard_core::time::unix_now(),
        )
    };
    let id = enroll(&c, &m).membership_id;
    let approve = |selector: &str| {
        c.store.check_approve(
            &c.coordinator(),
            &capabilities(),
            &id,
            Some(&Narrow {
                selector: Selector::parse(selector).expect("a selector"),
                tasks: vec![decisions(selector)],
                groups: None,
                name: None,
            }),
            None,
            &offered_nothing(),
            None,
            permguard_core::time::unix_now(),
        )
    };
    for state in [FenceState::Suspended, FenceState::Deleting] {
        *fence.0.lock().expect("held") = state;
        assert!(
            matches!(invite(zone), Err(MembershipError::Fenced(_))),
            "an invitation under `{state}`"
        );
        assert!(
            matches!(approve(zone), Err(MembershipError::Fenced(_))),
            "an approval under `{state}`"
        );
        assert_eq!(
            service::code_of(&approve(zone).expect_err("refused")),
            permguard_core::codes::iam::TENANT_FENCED
        );
        // Another tenant's selector, and one that names no tenant, are taken.
        invite(other).expect("another tenant is not fenced");
        invite("plane/data/*").expect("a selector naming no tenant names none");
        approve(other).expect("another tenant's approval");
    }
    *fence.0.lock().expect("held") = FenceState::Open;
    invite(zone).expect("an open tenant takes an invitation");
    approve(zone).expect("and an approval");

    // A Plane declared it keeps the fences and has not filled the gate: nothing naming a
    // tenant is taken unchecked.
    let awaiting = Arc::new(crate::composition::FenceGate::default());
    awaiting.claim_for_tests();
    c.store.hold_fences(awaiting);
    assert!(matches!(invite(zone), Err(MembershipError::Unavailable(_))));
    invite("plane/data/*").expect("a selector naming no tenant needs no fence");
}

/// SEC-003 (Revocation, Host compromised: "refuse every enrollment of it"): a Host the Authority
/// Plane revoked enrolls nowhere, whatever invitation it holds.
#[test]
fn sec_003_a_revoked_host_enrolls_nowhere() {
    let (c, m) = (Host::new("revoked-enroll-c"), Host::new("revoked-enroll-m"));
    let (invitation, token) = invite_for(&c, &m);
    let request = request(&c, &m, &invitation, &token, &EXPORTER);
    let verified = m.verified();
    let check = || {
        c.store.check_enroll(
            &c.coordinator(),
            &Enrolling {
                member: &m.member(),
                space: &c.control_space(),
                peer: &verified,
                presentation: &m.presentation(),
                declared_assurance: AssuranceProfile::Production,
                exporter: &EXPORTER,
            },
            &request,
            permguard_core::time::unix_now(),
        )
    };
    check().expect("enrolls before its revocation");
    c.store.hold_revoked_hosts(
        &BTreeSet::from([m.identity.host_id()]),
        permguard_core::time::unix_now(),
    );
    assert!(matches!(check(), Err(MembershipError::Enrollment(_))));
}
