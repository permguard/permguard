// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A coordinator restored `dr` on `postgresql-s3` re-anchors its memberships' chains (BUG-0199;
//! D-652; `req1-iam-community.md` Restore and clone, One semantics on both backends): the restore
//! marker the database keeps is what every side of the Host's memberships opens with, through the
//! one function the composition calls (`permguard_host::restore::anchor`), and the first revision
//! of a membership since the restore names the restore's plan and the boot id the snapshot
//! recorded, its epoch leaping past any its member may hold; the next one is an ordinary successor.
//!
//! The tests need a PostgreSQL server: `scripts/test-postgres.sh` sets one up.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use permguard_core::KeyManager as _;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::Selector;
use permguard_host::identity::{self, Identity, Suite};
use permguard_host::keys::ring::{HOST_OPERATIONS, Policy, Ring};
use permguard_host::membership::record::{EnrollRequest, Limits, Role, Status, Task, TaskType};
use permguard_host::membership::{
    self, Capabilities, Coordinator, Enrolling, NewInvite, Offered, REANCHOR_EPOCHS, Store,
};
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{Applied, Applying, Begin, Engine, Failure};
use permguard_host::restore::{Marker, Mode, RestoreStore as _};
use permguard_host::storage::volume::Volume;
use permguard_postgres::testing::{scratch, server};
use permguard_postgres::{Database, members::PostgresMembers};

const EXPORTER: [u8; 32] = [0xE1; 32];
/// The member's Data Plane, and its space.
const DATA_PLANE: &str = "permguard://localhost/global/local/data-plane/local";
const DATA_SPACE: [u8; 16] = [0xD1; 16];
/// The Control Plane that coordinates.
const CONTROL_PLANE: &str = "permguard://localhost/global/local/control-plane/billing";

fn identifier(text: &str) -> permguard_core::identifier::Identifier {
    permguard_core::identifier::Identifier::parse(text).expect("an identifier")
}

/// A Host's identity and rings, on a volume of its own: what signs a coordinator's manifests or a
/// member's request.
struct Host {
    root: std::path::PathBuf,
    _volume: Volume,
    identity: Arc<Identity>,
    rings: Vec<Arc<Ring>>,
}

impl Host {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "permguard-postgres-reanchor-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let provider: Arc<dyn permguard_host::keys::KeyProvider> =
            Arc::new(permguard_host::keys::FileKeyProvider::new(
                identity::directories(&volume).expect("the identity").1,
            ));
        let now = permguard_core::time::unix_now();
        let identity = Arc::new(
            Identity::provision(&volume, provider, Suite::Ed25519Sha256V1, now, now * 1000)
                .expect("provisioned"),
        );
        let time = Arc::new(permguard_host::time::TimeGuard::system(
            Duration::from_secs(30),
        ));
        let rings = [
            HOST_OPERATIONS,
            permguard_host::keys::ring::testing::CONTROL_ATTEST,
            permguard_host::keys::ring::testing::DATA_ATTEST,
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
        Self {
            root,
            _volume: volume,
            identity,
            rings,
        }
    }

    fn coordinator(&self) -> Coordinator<'_> {
        Coordinator {
            identity: &self.identity,
            rings: &self.rings,
        }
    }

    /// This Host's Data Plane space as a session's registration names it.
    fn member(&self) -> permguard_host::session::Member {
        permguard_host::session::Member {
            identifier: identifier(DATA_PLANE),
            host_id: self.identity.host_id(),
            plane_id: DATA_SPACE,
            boot_id: self.identity.boot_id(),
        }
    }

    /// This Host's Data Plane space as a membership's member.
    fn space_ref(&self) -> membership::record::SpaceRef {
        membership::record::SpaceRef {
            identifier: identifier(DATA_PLANE),
            host_id: self.identity.host_id(),
            plane_id: DATA_SPACE,
            epoch: self.identity.epoch(),
            fingerprint: self.identity.first_fingerprint().to_owned(),
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn decisions() -> Task {
    Task {
        version: 1,
        task_id: "decisions".to_owned(),
        task_type: TaskType::DecisionsShip,
        selector: Selector::parse("plane/data/*").expect("a selector"),
        resource_types: vec!["decision".to_owned()],
        required: true,
        limits: Limits {
            max_body_bytes: 1 << 20,
            max_concurrency: 4,
            max_rate_per_minute: 600,
            max_batch_records: 1000,
            retention_seconds: 30 * 86_400,
        },
        assurance_requirements: Vec::new(),
    }
}

/// Runs `write` as an operation of the membership domain on `engine`, and answers what it wrote.
fn operate<T>(
    engine: &dyn Engine,
    (operation, action): (&'static str, &'static str),
    write: impl Fn(&Applying<'_>) -> Result<T, membership::MembershipError>,
) -> T {
    let written = std::cell::RefCell::new(None);
    engine
        .run(
            Begin {
                domain: membership::DOMAIN,
                operation,
                action,
                initiator: Initiator::System("test".to_owned()),
                request: None,
                target: None,
            },
            |applying| {
                let value = write(applying).map_err(|error| Failure::Refused(error.to_string()))?;
                *written.borrow_mut() = Some(value);
                Ok::<_, Failure<String>>(Applied {
                    revision: 1,
                    target: None,
                    value: (),
                })
            },
        )
        .expect("applied");
    written.into_inner().expect("written")
}

/// The coordinator side of a space on `database`, opened as a start opens it: with the anchor of
/// the `dr` its restore marker holds, through the function the composition calls.
fn side(database: &Database) -> Arc<Store> {
    let anchor = permguard_host::restore::anchor(
        &permguard_postgres::host_state::SharedRestore::new(database.clone(), "test"),
    )
    .expect("the marker reads");
    Store::open_in(
        Arc::new(PostgresMembers::new(
            database.clone(),
            permguard_host::membership::sides::testing::SPACE,
        )),
        anchor,
    )
    .expect("the side opens")
}

#[test]
fn a_dr_re_anchors_each_coordinated_membership_at_its_first_revision_on_postgresql() {
    let Some(server) =
        server("a_dr_re_anchors_each_coordinated_membership_at_its_first_revision_on_postgresql")
    else {
        return;
    };
    let scratch = scratch(&server);
    let database = Database::clone(&scratch.database);
    let engine = permguard_postgres::testing::engine(database.clone());
    let (c, m) = (Host::new("coordinator"), Host::new("member"));
    let now = permguard_core::time::unix_now();

    // A coordinated membership, active at epoch 1, as the snapshot holds it.
    let store = side(&database);
    let (invitation, token) = operate(
        &engine,
        (membership::INVITE, membership::AUDIT_INVITED),
        |applying| {
            store.invite(
                applying,
                NewInvite {
                    selector: Selector::parse("plane/data/*").expect("a selector"),
                    tasks: vec![decisions()],
                    expires: None,
                    expected_fingerprint: Some(m.identity.first_fingerprint().to_owned()),
                    min_assurance: Some(AssuranceProfile::Production),
                    groups: None,
                    name: None,
                },
                "operator",
                now,
            )
        },
    );
    let verified = identity::verify_published(
        &m.identity.document(),
        &m.identity.successions(),
        m.identity.first_public_key(),
    )
    .expect("verifies");
    let presentation = permguard_host::session::record::Presentation {
        document: m.identity.document(),
        successions: m.identity.successions(),
        first_public_key: m.identity.first_public_key().to_vec(),
    }
    .encode()
    .expect("a presentation");
    let capabilities = Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator);
    let member_capabilities = TaskType::ALL
        .into_iter()
        .fold(Capabilities::default(), |held, task| {
            held.declare(task, Role::Coordinator)
                .declare(task, Role::Member)
        })
        .list();
    let pending = store
        .check_enroll(
            &c.coordinator(),
            &Enrolling {
                member: &m.member(),
                space: &permguard_host::spaces::Space::new(
                    permguard_host::membership::sides::testing::SPACE,
                    identifier(CONTROL_PLANE),
                )
                .expect("a space"),
                peer: &verified,
                presentation: &presentation,
                declared_assurance: AssuranceProfile::Production,
                exporter: &EXPORTER,
            },
            &EnrollRequest {
                endpoints: None,
                capabilities: member_capabilities,
                invite_id: invitation.invite_id,
                token_proof: membership::token_proof(
                    &token,
                    &c.identity.host_id(),
                    &m.identity.host_id(),
                    &EXPORTER,
                ),
                selector: Selector::parse("plane/data/*").expect("a selector"),
                tasks: vec![decisions()],
                member: m.space_ref(),
                ring_statements: vec![
                    membership::statement_of(
                        m.rings
                            .iter()
                            .find(|ring| {
                                ring.id() == permguard_host::keys::ring::testing::DATA_ATTEST
                            })
                            .expect("the ring"),
                    )
                    .expect("a statement"),
                ],
                groups: None,
                name: None,
                authority: None,
            },
            now,
        )
        .expect("the enrollment checks");
    operate(
        &engine,
        (membership::ENROLL, membership::AUDIT_ENROLLED),
        |applying| store.enroll(applying, &pending, now),
    );
    let id = pending.membership_id;
    let appraisal = membership::appraisal::Appraisal::default();
    let offered = Offered {
        appraisal: &appraisal,
        approvals: &[],
        evidence: &[],
        principal: "operator",
    };
    let (manifest, _, _) = store
        .check_approve(
            &c.coordinator(),
            &capabilities,
            &id,
            None,
            None,
            &offered,
            None,
            now,
        )
        .expect("approvable");
    operate(
        &engine,
        (membership::APPROVE, membership::AUDIT_APPROVED),
        |applying| {
            store
                .approve(applying, &c.coordinator(), &manifest, now)
                .map(|_| ())
        },
    );
    assert_eq!(store.membership(&id).expect("held").epoch(), 1);

    // Unrestored, a revision is the exact successor.
    let ordinary = side(&database)
        .check_successor(&c.coordinator(), &id, Status::Suspended, None, now)
        .expect("a successor");
    assert_eq!(ordinary.epoch, 2);
    assert_eq!(ordinary.restore, None);

    // The database restored `dr`: its marker, as the restore's run writes it.
    let marker = Marker {
        mode: Mode::Dr,
        at: now + 1,
        generation: 7,
        previous_boot_id: [0xB0; 16],
        plan_id: [0xA1; 16],
        awaiting: Vec::new(),
        settled: Vec::new(),
    };
    permguard_postgres::host_state::SharedRestore::new(database.clone(), "restore")
        .store(&marker)
        .expect("marked");

    // A start of the restored Host: its first revision re-anchors the chain on the restore.
    let restored = side(&database);
    let later = now + 5;
    let reanchor = restored
        .check_successor(&c.coordinator(), &id, Status::Suspended, None, later)
        .expect("a successor");
    assert_eq!(reanchor.epoch, 1 + REANCHOR_EPOCHS);
    let anchor = reanchor.restore.clone().expect("it names the restore");
    assert_eq!(anchor.plan_id, marker.plan_id);
    assert_eq!(anchor.previous_boot_id, marker.previous_boot_id);
    assert_eq!(anchor.at, marker.at);
    operate(
        &engine,
        (membership::SUSPEND, membership::AUDIT_SUSPENDED),
        |applying| {
            restored
                .transition(applying, &c.coordinator(), &reanchor, later)
                .map(|_| ())
        },
    );

    // The next revision, on any instance, is an ordinary successor again.
    let next = side(&database)
        .check_successor(&c.coordinator(), &id, Status::Active, None, later + 1)
        .expect("a successor");
    assert_eq!(next.epoch, reanchor.epoch + 1);
    assert_eq!(next.restore, None);

    // A clone keeps no membership to re-anchor, a forensic restore serves none: neither anchors.
    for mode in [Mode::Clone, Mode::Forensic] {
        assert_eq!(
            Marker {
                mode,
                ..marker.clone()
            }
            .anchor(),
            None
        );
    }
}
