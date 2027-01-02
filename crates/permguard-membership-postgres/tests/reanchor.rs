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

use permguard_host::membership::contracts::DECISIONS_SHIP;
use std::sync::Arc;
use std::time::Duration;

use permguard_core::KeyManager as _;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::Selector;
use permguard_host::identity::{self, Identity, Suite};
use permguard_host::keys::ring::{Policy, Ring};
use permguard_host::membership::record::EnrollRequest;
use permguard_host::membership::{self, Coordinator, Enrolling, Offered, Store};
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{Applied, Applying, Begin, Engine, Failure};
use permguard_host::restore::{Marker, Mode, RestoreStore as _};
use permguard_host_core::manifest::{Limits, REANCHOR_EPOCHS, Role, SpaceRef, Status, Task};
use permguard_host_core::rings::HOST_OPERATIONS;
use permguard_host_core::storage::volume::Volume;
use permguard_host_postgres::testing::{engine_recording, scratch_for, server};
use permguard_membership_postgres::SCHEMA;
use permguard_membership_postgres::members::PostgresMembers;
use permguard_postgres::Database;

/// The member's Data Plane, and its space.
const DATA_PLANE: &str = "permguard://cluster.local/global/local-region/platform/data-plane/local";
const DATA_SPACE: [u8; 16] = [0xD1; 16];
/// The Control Plane that coordinates.
const CONTROL_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/billing";

fn identifier(text: &str) -> permguard_core::identifier::PermguardId {
    permguard_core::identifier::PermguardId::parse(text).expect("an identifier")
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
        let provider: Arc<dyn permguard_host_core::keys::KeyProvider> =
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
    fn space_ref(&self) -> SpaceRef {
        SpaceRef {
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
        task_type: DECISIONS_SHIP.task_type,
        provider: Role::Member,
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
        &permguard_host_postgres::host_state::SharedRestore::new(database.clone(), "test"),
    )
    .expect("the marker reads");
    Store::open_in(
        Arc::new(PostgresMembers::new(
            database.clone(),
            permguard_host::membership::sides::testing::SPACE,
        )),
        std::sync::Arc::new(permguard_host::membership::contracts::testing::known()),
        anchor,
    )
    .expect("the side opens")
}

/// A membership `c` coordinates on `store` for `m`'s Data Plane, under a manual grant of its
/// own, approved: active at epoch 1.
fn approved(engine: &dyn Engine, store: &Store, c: &Host, m: &Host, now: u64) -> [u8; 16] {
    let coordinating = permguard_host::spaces::Space::new(
        permguard_host::membership::sides::testing::SPACE,
        identifier(CONTROL_PLANE),
    )
    .expect("a space");
    let maker = permguard_core::authz::Principal::identified(
        "permguard://cluster.local/global/local-region/platform/authority-plane",
        identifier(
            "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/mario",
        ),
    );
    let grant = store
        .check_grant(
            &coordinating,
            membership::grants::NewGrant {
                parent: None,
                admits: membership::record::Admits::parse(
                    "permguard://cluster.local/global/local-region/platform/data-plane/",
                )
                .expect("a prefix"),
                selector: Selector::parse("plane/data/*").expect("a selector"),
                tasks: vec![decisions()],
                approval: membership::record::Approval::Manual,
                auto_approve_limit: None,
                max_instances: None,
                max_depth: None,
                expires: None,
                min_assurance: Some(AssuranceProfile::Production),
            },
            &maker,
            now,
        )
        .expect("the grant checks");
    operate(
        engine,
        (membership::GRANT, membership::AUDIT_GRANTED),
        |applying| store.record_grant(applying, &grant, now),
    );
    let verified = permguard_host_core::published::verify_published(
        &m.identity.document(),
        &m.identity.successions(),
        m.identity.first_public_key(),
    )
    .expect("verifies");
    let presentation = permguard_host_core::published::Presentation {
        document: m.identity.document(),
        successions: m.identity.successions(),
        first_public_key: m.identity.first_public_key().to_vec(),
    }
    .encode()
    .expect("a presentation");
    let contracts = permguard_host::membership::contracts::testing::acting([(
        DECISIONS_SHIP.task_type,
        Role::Coordinator,
    )]);
    let (pending, _) = store
        .check_join(
            &c.coordinator(),
            &Enrolling {
                member: &m.member(),
                space: &coordinating,
                peer: &verified,
                presentation: &presentation,
                declared_assurance: AssuranceProfile::Production,
            },
            &EnrollRequest {
                endpoints: None,
                capabilities: permguard_host::membership::contracts::testing::all().taken(),
                member: m.space_ref(),
                authority: None,
            },
            now,
        )
        .expect("the join checks")
        .new
        .remove(0);
    operate(
        engine,
        (membership::ENROLL, membership::AUDIT_ENROLLED),
        |applying| store.enroll(applying, std::slice::from_ref(&pending), now),
    );
    let id = pending.membership_id;
    let appraisal = membership::appraisal::Appraisal::default();
    let offered = Offered {
        appraisal: &appraisal,
        approvals: &[],
        evidence: &[],
        principal: "operator",
        issuer: None,
    };
    let (manifest, _) = store
        .check_approve(
            &c.coordinator(),
            &contracts,
            &id,
            None,
            None,
            &offered,
            None,
            now,
        )
        .expect("approvable");
    operate(
        engine,
        (membership::APPROVE, membership::AUDIT_APPROVED),
        |applying| {
            store
                .approve(applying, &c.coordinator(), &manifest, now)
                .map(|_| ())
        },
    );
    id
}

#[test]
fn a_dr_re_anchors_each_coordinated_membership_at_its_first_revision_on_postgresql() {
    let Some(server) =
        server("a_dr_re_anchors_each_coordinated_membership_at_its_first_revision_on_postgresql")
    else {
        return;
    };
    let scratch = scratch_for(&server, 8, &[SCHEMA]);
    let database = Database::clone(&scratch.database);
    let engine = engine_recording(
        database.clone(),
        permguard_host::membership::actions::ACTIONS,
    );
    let (c, m) = (Host::new("coordinator"), Host::new("member"));
    let now = permguard_core::time::unix_now();

    // A coordinated membership, active at epoch 1, as the snapshot holds it.
    let store = side(&database);
    let id = approved(&engine, &store, &c, &m, now);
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
        plans: Vec::new(),
        audit_plane: None,
    };
    permguard_host_postgres::host_state::SharedRestore::new(database.clone(), "restore")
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

/// SEC-027, SEC-010 and SEC-042 (Restore and clone: Community registers every mutation under
/// `members.grant`, `members.approve`, `members.revoke`): every change of a coordinating side is
/// numbered by its space's `security_seq` and recorded whole, so a side restored from a snapshot
/// taken before a suspension and a grant's revocation gets both back from the records, on
/// PostgreSQL as on a volume; replayed twice, nothing more is written.
#[test]
fn sec_027_and_sec_010_a_restored_coordinator_gets_back_the_membership_changes_after_its_snapshot_on_postgresql()
 {
    let Some(server) = server(
        "sec_027_and_sec_010_a_restored_coordinator_gets_back_the_membership_changes_after_its_snapshot_on_postgresql",
    ) else {
        return;
    };
    let scratch = scratch_for(&server, 8, &[SCHEMA]);
    let database = Database::clone(&scratch.database);
    let engine = membership::security::testing::Recording::new(Arc::new(engine_recording(
        database.clone(),
        permguard_host::membership::actions::ACTIONS,
    )));
    let numbered: Arc<dyn Engine> = engine.clone();
    let (c, m) = (Host::new("replay-coordinator"), Host::new("replay-member"));
    let now = permguard_core::time::unix_now();
    let store = side(&database);
    store.number_security(
        Arc::clone(&numbered),
        permguard_host::membership::sides::testing::SPACE,
    );
    let id = approved(numbered.as_ref(), &store, &c, &m, now);
    let grant = store.membership(&id).expect("held").request.grant_id;

    // The snapshot: the side's journal as it stood, in another space of the database, and the
    // records numbered up to it.
    const SNAPSHOT: permguard_host_core::ids::PlaneId =
        permguard_host_core::ids::PlaneId::from_bytes([0x5A; 16]);
    let snapshot = PostgresMembers::new(database.clone(), SNAPSHOT);
    use permguard_host::membership::store::MemberStore as _;
    let kept = PostgresMembers::new(
        database.clone(),
        permguard_host::membership::sides::testing::SPACE,
    )
    .entries()
    .expect("the journal reads");
    for (index, entry) in kept.iter().enumerate() {
        snapshot
            .append(
                index as u64 + 1,
                &permguard_objects::cbor::encode(entry).expect("encodes"),
            )
            .expect("kept in the snapshot");
    }
    let watermark = engine.records().len();
    assert_eq!(
        watermark, 3,
        "the grant, the enrollment and the approval, each numbered"
    );

    // After the snapshot: the membership suspended, then its grant revoked.
    let suspended = store
        .check_successor(&c.coordinator(), &id, Status::Suspended, None, now + 1)
        .expect("a successor");
    operate(
        numbered.as_ref(),
        (membership::SUSPEND, membership::AUDIT_SUSPENDED),
        |applying| {
            store
                .transition(applying, &c.coordinator(), &suspended, now + 1)
                .map(|_| ())
        },
    );
    operate(
        numbered.as_ref(),
        (membership::GRANT_REVOKE, membership::AUDIT_GRANT_REVOKED),
        |applying| {
            store.change_grant(
                applying,
                &grant,
                membership::grants::GrantChange::Revoke,
                now + 2,
            )
        },
    );
    let records = engine.records();
    let numbers: Vec<u64> = records.iter().map(|(number, _)| number.number()).collect();
    assert_eq!(
        numbers,
        [1, 2, 3, 4, 5],
        "one number per operation, none missing"
    );

    // Restored from the snapshot, the side serves the membership active and its grant: what a
    // `dr` would bring back without the records.
    let restored = || {
        Store::open_in(
            Arc::new(PostgresMembers::new(database.clone(), SNAPSHOT)),
            std::sync::Arc::new(permguard_host::membership::contracts::testing::known()),
            None,
        )
        .expect("the snapshot opens")
    };
    assert_eq!(
        restored().membership(&id).expect("held").status,
        Status::Active
    );
    let past: Vec<_> = records[watermark..]
        .iter()
        .map(|(_, bytes)| membership::security::decode_recorded(bytes).expect("a record decodes"))
        .collect();
    let past: Vec<_> = past.iter().map(|recorded| (recorded, true)).collect();
    let before = snapshot.entries().expect("reads").len();
    membership::security::reconcile_recorded(&snapshot, &past).expect("replayed");
    assert_eq!(snapshot.entries().expect("reads").len(), before + 2);
    let after = restored();
    assert_eq!(
        after.membership(&id).expect("held").status,
        Status::Suspended
    );
    assert_eq!(
        after.grant(&grant).expect("held").status,
        membership::grants::GrantStatus::Revoked
    );
    assert_eq!(
        after.membership(&id).expect("held").revision,
        store.membership(&id).expect("held").revision
    );
    // Run again: every entry is held already, nothing is written.
    membership::security::reconcile_recorded(&snapshot, &past).expect("replayed");
    assert_eq!(snapshot.entries().expect("reads").len(), before + 2);
}
