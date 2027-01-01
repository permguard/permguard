// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The audit trails kept on PostgreSQL, their sealed days settled to S3 (iteration 03,
//! WP-27.4): a settled day reads as it did, a trail copied out of the two verifies offline as
//! one of a volume does, and a day retention deletes takes its object with it.
//!
//! The tests need both servers, as `permguard_host_postgres::testing` and `permguard_s3::testing`
//! say, and are skipped without them.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::identifier::HostId;
use permguard_core::{AuditEvent, Subject};
use permguard_host::audit::checkpoint::Keys;
use permguard_host::audit::lag::ShipLag;
use permguard_host::audit::record::{AuditRecord, genesis};
use permguard_host::audit::store::{Trails, export};
use permguard_host::audit::{Class, Engine, HOST, Stamp, ship, trail, verify};
use permguard_host::keys::ring::{Policy, Ring};
use permguard_host::refusal::Refusal;
use permguard_host::time::{ManualClock, ManualMonotonic, TimeGuard};
use permguard_host_core::rings::HOST_OPERATIONS;
use permguard_host_core::storage::Dir;
use permguard_host_core::storage::volume::Volume;
use permguard_host_postgres::testing::{scratch, server};
use permguard_host_postgres_s3::{Connected, trails};
use permguard_objects::digest::Digest;

/// 2026-11-20T12:00:00Z.
const DAY_1: u64 = 1_795_176_000;
const DAY: u64 = 86_400;

fn record(at: u64, target: &str) -> AuditRecord {
    AuditRecord {
        trail: format!("security:{HOST}"),
        seq: 0,
        operation_id: None,
        phase: None,
        host_id: HostId::from_bytes([1; 16]),
        boot_id: [2; 16],
        plane_id: None,
        component: "host".to_owned(),
        action: "server.start".to_owned(),
        principal: "system:test".to_owned(),
        issuer: None,
        resource: HOST.to_owned(),
        target: Some(target.to_owned()),
        outcome: "ok".to_owned(),
        facts: BTreeMap::new(),
        build: "9.9.9".to_owned(),
        config_revision: Digest::compute(b"settings"),
        at,
        monotonic_offset: 0,
        previous: genesis(),
        audit_plane: None,
        key: None,
    }
}

/// The `host.operations` ring of a scratch volume, which signs the checkpoints, and the keys an
/// operator would export of it.
fn ring(root: &std::path::Path) -> (Arc<Ring>, Keys) {
    use permguard_core::KeyManager as _;

    let volume = Volume::claim(root, AssuranceProfile::Development).expect("claimed");
    let ring = Arc::new(
        Ring::open(
            &volume,
            HOST_OPERATIONS,
            permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
            Policy {
                publish_ahead: Duration::from_secs(600),
                rotate_every: Duration::from_secs(3650 * DAY),
                retain: Duration::from_secs(3650 * DAY),
            },
            Arc::new(TimeGuard::system(Duration::from_secs(30))),
        )
        .expect("the ring opens"),
    );
    ring.maintain().expect("the first key");
    let directory = permguard_host::keys::ring::directory(&volume, HOST_OPERATIONS)
        .expect("the ring's directory");
    let document = permguard_host::keys::ring::export(directory.path()).expect("the keys export");
    (ring, Keys::from_document(&document).expect("the keys read"))
}

#[test]
fn sealed_days_settle_to_s3_and_the_trail_verifies_offline() {
    let test = "sealed_days_settle_to_s3_and_the_trail_verifies_offline";
    let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test)) else {
        return;
    };
    let database = scratch(&server);
    let root = std::env::temp_dir().join(format!("permguard-s3-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (ring, keys) = ring(&root.join("volume"));
    let trails = trails(&Connected {
        database: (*database.database).clone(),
        bucket: bucket.clone(),
    });

    // Three days of records, the first two sealed when the third starts.
    // A day kept: the first day is past it once the third begins.
    let retention = Some(Duration::from_secs(DAY));
    let mut targets = 0;
    for day in 0..3u64 {
        for _ in 0..3 {
            targets += 1;
            trails
                .hold(Class::Security, HOST, retention, &mut |trail| {
                    let new_day = trail
                        .append(record(DAY_1 + day * DAY + targets, &format!("t{targets}")))
                        .expect("appended");
                    if new_day {
                        let today = trail.last_day().expect("a day").to_owned();
                        trail
                            .seal_before(
                                &today,
                                ring.as_ref(),
                                HostId::from_bytes([1; 16]),
                                DAY_1 + day * DAY,
                            )
                            .expect("sealed");
                    }
                    true
                })
                .expect("held");
        }
    }
    let view = trails
        .view(Class::Security, HOST)
        .expect("answered")
        .expect("held");
    let days = view.days().expect("days");
    assert_eq!(days.len(), 3);
    let before: Vec<Vec<u8>> = days
        .iter()
        .map(|day| view.day(day).expect("read"))
        .collect();

    // The two sealed days go to the bucket; the day still written stays in its rows.
    assert_eq!(trails.settle().expect("settled"), 2);
    assert_eq!(
        trails.settle().expect("settled again"),
        0,
        "a day settles once"
    );
    let digest = trail::resource_digest(HOST);
    let mut objects: Vec<String> = bucket
        .list("")
        .expect("listed")
        .into_iter()
        .map(|object| object.key)
        .collect();
    objects.sort();
    assert_eq!(
        objects,
        [
            format!("audit/trails/security/{digest}/{}", days[0]),
            format!("audit/trails/security/{digest}/{}", days[1]),
        ]
    );
    let rows: i64 = database
        .database
        .write(|unit| {
            Ok(unit
                .query_one("SELECT count(*) FROM permguard_audit_records", &[])?
                .get(0))
        })
        .expect("counted");
    assert_eq!(rows, 3, "only the open day's records are rows");
    let after: Vec<Vec<u8>> = days
        .iter()
        .map(|day| view.day(day).expect("read"))
        .collect();
    assert_eq!(after, before, "a settled day reads as it did");
    for day in &days {
        permguard_host::audit::suite::reads_from_every_place(view.as_ref(), day);
    }

    // Copied out of the two, the trail verifies as one of a volume does.
    let copied = root.join("copied");
    std::fs::create_dir_all(&copied).expect("a directory");
    let into = Dir::open(&copied).expect("opened");
    assert_eq!(export(&trails, &into).expect("exported"), 1);
    let today = trail::period_of(&days[2]);
    let report = verify::verify_trail_on(
        &trail::directory(&into, Class::Security, HOST, false).expect("the trail"),
        Class::Security,
        &digest,
        &keys,
        &today,
    );
    assert!(report.problems.is_empty(), "{report:?}");
    assert_eq!(report.records, 9);
    assert_eq!(report.checkpoints, 2);
    assert_eq!(
        report.sealed_through.as_deref(),
        Some(trail::period_of(&days[1]).as_str())
    );

    // Retention deletes the oldest sealed day; its object goes at the next settlement.
    let mut anchored = None;
    trails
        .hold(Class::Security, HOST, retention, &mut |trail| {
            anchored = trail.prune(&days[2], None).expect("pruned");
            true
        })
        .expect("held");
    let anchor = anchored.expect("a day past the retention went");
    assert_eq!(view.days().expect("days"), days[1..]);
    assert_eq!(trails.settle().expect("settled"), 1);
    assert_eq!(
        bucket
            .list("")
            .expect("listed")
            .into_iter()
            .map(|object| object.key)
            .collect::<Vec<_>>(),
        [format!("audit/trails/security/{digest}/{}", days[1])]
    );
    assert_eq!(trail::anchor(view.as_ref()).expect("read"), Some(anchor));
    let _ = std::fs::remove_dir_all(root);
}

/// A space's trails are kept under its plane id, as a volume keeps them under
/// `spaces/<plane_id>/audit/` (`req1-iam-community.md` Host Space Capabilities, Tenants on the
/// volume): a record of the Plane a space runs names its space, its rows carry the space's plane
/// id and its settled days rest below it in the bucket; the Host's own stay apart, under the nil
/// plane id, and one space's trail is never read as the Host's.
#[test]
fn a_space_s_trails_are_kept_and_settled_under_its_plane_id() {
    let test = "a_space_s_trails_are_kept_and_settled_under_its_plane_id";
    let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test)) else {
        return;
    };
    let database = scratch(&server);
    let root =
        std::env::temp_dir().join(format!("permguard-s3-space-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (ring, _) = ring(&root.join("volume"));
    let space = [7u8; 16];
    database
        .database
        .write(|unit| {
            unit.execute(
                "INSERT INTO permguard_spaces (plane_id, kind, identifier) VALUES ($1, $2, $3)",
                &[
                    &space.as_slice(),
                    &"authority-plane",
                    &"permguard://acme.com/global/eu-west-1/platform/authority-plane",
                ],
            )
        })
        .expect("a space");
    let trails = trails(&Connected {
        database: (*database.database).clone(),
        bucket: bucket.clone(),
    });
    let resource = "plane/authority";
    assert_eq!(trails.space_of(resource), Some(space));
    assert_eq!(trails.space_of(HOST), None, "the Host's own names no space");

    let in_space = |at: u64, target: &str| AuditRecord {
        trail: format!("security:{resource}"),
        plane_id: Some(space),
        component: "authority-plane".to_owned(),
        resource: resource.to_owned(),
        ..record(at, target)
    };
    for day in 0..2u64 {
        trails
            .hold(Class::Security, resource, None, &mut |trail| {
                let new_day = trail
                    .append(in_space(DAY_1 + day * DAY, &format!("s{day}")))
                    .expect("appended");
                if new_day {
                    let today = trail.last_day().expect("a day").to_owned();
                    trail
                        .seal_before(
                            &today,
                            ring.as_ref(),
                            HostId::from_bytes([1; 16]),
                            DAY_1 + day * DAY,
                        )
                        .expect("sealed");
                }
                true
            })
            .expect("held");
    }
    trails
        .hold(Class::Security, HOST, None, &mut |trail| {
            trail.append(record(DAY_1, "h")).expect("appended");
            true
        })
        .expect("held");
    let kept: Vec<(Vec<u8>, String)> = database
        .database
        .write(|unit| {
            Ok(unit
                .query(
                    "SELECT plane_id, resource FROM permguard_audit_trails ORDER BY resource",
                    &[],
                )?
                .into_iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect())
        })
        .expect("read");
    assert_eq!(
        kept,
        [
            (vec![0; 16], HOST.to_owned()),
            (space.to_vec(), resource.to_owned()),
        ]
    );
    let records: i64 = database
        .database
        .write(|unit| {
            Ok(unit
                .query_one(
                    "SELECT count(*) FROM permguard_audit_records WHERE plane_id = $1",
                    &[&space.as_slice()],
                )?
                .get(0))
        })
        .expect("counted");
    assert_eq!(records, 2, "the space's records carry its plane id");

    // The sealed day settles below the space's plane id, apart from the Host's keys.
    assert_eq!(trails.settle().expect("settled"), 1);
    let view = trails
        .view(Class::Security, resource)
        .expect("answered")
        .expect("held");
    let days = view.days().expect("days");
    let digest = trail::resource_digest(resource);
    assert_eq!(
        bucket
            .list("")
            .expect("listed")
            .into_iter()
            .map(|object| object.key)
            .collect::<Vec<_>>(),
        [format!(
            "{}/audit/trails/security/{digest}/{}",
            permguard_host_core::ids::PlaneId::from_bytes(space),
            days[0]
        )]
    );
    assert!(trail::verify(view.as_ref()).expect("one chain") > 0);
    let _ = std::fs::remove_dir_all(root);
}

/// SEC-018 on `postgresql-s3` (`req1-iam-community.md` Host Space Capabilities: two Planes never
/// share trails, even two of the same kind): the spaces of a kind the Host runs several Planes of
/// are kept apart, each by its plane id, as `FileTrails::apart` keeps them on a volume. Two Control
/// Planes record the same resource each in its own trail; neither lists, settles or reads the
/// other's, nor the Host's, and the Host's trails list neither.
#[test]
fn sec_018_two_spaces_of_one_kind_keep_their_own_trails_on_postgresql_and_s3() {
    let test = "sec_018_two_spaces_of_one_kind_keep_their_own_trails_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test)) else {
        return;
    };
    let database = scratch(&server);
    let root =
        std::env::temp_dir().join(format!("permguard-s3-apart-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (ring, _) = ring(&root.join("volume"));
    let (billing, payments) = ([0x0b; 16], [0x0c; 16]);
    for (space, identifier) in [
        (
            billing,
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing",
        ),
        (
            payments,
            "permguard://acme.com/global/eu-west-1/platform/control-plane/payments",
        ),
    ] {
        database
            .database
            .write(|unit| {
                unit.execute(
                    "INSERT INTO permguard_spaces (plane_id, kind, identifier) VALUES ($1, $2, $3)",
                    &[&space.as_slice(), &"control-plane", &identifier],
                )
            })
            .expect("a space");
    }
    let trails = trails(&Connected {
        database: (*database.database).clone(),
        bucket: bucket.clone(),
    });
    let apart = trails.apart().expect("read");
    assert_eq!(
        apart.keys().copied().collect::<Vec<_>>(),
        [billing, payments],
        "each Control Plane's trails apart"
    );
    let resource = "plane/control/tenant/platform";
    assert_eq!(
        trails.space_of(resource),
        None,
        "a resource names a kind, never which of its Planes"
    );

    for (space, target) in [(billing, "b"), (payments, "p")] {
        let in_space = |at: u64, target: &str| AuditRecord {
            trail: format!("security:{resource}"),
            plane_id: Some(space),
            component: "control-plane".to_owned(),
            resource: resource.to_owned(),
            ..record(at, target)
        };
        for day in 0..2u64 {
            apart[&space]
                .hold(Class::Security, resource, None, &mut |trail| {
                    let new_day = trail
                        .append(in_space(DAY_1 + day * DAY, &format!("{target}{day}")))
                        .expect("appended");
                    if new_day {
                        let today = trail.last_day().expect("a day").to_owned();
                        trail
                            .seal_before(
                                &today,
                                ring.as_ref(),
                                HostId::from_bytes([1; 16]),
                                DAY_1 + day * DAY,
                            )
                            .expect("sealed");
                    }
                    true
                })
                .expect("held");
        }
    }
    trails
        .hold(Class::Security, HOST, None, &mut |trail| {
            trail.append(record(DAY_1, "h")).expect("appended");
            true
        })
        .expect("held");

    // Each lists its own trail; the Host's trails list only the Host's.
    let listed = |trails: &dyn Trails| -> Vec<String> {
        trails
            .held()
            .expect("listed")
            .into_iter()
            .map(|listed| listed.resource.expect("a resource"))
            .collect()
    };
    assert_eq!(listed(&trails), [HOST.to_owned()]);
    assert_eq!(listed(apart[&billing].as_ref()), [resource.to_owned()]);
    assert_eq!(listed(apart[&payments].as_ref()), [resource.to_owned()]);
    let rows = |space: [u8; 16]| -> i64 {
        database
            .database
            .write(|unit| {
                Ok(unit
                    .query_one(
                        "SELECT count(*) FROM permguard_audit_records WHERE plane_id = $1",
                        &[&space.as_slice()],
                    )?
                    .get(0))
            })
            .expect("counted")
    };
    assert_eq!(
        (rows(billing), rows(payments)),
        (2, 2),
        "each its own records"
    );
    // Each chain is its own: billing's never reads payments' record.
    let first = |space: [u8; 16]| {
        let view = apart[&space]
            .view(Class::Security, resource)
            .expect("answered")
            .expect("held");
        let day = view.days().expect("days")[0].clone();
        trail::read_day(view.as_ref(), &day).expect("read")[0]
            .target
            .clone()
    };
    assert_eq!(first(billing).as_deref(), Some("b0"));
    assert_eq!(first(payments).as_deref(), Some("p0"));

    // Each settles its own sealed day below its plane id; the Host's settle none of theirs.
    assert_eq!(trails.settle().expect("settled"), 0);
    assert_eq!(apart[&billing].settle().expect("settled"), 1);
    assert_eq!(apart[&payments].settle().expect("settled"), 1);
    let mut keys: Vec<String> = bucket
        .list("")
        .expect("listed")
        .into_iter()
        .map(|object| object.key)
        .collect();
    keys.sort();
    let digest = trail::resource_digest(resource);
    assert_eq!(keys.len(), 2, "{keys:?}");
    for (key, space) in keys.iter().zip([billing, payments]) {
        assert!(
            key.starts_with(&format!(
                "{}/audit/trails/security/{digest}/",
                permguard_host_core::ids::PlaneId::from_bytes(space)
            )),
            "{key}"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

/// An Audit Plane that keeps one trail in order and refuses a gap.
#[derive(Default)]
struct Keeping {
    through: std::sync::Mutex<Option<u64>>,
    /// The first record of each batch it refused.
    refused: std::sync::Mutex<Vec<u64>>,
}

impl ship::AuditPlane for Keeping {
    fn ship<'a>(
        &'a self,
        destination: &'a ship::Destination,
        _shipper: ship::Shipper,
        batch: &'a ship::Batch,
    ) -> permguard_core::BoxFuture<'a, Result<ship::Ack, Refusal>> {
        Box::pin(async move {
            let mut through = self.through.lock().expect("held");
            for bytes in &batch.records {
                let seq = AuditRecord::decode(bytes).expect("a record").seq;
                if seq > through.map_or(0, |through| through + 1) {
                    self.refused.lock().expect("held").push(seq);
                    return Err(Refusal {
                        code: permguard_core::codes::common::CONFLICT,
                        reason: "a gap".to_owned(),
                    });
                }
                *through = Some(seq);
            }
            Ok(ship::Ack {
                audit_plane: destination.audit_plane.clone(),
                trail: batch.trail.clone(),
                through: *through,
                seal: batch.seals.last().map(|envelope| {
                    *permguard_host::audit::checkpoint::envelope_digest(envelope).raw()
                }),
                received_at: 0,
            })
        })
    }

    fn heartbeat<'a>(
        &'a self,
        _destination: &'a ship::Destination,
        _heartbeat: &'a ship::Heartbeat,
    ) -> permguard_core::BoxFuture<'a, Result<ship::HeartbeatAck, Refusal>> {
        Box::pin(async {
            Err(Refusal {
                code: permguard_core::codes::common::UNAVAILABLE,
                reason: "no heartbeat here".to_owned(),
            })
        })
    }
}

/// The answer of a future that waits for nothing.
fn ready<F: std::future::Future>(future: F) -> F::Output {
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match std::pin::pin!(future).poll(&mut context) {
        std::task::Poll::Ready(answer) => answer,
        std::task::Poll::Pending => panic!("the future waits"),
    }
}

/// A trail whose rows of a day are gone lost its records: what follows is shown to the Audit Plane,
/// which refuses it as a gap, and its age is measured. One whose settled day has no object any
/// longer cannot be read: it is named and unmeasured, and nothing past it leaves.
#[test]
fn a_day_lost_from_the_rows_or_from_the_bucket_is_never_passed_over() {
    let test = "a_day_lost_from_the_rows_or_from_the_bucket_is_never_passed_over";
    for from_the_bucket in [false, true] {
        let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test))
        else {
            return;
        };
        let database = scratch(&server);
        let root = std::env::temp_dir().join(format!(
            "permguard-s3-lost-audit-{from_the_bucket}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let (ring, _) = ring(&root.join("volume"));
        let trails = Arc::new(trails(&Connected {
            database: (*database.database).clone(),
            bucket: bucket.clone(),
        }));
        let wall = Arc::new(ManualClock::at(i64::try_from(DAY_1).expect("a time")));
        let time = Arc::new(TimeGuard::new(
            wall.clone(),
            Arc::new(ManualMonotonic::default()),
            Duration::from_secs(30),
        ));
        let engine = Arc::new(
            Engine::over(
                Arc::clone(&trails) as Arc<dyn Trails>,
                Vec::new(),
                permguard_host::audit::REGISTRY,
                Stamp {
                    host_id: HostId::from_bytes([1; 16]),
                    boot_id: [2; 16],
                    build: "9.9.9".to_owned(),
                    config_revision: Digest::compute(b"settings"),
                },
                time,
                None,
            )
            .expect("the engine opens"),
        );
        engine.seal_with(ring);
        let shipped = Arc::new(ship::VolumeShipped::new(&root.join("volume")));
        let shipping = ship::Shipping::new(
            Arc::clone(&engine),
            Arc::clone(&shipped) as Arc<dyn ship::ShippedStore>,
            HostId::from_bytes([1; 16]),
        );
        let lag = ShipLag::new(Arc::clone(&engine), shipped, DAY_1);
        let audit = Keeping::default();
        let record = permguard_host::platform::testing::record("https://localhost:8443")
            .expect("a platform record");
        let write = || {
            engine
                .append(
                    &AuditEvent::new("server.start", Subject::System("host")),
                    None,
                )
                .expect("a record");
        };
        let pass = || ready(shipping.pass(&record, &audit)).expect("a pass");

        write();
        assert_eq!(pass().behind, 0);
        for _ in 0..2 {
            wall.jump(i64::try_from(DAY).expect("a day"));
            write();
            engine.sweep().expect("sealed and settled");
        }
        let day = trail::day_name(DAY_1 + DAY);
        let digest = trail::resource_digest(HOST);
        if from_the_bucket {
            bucket
                .delete(&format!("audit/trails/operations/{digest}/{day}"))
                .expect("the object is lost");
        } else {
            database
                .database
                .write(|unit| {
                    unit.execute(
                        "DELETE FROM permguard_audit_records WHERE class = 'operations' AND day = $1",
                        &[&day],
                    )?;
                    unit.execute(
                        "DELETE FROM permguard_audit_days WHERE class = 'operations' AND day = $1",
                        &[&day],
                    )
                })
                .expect("the rows are lost");
        }

        for _ in 0..3 {
            let passed = pass();
            assert_eq!((passed.behind, passed.stuck), (1, 1), "{passed:?}");
            assert_eq!(passed.unreadable.len(), 1, "{passed:?}");
            assert_eq!(passed.unreadable[0].trail, format!("operations:{HOST}"));
            let told = usize::from(!from_the_bucket);
            assert_eq!(passed.rolled_back.len(), told, "{passed:?}");
        }
        let evidence = if from_the_bucket { vec![] } else { vec![2] };
        assert_eq!(*audit.refused.lock().expect("held"), evidence, "once");
        assert_eq!(*audit.through.lock().expect("held"), Some(0));
        let lags = lag.measure(DAY_1 + 2 * DAY + 6);
        if from_the_bucket {
            assert_eq!(lags.unmeasured.len(), 1, "{lags:?}");
        } else {
            assert_eq!(lags.ingestion, Some(6), "{lags:?}");
            assert!(lags.unmeasured.is_empty(), "{lags:?}");
        }
        let _ = std::fs::remove_dir_all(root);
    }
}
