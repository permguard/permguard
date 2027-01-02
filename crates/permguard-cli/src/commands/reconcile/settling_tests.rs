// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What settling a space writes, on the stores of a real Host, a volume and `postgresql-s3`: what
//! the Audit Plane proves of it is given, as `restore::reconcile` answers it.

#![allow(clippy::expect_used)]

use std::sync::atomic::{AtomicBool, Ordering};

use permguard_authority_plane::security::{IDENTITIES, REVOCATIONS};
use permguard_core::assurance::AssuranceProfile;
use permguard_core::identifier::PermguardId;
use permguard_host::audit::record::{AuditRecord, FactValue};
use permguard_host::restore::{Marker, Mode, Spent};

use super::tests::record;
use super::*;

const AUTHORITY: &str = "permguard://cluster.local/global/local-region/platform/authority-plane";
const CONTROL: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/billing";

/// The Authority Plane's own trail, where its space's openings are written.
const OWN_TRAIL: &str = "plane/authority";
const DAY: u64 = 86_400;

fn seq(epoch: u64, number: u64) -> SecuritySeq {
    SecuritySeq::new(epoch, number).expect("a number")
}

fn host(name: u8) -> String {
    format!(
        "permguard://cluster.local/global/local-region/platform/host/\
         01a26437-4af8-7cdf-a862-9ef8d58f9a{name:02x}"
    )
}

/// The Host `name` revoked, as the Authority Plane records it.
fn revoked(name: u8) -> AuditRecord {
    let after = serde_json::json!({ "revocation": "host", "identifier": host(name), "at": 7 });
    record(
        REVOCATIONS,
        &[("after", FactValue::Text(after.to_string()))],
    )
}

/// The identity `lucia` made, as the Authority Plane records it.
fn granted() -> AuditRecord {
    let identifier = "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/lucia";
    let after = serde_json::json!({
        "tenant": "platform", "name": "lucia", "type": "administration", "identifier": identifier,
        "sources": [{ "tenant": "platform", "name": "acme-ca" }], "state": "active",
        "description": "", "created_at": 1, "updated_at": 1,
    });
    let facts = [
        ("tenant", "platform".to_owned()),
        ("name", "lucia".to_owned()),
        ("identifier", identifier.to_owned()),
        ("after", after.to_string()),
    ];
    record(
        IDENTITIES,
        &facts.map(|(name, value)| (name, FactValue::Text(value))),
    )
}

fn numbered(number: u64, standing: Standing, record: AuditRecord) -> Numbered {
    Numbered {
        seq: seq(0, number),
        standing,
        records: vec![record],
    }
}

/// A space whose number 0.4 is missing: a Host revoked just before it, one past it, an identity made
/// past it, and a Host revoked under no seal.
fn holed() -> Outcome {
    Outcome::Uncertain {
        found: Found::new(Finding::NumberMissing, "0.4 is missing"),
        proved: Some(seq(0, 3)),
        mutations: vec![
            numbered(3, Standing::Proved, revoked(3)),
            numbered(5, Standing::Past, revoked(5)),
            numbered(6, Standing::Past, granted()),
            numbered(7, Standing::Unsealed, revoked(7)),
        ],
    }
}

fn found_as(finding: Finding, words: &str, proved: SecuritySeq) -> Outcome {
    let Outcome::Uncertain { mutations, .. } = holed() else {
        unreachable!("uncertain")
    };
    Outcome::Uncertain {
        found: Found::new(finding, words),
        proved: Some(proved),
        mutations,
    }
}

fn accept() -> Settling {
    Settling::Accept {
        reason: "a disk was lost".to_owned(),
        operator: "mario".to_owned(),
    }
}

/// A Host restored `dr`, its Plane awaiting reconcile after 0.2.
struct Fixture<'a> {
    host: Restored<'a>,
    space: Space,
    /// The marker's store fails its next write, as a run stopped there leaves it.
    stops: &'a AtomicBool,
    kept: Kept<'a>,
}

/// Puts back a day that was harmed.
type PutBack = Box<dyn FnOnce()>;

/// The space's own `security` trail as its backend keeps it, reached under the Host's engine.
struct Kept<'a> {
    /// An engine over the Host's trails whose clock stands at the time given, and which seals them.
    at: &'a dyn Fn(u64) -> permguard_host::audit::Engine,
    /// The last number the space took.
    last: &'a dyn Fn() -> Option<SecuritySeq>,
    /// Harms a day of the trail; what it answers puts the day back.
    harm: &'a dyn Fn(&str, Harm) -> PutBack,
}

/// What a day of a trail suffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Harm {
    /// Its bytes are others, which do not read.
    Unread,
    /// It is not there, and no anchor says retention took it.
    Gone,
}

impl Fixture<'_> {
    /// A refusal is its class, its code and its message.
    fn settle(
        &mut self,
        outcome: Outcome,
        settling: Option<&Settling>,
    ) -> Result<SpaceReport, (String, String, String)> {
        self.settle_of(outcome, &Fetched::default(), settling)
    }

    /// The same, `outcome` judged of what `fetched` holds.
    fn settle_of(
        &mut self,
        outcome: Outcome,
        fetched: &Fetched,
        settling: Option<&Settling>,
    ) -> Result<SpaceReport, (String, String, String)> {
        let awaiting = self.host.marker.awaiting[0].clone();
        let (space, trace) = (self.space.clone(), Trace::new(false));
        self.host
            .settle_space(&awaiting, Some(&space), outcome, fetched, settling, &trace)
            .map_err(|refused| (refused.class, refused.code, refused.message))
    }

    /// The same of the Host's own space, put in the marker in place of the Plane's.
    fn settle_own(&mut self, outcome: Outcome, settling: &Settling) -> SpaceReport {
        self.host.marker.awaiting[0].plane_id = PlaneId::HOST;
        self.host
            .marker_store
            .store(&self.host.marker)
            .expect("the marker");
        let awaiting = self.host.marker.awaiting[0].clone();
        let settled = self.host.settle_space(
            &awaiting,
            None,
            outcome,
            &Fetched::default(),
            Some(settling),
            &Trace::new(false),
        );
        settled.ok().expect("settled")
    }

    /// The Hosts revoked at the restored Authority Plane, and the identities it holds.
    fn state(&self) -> (Vec<String>, usize) {
        let Stores::Authority(state, _) = (self.host.stores)(Some(&self.space))
            .ok()
            .expect("its stores")
        else {
            unreachable!("an Authority Plane's")
        };
        let revoked = state.revocations.all().expect("read").into_iter();
        let revoked = revoked.map(|revoked| match revoked {
            permguard_authority_plane::revocations::Revoked::Host { identifier, .. } => {
                identifier.to_string()
            }
            other => panic!("{other:?}"),
        });
        let identities = state.identities.all().expect("read").len();
        (revoked.collect(), identities)
    }

    /// The records of `action` the Host's trails hold, each with its trail's resource.
    fn recorded(&self, action: &str) -> Vec<(String, AuditRecord)> {
        let trails = self.host.audit.shipped_trails().expect("read").held;
        trails
            .iter()
            .flat_map(|held| {
                let records = self.host.audit.records_from(held, 0).expect("read");
                records.into_iter().map(|record| (held.2.clone(), record))
            })
            .filter(|(_, record)| record.action == action)
            .collect()
    }

    /// The number the space gives its next mutation.
    fn next(&self) -> SecuritySeq {
        let engine = self.host.engine;
        let mut next = None;
        engine
            .run(
                Begin {
                    domain: restore::DOMAIN,
                    operation: restore::PLAN,
                    action: restore::AUDIT_PLANNED,
                    initiator: Initiator::System("test".to_owned()),
                    request: None,
                    target: None,
                },
                |applying| {
                    next = engine
                        .security_seq(applying, &self.space.plane_id())
                        .map_err(Refused::<String>::Refused)?;
                    Ok(Applied {
                        revision: 1,
                        target: None,
                        value: (),
                    })
                },
            )
            .expect("numbered");
        next.expect("a number")
    }
}

fn text<'a>(record: &'a AuditRecord, fact: &str) -> &'a str {
    match record.facts.get(fact) {
        Some(FactValue::Text(text)) => text,
        other => panic!("{fact}: {other:?}"),
    }
}

fn uint(record: &AuditRecord, fact: &str) -> u64 {
    match record.facts.get(fact) {
        Some(FactValue::Uint(number)) => *number,
        other => panic!("{fact}: {other:?}"),
    }
}

/// The marker's store, which fails a write when asked to.
struct Stopping<'a> {
    store: &'a dyn RestoreStore,
    stops: &'a AtomicBool,
}

impl RestoreStore for Stopping<'_> {
    fn load(&self) -> Result<Option<Marker>, String> {
        self.store.load()
    }

    fn store(&self, marker: &Marker) -> Result<(), String> {
        if self.stops.swap(false, Ordering::SeqCst) {
            return Err("the run stopped here".to_owned());
        }
        self.store.store(marker)
    }

    fn spent(&self) -> Result<Option<Spent>, String> {
        self.store.spent()
    }

    fn keep_spent(&self, spent: &Spent) -> Result<(), String> {
        self.store.keep_spent(spent)
    }
}

/// The marker `restore run` leaves of a Host whose space `awaiting` holds 0.2 last.
fn awaiting(awaiting: &Space) -> Marker {
    Marker {
        mode: Mode::Dr,
        at: 1,
        generation: 1,
        previous_boot_id: [1; 16],
        plan_id: [2; 16],
        awaiting: vec![Awaiting {
            plane_id: awaiting.plane_id(),
            last: Some(seq(0, 2)),
            trails: Some(Vec::new()),
        }],
        settled: Vec::new(),
        plans: Vec::new(),
        audit_plane: None,
    }
}

fn scratch(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("pg-settling-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    root
}

fn opened(store: &dyn permguard_host::spaces::SpaceStore, plane: &str) -> Spaces {
    let plane = PermguardId::parse(plane).expect("an identifier");
    permguard_host::spaces::open(store, &[plane], 1_800_000_000_000)
        .expect("the registry")
        .spaces
}

/// Runs `scenario` on a Host restored on a volume, which runs an Authority Plane.
fn on_a_volume(tag: &str, scenario: impl FnOnce(Fixture<'_>)) {
    on_a_volume_of(AUTHORITY, tag, scenario);
}

/// The same, the Host running `plane`.
fn on_a_volume_of(plane: &str, tag: &str, scenario: impl FnOnce(Fixture<'_>)) {
    let root = scratch(tag);
    let held = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let spaces = opened(&VolumeSpaces::new(&held), plane);
    let space = spaces.iter().next().expect("its space").clone();
    let data = root
        .join(space.directory())
        .join(permguard_host::spaces::DATA);
    std::fs::create_dir_all(&data).expect("its data");
    use permguard_authority_plane::layout::{SUBSYSTEM, on_volume};
    let layout =
        permguard_host_core::storage::layout::Layout::open(&held, SUBSYSTEM).expect("read");
    let data = permguard_host_core::storage::Dir::open(&data).expect("its data");
    on_volume(&layout, &data, 1).expect("laid out");
    let time = Arc::new(permguard_host::time::TimeGuard::system(
        std::time::Duration::from_secs(30),
    ));
    let host_id = HostId::from_bytes([1; 16]);
    let stamp = permguard_host::audit::Stamp::draw(
        host_id,
        "test",
        permguard_host::audit::config_revision(std::iter::empty()),
    )
    .expect("a stamp");
    let audit = permguard_host::audit::Engine::open(
        &held,
        permguard_host::membership::registry(),
        stamp,
        Arc::clone(&time),
        None,
    );
    let audit = Arc::new(audit.expect("the trails"));
    let projection =
        Arc::clone(&audit) as Arc<dyn permguard_host::operations::mutation::Projection>;
    let ring = sealing_ring(&held);
    let engine = permguard_host::operations::mutation::Mutations::open(&held, projection, time)
        .expect("the journal");
    let store = VolumeRestore(&held);
    let marker = awaiting(&space);
    store.store(&marker).expect("the marker");
    let stops = AtomicBool::new(false);
    let marker_store = Stopping {
        store: &store,
        stops: &stops,
    };
    let stores = |space: Option<&Space>| match space {
        Some(space) => volume_stores(&held, space),
        None => Ok(Stores::Host(permguard_host::restore::host::State {
            held: Arc::new(
                permguard_host::authz::held::files::FileHeld::open(&held).expect("what it holds"),
            ),
            rings: vec![Arc::clone(&ring)],
            remove_space: Arc::new(|_, _| panic!("a space removed")),
        })),
    };
    let at = |time: u64| {
        engine_at(host_id, &ring, time, |stamp, time| {
            let registry = permguard_host::membership::registry();
            permguard_host::audit::Engine::open(&held, registry, stamp, time, None)
        })
    };
    let plane_id = space.plane_id();
    let last = || engine.last_security_seq(&plane_id);
    let trail = root
        .join(space.directory())
        .join("audit/trails/security")
        .join(permguard_host::audit::trail::resource_digest(OWN_TRAIL));
    let harm = |day: &str, harm: Harm| harm_on_a_volume(&trail, day, harm);
    scenario(Fixture {
        host: Restored {
            engine: &engine,
            audit: &audit,
            marker_store: &marker_store,
            marker,
            spaces,
            host_id,
            keys: Keys::default(),
            stores: &stores,
        },
        space,
        stops: &stops,
        kept: Kept {
            at: &at,
            last: &last,
            harm: &harm,
        },
    });
    drop(engine);
    drop(audit);
    let _ = std::fs::remove_dir_all(&root);
}

/// The ring of `held` that signs the seals of a Host's trails, with its first key.
fn sealing_ring(held: &Volume) -> Arc<permguard_host::keys::ring::Ring> {
    let hour = std::time::Duration::from_secs(3_600);
    let ring = permguard_host::keys::ring::Ring::open(
        held,
        permguard_host_core::rings::HOST_OPERATIONS,
        permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
        permguard_host::keys::ring::Policy {
            publish_ahead: hour / 6,
            rotate_every: hour,
            retain: hour * 2,
        },
        Arc::new(permguard_host::time::TimeGuard::system(
            std::time::Duration::from_secs(30),
        )),
    );
    let ring = Arc::new(ring.expect("the ring"));
    ring.maintain_now().expect("a first key");
    ring
}

/// An engine of `host_id` at the time `at`, its trails opened with its stamp and its clock by `open`
/// and sealed with `ring`.
fn engine_at(
    host_id: HostId,
    ring: &Arc<permguard_host::keys::ring::Ring>,
    at: u64,
    open: impl FnOnce(
        permguard_host::audit::Stamp,
        Arc<permguard_host::time::TimeGuard>,
    ) -> Result<permguard_host::audit::Engine, permguard_host::audit::Refused>,
) -> permguard_host::audit::Engine {
    let settings = permguard_host::audit::config_revision(std::iter::empty());
    let stamp = permguard_host::audit::Stamp::draw(host_id, "test", settings).expect("a stamp");
    let time = Arc::new(permguard_host::time::TimeGuard::fixed(at));
    let engine = open(stamp, time).expect("the trails");
    engine.seal_with(Arc::clone(ring) as Arc<dyn permguard_host::audit::checkpoint::CheckpointSigner>);
    engine
}

/// Harms `day` of the trail a volume keeps in `trail`.
fn harm_on_a_volume(trail: &std::path::Path, day: &str, harm: Harm) -> PutBack {
    let day = trail.join(day);
    let whole = std::fs::read(&day).expect("the day reads");
    match harm {
        Harm::Unread => std::fs::write(&day, vec![0xff; whole.len()]).expect("damaged"),
        Harm::Gone => std::fs::remove_file(&day).expect("removed"),
    }
    Box::new(move || std::fs::write(&day, &whole).expect("put back"))
}

/// Harms `day` of the trail of `space` in `connected`: its object in the bucket once a sweep settled
/// it there, its rows until then.
#[cfg(feature = "shared-backend")]
fn harm_on_postgresql_and_s3(
    connected: &permguard_host_postgres_s3::Connected,
    space: PlaneId,
    day: &str,
    harm: Harm,
) -> PutBack {
    let (connected, day) = (connected.clone(), day.to_owned());
    let digest = permguard_host::audit::trail::resource_digest(OWN_TRAIL);
    let plane = space.as_bytes().to_vec();
    let settled: bool = connected
        .database
        .write(|unit| {
            unit.query_one(
                "SELECT archived FROM permguard_audit_days
                 WHERE plane_id = $1 AND class = 'security' AND digest = $2 AND day = $3",
                &[&plane, &digest, &day],
            )
        })
        .expect("the day is the trail's")
        .get(0);
    if settled {
        let key = format!("{space}/audit/trails/security/{digest}/{day}");
        let whole = connected
            .bucket
            .get(&key, 1 << 20)
            .expect("asked")
            .expect("its object");
        connected.bucket.delete(&key).expect("deleted");
        let put = move |bytes: &[u8]| {
            let put = connected.bucket.put_new(&key, bytes).expect("put");
            assert_eq!(put, permguard_s3::Put::Written);
            connected.bucket.clone()
        };
        return match harm {
            Harm::Gone => Box::new(move || {
                put(&whole);
            }),
            Harm::Unread => {
                let bucket = put(&vec![0xff; whole.len()]);
                let key = format!("{space}/audit/trails/security/{digest}/{day}");
                Box::new(move || {
                    bucket.delete(&key).expect("deleted");
                    put(&whole);
                })
            }
        };
    }
    assert_eq!(harm, Harm::Unread, "a day is lost once a sweep settled it");
    let records: Vec<(i64, Vec<u8>)> = connected
        .database
        .write(|unit| {
            unit.query(
                "SELECT seq, record FROM permguard_audit_records
                 WHERE plane_id = $1 AND class = 'security' AND digest = $2 AND day = $3",
                &[&plane, &digest, &day],
            )
        })
        .expect("its records")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert!(!records.is_empty(), "a day of no record");
    let keep = move |bytes: &dyn Fn(&[u8]) -> Vec<u8>| {
        for (seq, record) in &records {
            let changed = connected.database.write(|unit| {
                unit.execute(
                    "UPDATE permguard_audit_records SET record = $4
                     WHERE plane_id = $1 AND class = 'security' AND digest = $2 AND seq = $3",
                    &[&plane, &digest, seq, &bytes(record)],
                )
            });
            assert_eq!(changed.expect("the record is changed"), 1);
        }
    };
    keep(&|record| vec![0xff; record.len()]);
    Box::new(move || keep(&|record| record.to_vec()))
}

/// Runs `scenario` on a Host restored on a PostgreSQL and an S3 server, when the run names both.
#[cfg(feature = "shared-backend")]
fn on_postgresql_and_s3(test: &str, scenario: impl FnOnce(Fixture<'_>)) {
    let (Some(server), Some(bucket)) = (
        permguard_host_postgres::testing::server(test),
        permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled),
    ) else {
        return;
    };
    let root = scratch(test);
    let schema = permguard_postgres::testing::scratch_with(&server, 2);
    let database =
        permguard_host_postgres::testing::config(&server, Some(schema.schema.clone()), 2);
    for (name, value) in [
        (
            "postgres-password",
            database.password.clone().unwrap_or_default(),
        ),
        ("s3-secret", bucket.secret.to_string()),
        ("kek", "0123456789abcdef0123456789abcdef".to_owned()),
    ] {
        let path = root.join(name);
        std::fs::write(&path, value).expect("a secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let owner = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&path, owner).expect("owner-only");
        }
    }
    let (scheme, ca) = match std::env::var("PERMGUARD_TEST_S3_CA") {
        Ok(ca) => ("https", format!("    ca: {ca}\n")),
        Err(_) => ("http", String::new()),
    };
    let config = root.join("server.yml");
    std::fs::write(
        &config,
        format!(
            "development_mode: true\nassurance:\n  profile: development\npublic:\n  http: 0.0.0.0:5556\n\
             runtime:\n  planes: [authority, control, audit, inventory]\n\
             authorityPlane:\n  public:\n    http:\n      addr: 127.0.0.1:8443\n\
             auditPlane:\n  public:\n    http:\n      addr: 127.0.0.1:9443\n\
             inventoryPlane:\n  public:\n    http:\n      addr: 127.0.0.1:10443\n\
             storage:\n  backend: postgresql-s3\n  postgresql:\n    host: {}\n    port: {}\n    \
             database: {}\n    user: {}\n    password_ref: postgres-password\n    schema: {}\n    \
             tls: disabled\n  s3:\n    endpoint: {scheme}://{}:{}\n    region: {}\n    bucket: {}\n    \
             prefix: settling-{}/\n    access_key: {}\n    secret_ref: s3-secret\n    \
             encryption: none\n{ca}operations:\n  secrets:\n    provider: directory\n    \
             directory: {}\n  keys:\n    custody: file\n    kek_ref: kek\n",
            database.host,
            database.port,
            database.database,
            database.user,
            schema.schema,
            bucket.host,
            bucket.port,
            bucket.region,
            bucket.bucket,
            schema.schema,
            bucket.access_key,
            root.display(),
        ),
    )
    .expect("the configuration");
    let line = [
        "permguard",
        "host",
        "identity",
        "provision",
        "--server-config",
    ];
    let line = line.map(str::to_owned).into_iter();
    let provisioned = crate::shell::run_captured(line.chain([config.display().to_string()]), false);
    assert_eq!(
        provisioned.status,
        0,
        "{}",
        String::from_utf8_lossy(&provisioned.stderr)
    );

    let trace = Trace::new(false);
    let backend = crate::commands::shared::SharedBackend::connect(Some(&config), &trace)
        .ok()
        .expect("connected");
    let spaces = opened((backend.shared.spaces)().as_ref(), AUTHORITY);
    let space = spaces.iter().next().expect("its space").clone();
    let fence = permguard_host_postgres_s3::restore::Fence::take(
        &backend.connected,
        "a test",
        FENCE_LIFETIME,
    )
    .expect("asked")
    .expect("nobody holds it");
    let guard = fence.guard();
    let host = backend.open().ok().expect("the Host opens");
    let store = fence.marker();
    let marker = awaiting(&space);
    store.store(&marker).expect("the marker");
    let stops = AtomicBool::new(false);
    let marker_store = Stopping {
        store: store.as_ref(),
        stops: &stops,
    };
    let stores = |space: Option<&Space>| shared_stores(&host, space.expect("a space's"));
    // What seals the days an engine of another time writes: a ring kept apart, no seal being
    // verified here.
    let sealing = Volume::claim(&root.join("sealing"), AssuranceProfile::Development);
    let sealing = sealing.expect("claimed");
    let ring = sealing_ring(&sealing);
    let at = |time: u64| {
        engine_at(host.identity.host_id(), &ring, time, |stamp, time| {
            permguard_host::audit::Engine::over(
                permguard_host_postgres_s3::audit(&host.connected).0,
                Vec::new(),
                permguard_host::membership::registry(),
                stamp,
                time,
                None,
            )
        })
    };
    let plane_id = space.plane_id();
    let last = || {
        let seqs = permguard_host_postgres_s3::restore::security_seqs(&host.connected);
        seqs.expect("read").get(&plane_id).copied()
    };
    let harm =
        |day: &str, harm: Harm| harm_on_postgresql_and_s3(&host.connected, plane_id, day, harm);
    scenario(Fixture {
        host: Restored {
            engine: host.mutations.as_ref(),
            audit: &host.audit,
            marker_store: &marker_store,
            marker,
            spaces,
            host_id: host.identity.host_id(),
            keys: Keys::default(),
            stores: &stores,
        },
        space,
        stops: &stops,
        kept: Kept {
            at: &at,
            last: &last,
            harm: &harm,
        },
    });
    drop(guard);
    let _ = std::fs::remove_dir_all(&root);
}

/// SEC-010 and Restore and clone: accepting the risk of a space with a number missing applies the
/// numbers before it and the revocations past it that a seal covers, never the identity made past
/// it, and names each number it leaves; what was found is recorded beside the operator's reason, in
/// the marker, in the record that opens the next epoch and in the answer.
fn the_proved_and_the_revocations_are_applied(mut fixture: Fixture<'_>) {
    let report = fixture.settle(holed(), Some(&accept())).expect("settled");
    assert_eq!(report.state, "risk_accepted", "{report:?}");
    assert_eq!(report.watermark.as_deref(), Some("1.1"));
    assert_eq!(report.proved.as_deref(), Some("0.3"));
    assert_eq!(report.replayed, 2);
    let left = [format!("0.6 {IDENTITIES}"), format!("0.7 {REVOCATIONS}")];
    assert_eq!(report.not_applied, left);
    assert_eq!(report.applied_past, [format!("0.5 {REVOCATIONS}")]);
    assert_eq!(report.finding, Some("number_missing"));
    assert_eq!(report.why.as_deref(), Some("0.4 is missing"));
    assert_eq!(report.reason.as_deref(), Some("a disk was lost"));
    assert_eq!(fixture.state(), (vec![host(3), host(5)], 0));

    let marker = fixture.host.marker_store.load().expect("read");
    let marker = marker.expect("a marker");
    let settled = marker.settled(fixture.space.plane_id()).expect("settled");
    assert_eq!(settled.by, "mario");
    let accepted = Settlement::RiskAccepted {
        reason: "a disk was lost".to_owned(),
        found: Some(Found::new(Finding::NumberMissing, "0.4 is missing")),
    };
    assert_eq!(settled.settlement, accepted);

    let recorded = fixture.recorded(restore::AUDIT_RISK_ACCEPTED);
    let [(resource, opening)] = &recorded[..] else {
        panic!("one record: {recorded:?}");
    };
    assert_eq!(resource, "plane/authority", "the space's own trail");
    assert_eq!(
        [
            "security_epoch",
            "security_number",
            "crossed_epoch",
            "crossed_number"
        ]
        .map(|fact| uint(opening, fact)),
        [1, 1, 0, 3]
    );
    assert_eq!(
        ["finding", "found", "reason", "not_applied"].map(|fact| text(opening, fact)),
        [
            "number_missing",
            "0.4 is missing",
            "a disk was lost",
            "0.6-0.7"
        ]
    );
    assert_eq!(fixture.next(), seq(1, 2), "the counter goes on");
}

/// Restore and clone, applied once: a run stopped between what it applied and the marker leaves the
/// space awaiting, and the next one settles it to the same state, no number taken twice.
fn a_run_stopped_before_the_marker_runs_again(mut fixture: Fixture<'_>) {
    fixture.stops.store(true, Ordering::SeqCst);
    let stopped = fixture.settle(holed(), Some(&accept())).expect("answered");
    assert_eq!(stopped.state, codes::client::NOT_READY, "{stopped:?}");
    let why = stopped.why.as_deref().unwrap_or_default();
    assert!(
        why.contains("the run stopped here") && why.contains("run it again"),
        "{why}"
    );
    assert!(!why.contains(['(', '"']), "words for an operator: {why}");
    let marker = fixture.host.marker_store.load().expect("read");
    let marker = marker.expect("a marker");
    assert!(marker.awaits(fixture.space.plane_id()));

    fixture
        .host
        .engine
        .recover(&restore::Restores(fixture.host.marker_store))
        .expect("recovered");
    let report = fixture.settle(holed(), Some(&accept())).expect("settled");
    assert_eq!(report.state, "risk_accepted", "{report:?}");
    assert_eq!(report.replayed, 2);
    assert_eq!(fixture.state(), (vec![host(3), host(5)], 0));
    let recorded = fixture.recorded(restore::AUDIT_RISK_ACCEPTED);
    let mut opened: Vec<u64> = recorded
        .iter()
        .map(|(_, record)| uint(record, "security_epoch"))
        .collect();
    let last = *opened.last().expect("an epoch opened");
    assert_eq!(report.watermark, Some(format!("{last}.1")));
    opened.dedup();
    assert_eq!(opened.len(), recorded.len(), "one record a number");
    assert_eq!(fixture.next(), seq(last, 2));
}

/// Restore and clone: a space proved once a settlement that accepted its risk stopped before the
/// marker is reconciled, and goes on in an epoch past the one that settlement opened, whose first
/// record names the watermark and accepts no risk; nothing opened leaves the counter's epoch.
fn a_space_proved_after_a_stopped_acceptance_opens_past_it(mut fixture: Fixture<'_>) {
    fixture.stops.store(true, Ordering::SeqCst);
    fixture.settle(holed(), Some(&accept())).expect("answered");
    fixture
        .host
        .engine
        .recover(&restore::Restores(fixture.host.marker_store))
        .expect("recovered");
    // On a volume the opening is a record of the trail already; a transaction kept nothing.
    let orphan = fixture.recorded(restore::AUDIT_RISK_ACCEPTED).len();
    let proved = Outcome::Proved {
        mutations: vec![
            numbered(3, Standing::Proved, revoked(3)),
            numbered(4, Standing::Proved, granted()),
        ],
        watermark: Some(seq(0, 4)),
    };
    let report = fixture.settle(proved, None).expect("settled");
    assert_eq!(report.state, "reconciled", "{report:?}");
    assert_eq!(fixture.state().1, 1, "every mutation applied");
    assert_eq!(fixture.recorded(restore::AUDIT_RISK_ACCEPTED).len(), orphan);
    let opened = fixture.recorded(restore::AUDIT_EPOCH_OPENED);
    if orphan == 0 {
        assert!(opened.is_empty(), "{opened:?}");
        assert_eq!(report.watermark.as_deref(), Some("0.4"));
        assert_eq!(fixture.next(), seq(0, 5));
        return;
    }
    assert_eq!(report.watermark.as_deref(), Some("2.1"));
    let [(resource, opening)] = &opened[..] else {
        panic!("one record: {opened:?}");
    };
    assert_eq!(resource, "plane/authority", "the space's own trail");
    assert_eq!(
        [
            "security_epoch",
            "security_number",
            "crossed_epoch",
            "crossed_number"
        ]
        .map(|fact| uint(opening, fact)),
        [2, 1, 0, 4]
    );
    assert!(
        !["reason", "finding", "found", "not_applied"]
            .iter()
            .any(|fact| opening.facts.contains_key(*fact)),
        "{opening:?}"
    );
    assert_eq!(fixture.next(), seq(2, 2));
}

/// Restore and clone, applied once: a run stopped between the counter raised and the record that
/// opens the epoch wrote no opening, and the next one opens it, one record of one number.
fn a_run_stopped_before_the_opening_opens_it_again(mut fixture: Fixture<'_>) {
    let plane_id = fixture.space.plane_id();
    let engine = fixture.host.engine;
    let begin = Begin {
        domain: restore::DOMAIN,
        operation: restore::RECONCILE,
        action: restore::AUDIT_RECONCILED,
        initiator: Initiator::System("test".to_owned()),
        request: None,
        target: Some(restore::reconcile_target(plane_id)),
    };
    let stopped = engine.run(begin, |applying| -> Result<Applied<()>, _> {
        engine
            .continue_security_seq(applying, &plane_id, seq(1, 1))
            .map_err(Refused::Refused)?;
        Err(Refused::Indeterminate("the run stopped here".to_owned()))
    });
    assert!(stopped.is_err(), "{stopped:?}");
    let marker = fixture.host.marker_store.load().expect("read");
    assert!(marker.expect("a marker").awaits(plane_id));
    engine
        .recover(&restore::Restores(fixture.host.marker_store))
        .expect("recovered");
    assert!(fixture.recorded(restore::AUDIT_RISK_ACCEPTED).is_empty());

    let report = fixture.settle(holed(), Some(&accept())).expect("settled");
    assert_eq!(report.watermark.as_deref(), Some("1.1"), "{report:?}");
    assert_eq!(fixture.recorded(restore::AUDIT_RISK_ACCEPTED).len(), 1);
    assert_eq!(fixture.next(), seq(1, 2));
}

/// Restore and clone: the epoch opened is past every number a seal covers, and past none that
/// nobody verified.
fn the_epoch_opened_follows_no_number_nobody_verified(mut fixture: Fixture<'_>) {
    let mut outcome = holed();
    let Outcome::Uncertain { mutations, .. } = &mut outcome else {
        unreachable!("uncertain")
    };
    let at = |seq, standing, name| Numbered {
        seq,
        standing,
        records: vec![revoked(name)],
    };
    mutations.push(at(seq(2, 4), Standing::Past, 8));
    mutations.push(at(seq(9_007_199, 1), Standing::Unsealed, 9));
    let report = fixture.settle(outcome, Some(&accept())).expect("settled");
    assert_eq!(report.watermark.as_deref(), Some("3.1"), "{report:?}");
}

/// Restore and clone, under `regulated`: the plan holds what was found and the last number proved,
/// and shows both to who approves; the approval judges the space again, by the finding's code and
/// that number alone.
fn an_approval_judges_the_space_again(mut fixture: Fixture<'_>) {
    let plan = Settling::Plan {
        reason: "a disk was lost".to_owned(),
        operator: "mario".to_owned(),
    };
    let planned = fixture.settle(holed(), Some(&plan)).expect("planned");
    assert_eq!(planned.state, "risk_planned", "{planned:?}");
    assert_eq!(fixture.state(), (Vec::new(), 0), "nothing applied yet");
    let recorded = fixture.recorded(restore::AUDIT_RISK_PLANNED);
    let (_, record) = recorded
        .iter()
        .find(|(_, record)| record.facts.contains_key("plan_id"))
        .expect("the plan recorded");
    assert_eq!(
        ["finding", "found", "reason"].map(|fact| text(record, fact)),
        ["number_missing", "0.4 is missing", "a disk was lost"]
    );
    assert_eq!(
        ["proved_epoch", "proved_number"].map(|fact| uint(record, fact)),
        [0, 3]
    );
    let shown = fixture.settle(holed(), None).expect("reported");
    assert_eq!(shown.state, "recovery_uncertain");
    assert_eq!(shown.plan, planned.plan);
    assert_eq!(shown.planned_by.as_deref(), Some("mario"));
    assert_eq!(shown.reason.as_deref(), Some("a disk was lost"));

    let approve = Settling::Approve {
        plan: fixture.host.marker.plans[0].plan_id,
        operator: "lucia".to_owned(),
    };
    let stale = |fixture: &mut Fixture<'_>, outcome: Outcome| {
        let (class, code, said) = fixture.settle(outcome, Some(&approve)).expect_err("stale");
        assert_eq!(class, "conflict");
        assert_eq!(code, codes::client::RISK_PLAN_STALE);
        assert!(said.contains("plan it again"), "{said}");
        assert_eq!(fixture.state(), (Vec::new(), 0), "nothing applied");
    };
    let forked = found_as(Finding::TrailForked, "0.4 is missing", seq(0, 3));
    stale(&mut fixture, forked);
    let further = found_as(Finding::NumberMissing, "0.4 is missing", seq(0, 2));
    stale(&mut fixture, further);
    let recorded = fixture.host.marker.plans[0].found.take();
    stale(&mut fixture, holed());
    fixture.host.marker.plans[0].found = recorded;

    let worded = found_as(
        Finding::NumberMissing,
        "0.4 is missing, read again",
        seq(0, 3),
    );
    let settled = fixture.settle(worded, Some(&approve)).expect("approved");
    assert_eq!(settled.state, "risk_accepted", "{settled:?}");
    assert_eq!(settled.planned_by.as_deref(), Some("mario"));
    assert_eq!(settled.finding, Some("number_missing"));
    assert_eq!(settled.why.as_deref(), Some("0.4 is missing, read again"));
    assert_eq!(fixture.state(), (vec![host(3), host(5)], 0));
    assert!(fixture.host.marker.plans.is_empty());
}

/// Restore and clone, under `regulated`: a space proved by the time its plan is approved is
/// reconciled, every mutation of it applied, and no epoch is opened.
fn an_approval_of_a_space_proved_by_then_reconciles_it(mut fixture: Fixture<'_>) {
    let plan = Settling::Plan {
        reason: "a disk was lost".to_owned(),
        operator: "mario".to_owned(),
    };
    fixture.settle(holed(), Some(&plan)).expect("planned");
    let approve = Settling::Approve {
        plan: fixture.host.marker.plans[0].plan_id,
        operator: "lucia".to_owned(),
    };
    let proved = Outcome::Proved {
        mutations: vec![
            numbered(3, Standing::Proved, revoked(3)),
            numbered(4, Standing::Proved, granted()),
        ],
        watermark: Some(seq(0, 4)),
    };
    let settled = fixture.settle(proved, Some(&approve)).expect("settled");
    assert_eq!(settled.state, "reconciled", "{settled:?}");
    assert_eq!(settled.watermark.as_deref(), Some("0.4"));
    assert_eq!(fixture.state(), (vec![host(3)], 1));
    assert!(fixture.recorded(restore::AUDIT_RISK_ACCEPTED).is_empty());
    assert_eq!(fixture.next(), seq(0, 5));
}

/// Restore and clone, the case table: a record no registered type decodes keeps the space not
/// ready, whatever an operator confirms, and leaves no plan; one past the last number proved too.
fn a_record_with_no_decoder_is_never_accepted(mut fixture: Fixture<'_>) {
    let plan = Settling::Plan {
        reason: "a disk was lost".to_owned(),
        operator: "mario".to_owned(),
    };
    for settling in [accept(), plan] {
        let unknown = Outcome::Uncertain {
            found: Found::new(Finding::NumberMissing, "0.4 is missing"),
            proved: Some(seq(0, 3)),
            mutations: vec![
                numbered(3, Standing::Proved, revoked(3)),
                numbered(5, Standing::Past, record("authority.of.tomorrow", &[])),
            ],
        };
        let report = fixture.settle(unknown, Some(&settling)).expect("answered");
        assert_eq!(report.state, codes::client::NOT_READY, "{report:?}");
        let why = report.why.as_deref().unwrap_or_default();
        assert!(why.contains("authority.of.tomorrow"), "{why}");
        assert_eq!(fixture.state(), (Vec::new(), 0));
        assert!(fixture.host.marker.awaits(fixture.space.plane_id()));
        assert!(fixture.host.marker.plans.is_empty());
    }
}

#[test]
fn sec_010_an_accepted_risk_keeps_what_is_proved_and_what_was_revoked() {
    on_a_volume("kept", the_proved_and_the_revocations_are_applied);
}

#[cfg(feature = "shared-backend")]
#[test]
fn sec_010_an_accepted_risk_keeps_what_is_proved_and_what_was_revoked_on_postgresql_and_s3() {
    on_postgresql_and_s3(
        "kept on postgresql and s3",
        the_proved_and_the_revocations_are_applied,
    );
}

#[test]
fn sec_027_a_settlement_stopped_before_the_marker_is_run_again() {
    on_a_volume("stopped", a_run_stopped_before_the_marker_runs_again);
}

#[cfg(feature = "shared-backend")]
#[test]
fn sec_027_a_settlement_stopped_before_the_marker_is_run_again_on_postgresql_and_s3() {
    on_postgresql_and_s3(
        "stopped on postgresql and s3",
        a_run_stopped_before_the_marker_runs_again,
    );
}

#[test]
fn an_approval_judges_the_space_again_by_its_finding_and_its_last_number() {
    on_a_volume("approved", an_approval_judges_the_space_again);
}

#[cfg(feature = "shared-backend")]
#[test]
fn an_approval_judges_the_space_again_by_its_finding_and_its_last_number_on_postgresql_and_s3() {
    on_postgresql_and_s3(
        "approved on postgresql and s3",
        an_approval_judges_the_space_again,
    );
}

#[test]
fn an_approval_reconciles_a_space_proved_by_then() {
    on_a_volume(
        "proved",
        an_approval_of_a_space_proved_by_then_reconciles_it,
    );
}

#[cfg(feature = "shared-backend")]
#[test]
fn an_approval_reconciles_a_space_proved_by_then_on_postgresql_and_s3() {
    on_postgresql_and_s3(
        "proved on postgresql and s3",
        an_approval_of_a_space_proved_by_then_reconciles_it,
    );
}

#[test]
fn sec_027_no_operator_accepts_a_record_with_no_decoder() {
    on_a_volume("undecoded", a_record_with_no_decoder_is_never_accepted);
}

#[cfg(feature = "shared-backend")]
#[test]
fn sec_027_no_operator_accepts_a_record_with_no_decoder_on_postgresql_and_s3() {
    on_postgresql_and_s3(
        "undecoded on postgresql and s3",
        a_record_with_no_decoder_is_never_accepted,
    );
}

#[test]
fn sec_027_a_space_proved_after_a_stopped_acceptance_goes_on_past_the_epoch_it_opened() {
    on_a_volume(
        "orphan",
        a_space_proved_after_a_stopped_acceptance_opens_past_it,
    );
}

#[cfg(feature = "shared-backend")]
#[test]
fn sec_027_a_space_proved_after_a_stopped_acceptance_goes_on_past_it_on_postgresql_and_s3() {
    on_postgresql_and_s3(
        "orphan on postgresql and s3",
        a_space_proved_after_a_stopped_acceptance_opens_past_it,
    );
}

#[test]
fn sec_027_a_settlement_stopped_before_the_opening_record_is_run_again() {
    on_a_volume("counter", a_run_stopped_before_the_opening_opens_it_again);
}

#[cfg(feature = "shared-backend")]
#[test]
fn sec_027_a_settlement_stopped_before_the_opening_record_is_run_again_on_postgresql_and_s3() {
    on_postgresql_and_s3(
        "counter on postgresql and s3",
        a_run_stopped_before_the_opening_opens_it_again,
    );
}

/// What the space's own trail holds before the settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Before {
    /// Today, a mutation and no opening.
    Mutation,
    /// Two days ago, an opening, its day ended and sealed: in the bucket on `postgresql-s3`.
    Ended,
    /// The same after an opening retention deleted, which its anchor says.
    Retained,
}

/// Where an interrupted settlement left the space: what a run that is refused changes nothing of.
#[derive(Debug, PartialEq, Eq)]
struct Left {
    marker: Option<Marker>,
    last: Option<SecuritySeq>,
    applied: (Vec<String>, usize),
}

impl Fixture<'_> {
    /// Writes `before`; answers the day its last record is in.
    fn write(&self, before: Before) -> String {
        use permguard_host::audit::trail::day_name;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("a time")
            .as_secs();
        let space = self.space.plane_id();
        let opening = |ago: u64, epoch: u64| {
            use permguard_core::audit::{AuditEvent, Fact, Subject};

            let named = space.to_string();
            let facts = [
                ("plane_id", Fact::Text(&named)),
                ("security_epoch", Fact::Uint(epoch)),
                ("security_number", Fact::Uint(1)),
                ("reason", Fact::Text("a disk was lost")),
            ];
            let event = AuditEvent::new(restore::AUDIT_RISK_ACCEPTED, Subject::System("restore"))
                .in_space(*space.as_bytes())
                .with_facts(&facts);
            (self.kept.at)(now - ago * DAY)
                .append(&event, None)
                .expect("an opening");
        };
        let sweep = |retention: Option<u64>| {
            let yesterday = (self.kept.at)(now - DAY);
            if let Some(days) = retention {
                yesterday.retain_security_for(std::time::Duration::from_secs(days * DAY));
            }
            yesterday.sweep().expect("swept");
            let anchor = yesterday.anchor_bytes(permguard_host::audit::Class::Security, OWN_TRAIL);
            assert_eq!(
                anchor.expect("read").is_some(),
                retention.is_some(),
                "an anchor says what retention deleted"
            );
        };
        match before {
            Before::Mutation => {
                let today = (self.kept.at)(now);
                append_mutation(&today, space, OWN_TRAIL, 1, &revoked(1));
                return day_name(now);
            }
            Before::Ended => {
                opening(2, 1);
                sweep(None);
                assert_eq!(self.openings(), [1]);
            }
            Before::Retained => {
                opening(10, 1);
                opening(2, 2);
                assert_eq!(self.openings(), [1, 2]);
                sweep(Some(5));
                assert_eq!(self.openings(), [2], "retention left the second");
            }
        }
        day_name(now - 2 * DAY)
    }

    /// The epochs the records of the trail open, one a record.
    fn openings(&self) -> Vec<u64> {
        self.recorded(restore::AUDIT_RISK_ACCEPTED)
            .iter()
            .map(|(_, record)| uint(record, "security_epoch"))
            .collect()
    }

    fn left(&self) -> Left {
        Left {
            marker: self.host.marker_store.load().expect("read"),
            last: (self.kept.last)(),
            applied: self.state(),
        }
    }

    /// A settlement stopped before the marker, and what the next start finds of it: `keeps` openings
    /// in the trail.
    fn stopped(&mut self, keeps: usize) {
        let before = self.openings().len();
        self.stops.store(true, Ordering::SeqCst);
        let stopped = self.settle(holed(), Some(&accept())).expect("answered");
        assert_eq!(stopped.state, codes::client::NOT_READY, "{stopped:?}");
        self.host
            .engine
            .recover(&restore::Restores(self.host.marker_store))
            .expect("recovered");
        assert_eq!(self.openings().len(), before + keeps, "what the stop left");
    }

    /// With `day` harmed the space stays awaiting, said so and changed in nothing; with it back the
    /// settlement ends once, in the epoch after the last one the trail opens.
    fn settles_once_it_reads(&mut self, day: &str, harm: Harm) {
        let (left, openings) = (self.left(), self.openings());
        let space = self.space.plane_id();
        assert!(left.marker.as_ref().is_some_and(|held| held.awaits(space)));

        let put_back = (self.kept.harm)(day, harm);
        let refused = self.settle(holed(), Some(&accept())).expect("answered");
        assert_eq!(refused.state, codes::client::NOT_READY, "{refused:?}");
        let why = refused.why.expect("why");
        assert!(
            why.contains("the trail `security:plane/authority`"),
            "{why}"
        );
        assert_eq!(self.left(), left, "changed in nothing");
        assert_eq!(self.host.marker.awaiting.len(), 1, "still awaiting");

        put_back();
        assert_eq!(self.openings(), openings, "no epoch opened");
        let report = self.settle(holed(), Some(&accept())).expect("answered");
        assert_eq!(report.state, "risk_accepted", "{report:?}");
        assert_eq!(report.replayed, 2);
        let epoch = openings.iter().max().map_or(1, |last| last + 1);
        assert_eq!(report.watermark, Some(format!("{epoch}.1")));
        assert_eq!(self.openings(), [openings, vec![epoch]].concat());
        let settled = self.left();
        assert!(
            settled
                .marker
                .is_some_and(|held| !held.awaits(space) && held.settled(space).is_some())
        );
        assert_eq!(settled.last, Some(seq(epoch, 1)));
        assert_eq!(settled.applied, (vec![host(3), host(5)], 0));
        assert_eq!(self.next(), seq(epoch, 2));
    }
}

/// Restore and clone: a settlement stopped before the marker is not run again while the space's own
/// trail does not read, and ends once when it is back. A volume `keeps` the opening the stopped run
/// wrote, which the next epoch is past; a transaction kept nothing, and the trail's other records
/// are what does not read.
fn a_stopped_settlement_waits_for_the_trail(
    mut fixture: Fixture<'_>,
    before: Before,
    harm: Harm,
    keeps: usize,
) {
    let day = fixture.write(before);
    fixture.stopped(keeps);
    fixture.settles_once_it_reads(&day, harm);
}

/// The same from a settlement that ended, its marker back as `restore run` left it: the epoch it
/// opened is in the trail alone, on either backend.
fn an_opening_committed_is_never_opened_again(mut fixture: Fixture<'_>) {
    let day = fixture.write(Before::Mutation);
    let report = fixture.settle(holed(), Some(&accept())).expect("settled");
    assert_eq!(report.watermark.as_deref(), Some("1.1"), "{report:?}");
    fixture.host.marker = awaiting(&fixture.space);
    fixture
        .host
        .marker_store
        .store(&fixture.host.marker)
        .expect("the marker");
    fixture.settles_once_it_reads(&day, Harm::Unread);
}

/// Restore and clone: a space whose own trail does not read stays awaiting, said so and changed in
/// nothing, and is settled once the trail is back: the run goes on to the other spaces.
#[test]
fn sec_027_a_space_whose_own_trail_does_not_read_is_not_ready_alone() {
    on_a_volume("unread", |fixture| {
        a_stopped_settlement_waits_for_the_trail(fixture, Before::Mutation, Harm::Unread, 1);
    });
}

#[cfg(feature = "shared-backend")]
#[test]
fn sec_027_a_space_whose_own_trail_does_not_read_is_not_ready_alone_on_postgresql_and_s3() {
    on_postgresql_and_s3("unread on postgresql and s3", |fixture| {
        a_stopped_settlement_waits_for_the_trail(fixture, Before::Mutation, Harm::Unread, 0);
    });
}

#[test]
fn iso_015_an_epoch_a_settlement_opened_is_not_opened_again_while_its_trail_does_not_read() {
    on_a_volume("committed", an_opening_committed_is_never_opened_again);
}

#[cfg(feature = "shared-backend")]
#[test]
fn iso_015_an_epoch_opened_is_not_opened_again_while_its_trail_does_not_read_on_postgresql_and_s3()
{
    on_postgresql_and_s3(
        "committed on postgresql and s3",
        an_opening_committed_is_never_opened_again,
    );
}

/// A day that ended is in the bucket, its rows gone: the opening it holds is looked for there.
#[cfg(feature = "shared-backend")]
#[test]
fn iso_015_a_stopped_settlement_waits_for_a_day_settled_in_the_bucket() {
    on_postgresql_and_s3("ended on postgresql and s3", |fixture| {
        a_stopped_settlement_waits_for_the_trail(fixture, Before::Ended, Harm::Unread, 0);
    });
}

/// What retention deleted is passed over, its anchor saying so, and never a day after it that does
/// not read.
#[test]
fn iso_015_a_stopped_settlement_waits_for_a_day_past_what_retention_deleted() {
    on_a_volume("retained", |fixture| {
        a_stopped_settlement_waits_for_the_trail(fixture, Before::Retained, Harm::Unread, 1);
    });
}

#[cfg(feature = "shared-backend")]
#[test]
fn iso_015_a_stopped_settlement_waits_for_a_day_past_what_retention_deleted_on_postgresql_and_s3() {
    on_postgresql_and_s3("retained on postgresql and s3", |fixture| {
        a_stopped_settlement_waits_for_the_trail(fixture, Before::Retained, Harm::Unread, 0);
    });
}

/// An anchor says what retention deleted and no more: a day after it that is gone is lost.
#[test]
fn iso_015_a_day_gone_past_the_anchor_of_retention_is_lost_never_deleted() {
    on_a_volume("gone", |fixture| {
        a_stopped_settlement_waits_for_the_trail(fixture, Before::Retained, Harm::Gone, 1);
    });
}

#[cfg(feature = "shared-backend")]
#[test]
fn iso_015_a_day_gone_past_the_anchor_of_retention_is_lost_on_postgresql_and_s3() {
    on_postgresql_and_s3("gone on postgresql and s3", |fixture| {
        a_stopped_settlement_waits_for_the_trail(fixture, Before::Retained, Harm::Gone, 0);
    });
}

#[test]
fn an_epoch_opens_past_what_a_seal_covers_alone() {
    on_a_volume("epoch", the_epoch_opened_follows_no_number_nobody_verified);
}

/// Records `mutation` of `space` at 0.`number` in the trail of `resource`.
fn append_mutation(
    engine: &permguard_host::audit::Engine,
    space: PlaneId,
    resource: &str,
    number: u64,
    mutation: &AuditRecord,
) {
    use permguard_core::audit::{AuditEvent, AuditOutcome, AuditPhase, Fact, Subject};

    let mut facts = vec![
        ("security_epoch", Fact::Uint(0)),
        ("security_number", Fact::Uint(number)),
    ];
    for (name, value) in &mutation.facts {
        if let FactValue::Text(text) = value {
            facts.push((name, Fact::Text(text)));
        }
    }
    let event = AuditEvent::new(&mutation.action, Subject::System("authority"))
        .in_resource(resource)
        .in_space(*space.as_bytes())
        .in_operation(&[3; 16], AuditPhase::Intent)
        .with_outcome(AuditOutcome::Ok)
        .with_facts(&facts);
    engine.append(&event, None).expect("recorded");
}

/// The Host of before the restore, its own trails sealed: what the Audit Plane keeps of it.
struct Shipped {
    root: PathBuf,
    _held: Volume,
    engine: permguard_host::audit::Engine,
    space: PlaneId,
}

impl Shipped {
    /// Of the Host and the space of `fixture`, whose seals it verifies from now on.
    fn of(fixture: &mut Fixture<'_>) -> Self {
        use permguard_host::audit::checkpoint::CheckpointSigner;

        let root = scratch(&format!("shipped-{}", fixture.space.plane_id()));
        let held = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let time = Arc::new(permguard_host::time::TimeGuard::system(
            std::time::Duration::from_secs(30),
        ));
        let ring = sealing_ring(&held);
        let settings = permguard_host::audit::config_revision(std::iter::empty());
        let stamp = permguard_host::audit::Stamp::draw(fixture.host.host_id, "test", settings);
        let stamp = stamp.expect("a stamp");
        let engine = permguard_host::audit::Engine::open(
            &held,
            permguard_host::membership::registry(),
            stamp,
            time,
            None,
        );
        let engine = engine.expect("the trails");
        engine.seal_with(ring as Arc<dyn CheckpointSigner>);
        let keys = permguard_host::audit::verify::volume_keys(held.host().path());
        fixture.host.keys = keys.expect("its keys");
        Self {
            root,
            _held: held,
            engine,
            space: fixture.space.plane_id(),
        }
    }

    /// Records `mutation` at 0.`number` in the trail of `resource`, sealed.
    fn record(&self, resource: &str, number: u64, mutation: &AuditRecord) {
        append_mutation(&self.engine, self.space, resource, number, mutation);
        self.engine.checkpoint_all().expect("sealed");
    }

    /// What `restore reconcile` reads of it at the Audit Plane.
    fn fetched(&self) -> Fetched {
        let mut fetched = Fetched {
            answered: vec![ACTIVE.to_owned()],
            ..Fetched::default()
        };
        for held in self.engine.shipped_trails().expect("read").held {
            let records = self.engine.records_from(&held, 0).expect("read");
            let trail = self.engine.trail_view_in(held.0, held.1, &held.2);
            let trail = trail.expect("read").expect("held");
            let seals = trail.checkpoint_names().expect("read");
            let segment = Segment {
                audit_plane: ACTIVE.to_owned(),
                records: records
                    .iter()
                    .map(|record| record.encode().expect("bytes"))
                    .collect(),
                seals: seals
                    .iter()
                    .filter_map(|name| trail.checkpoint(name).expect("read"))
                    .collect(),
            };
            let name = format!("{}:{}", held.1.as_str(), held.2);
            let of = (self.space.to_string(), name);
            fetched.trails.insert(of, vec![segment]);
        }
        fetched
    }
}

impl Drop for Shipped {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Fixture<'_> {
    /// The Host backed up as it stands and restored `dr` from that: the marker `restore run` leaves,
    /// from the one the backup holds.
    fn restored_again(&mut self) {
        let store = self.host.marker_store;
        let marked = store.load().expect("read").expect("a marker");
        let settled = marked.settled(self.space.plane_id()).expect("settled");
        let audit = self.host.audit;
        let of = self.space.plane_id();
        let mut awaiting = restore::awaiting(
            &self.host.spaces,
            &crate::commands::offline_ops::plane_rules(),
            |_| settled.watermark,
            |space| {
                let none = permguard_host::audit::ship::Shipped::default();
                Some(reconcile::known_trails(audit, space, &none).expect("read"))
            },
            Some(&marked),
        );
        awaiting.retain(|space| space.plane_id == of);
        let marker = Marker {
            generation: marked.generation + 1,
            awaiting,
            settled: Vec::new(),
            ..marked
        };
        store.store(&marker).expect("the marker");
        self.host.marker = store.load().expect("read").expect("a marker");
    }

    /// `restore reconcile`, of what `shipped` left at the Audit Plane.
    fn reconcile(&mut self, shipped: &Shipped, settling: Option<&Settling>) -> SpaceReport {
        self.reconcile_of(&shipped.fetched(), settling)
    }

    /// The same, of what `fetched` holds.
    fn reconcile_of(&mut self, fetched: &Fetched, settling: Option<&Settling>) -> SpaceReport {
        let outcome = self.host.judge(&self.host.marker.awaiting[0], fetched);
        self.settle_of(outcome, fetched, settling)
            .expect("answered")
    }
}

/// SEC-027 and Restore and clone: what reconcile replayed is at the Audit Plane and in no trail of the
/// restored Host. A backup taken after it, and the one after that, are `reconciled` with nothing
/// asked again, and a Host revoked past each is.
fn what_was_replayed_is_not_in_doubt_at_the_next_restore(mut fixture: Fixture<'_>) {
    let shipped = Shipped::of(&mut fixture);
    shipped.record("plane/authority", 3, &revoked(3));
    shipped.record("plane/authority", 4, &revoked(4));
    let settled = |fixture: &mut Fixture<'_>| {
        let report = fixture.reconcile(&shipped, None);
        assert_eq!(report.state, "reconciled", "{report:?}");
        (report.replayed, report.watermark.expect("a number"))
    };
    assert_eq!(settled(&mut fixture), (2, "0.4".to_owned()));
    fixture.restored_again();
    assert_eq!(settled(&mut fixture), (0, "0.4".to_owned()));
    fixture.restored_again();
    shipped.record("plane/authority/tenant/platform", 5, &revoked(5));
    assert_eq!(settled(&mut fixture), (1, "0.5".to_owned()));
    for _ in 0..2 {
        fixture.restored_again();
        assert_eq!(settled(&mut fixture), (0, "0.5".to_owned()));
    }
    assert_eq!(fixture.state().0, [host(3), host(4), host(5)]);
}

/// SEC-010 and Restore and clone: a number given up once, and named then, is not asked again at the
/// next restore, though the Audit Plane keeps it in the trail where the restored Host opened the
/// epoch it goes on in. One sealed since is.
fn what_was_given_up_is_not_asked_again(mut fixture: Fixture<'_>) {
    let shipped = Shipped::of(&mut fixture);
    shipped.record("plane/authority", 3, &revoked(3));
    shipped.record("plane/authority", 5, &granted());
    let report = fixture.reconcile(&shipped, None);
    assert_eq!(report.finding, Some("number_missing"), "{report:?}");
    let report = fixture.reconcile(&shipped, Some(&accept()));
    assert_eq!(report.state, "risk_accepted", "{report:?}");
    assert_eq!(report.not_applied, [format!("0.5 {IDENTITIES}")]);
    for _ in 0..2 {
        fixture.restored_again();
        let report = fixture.reconcile(&shipped, None);
        assert_eq!(report.state, "reconciled", "{report:?}");
        assert_eq!(report.watermark.as_deref(), Some("1.1"));
        assert_eq!(report.replayed, 0);
    }
    fixture.restored_again();
    shipped.record("plane/authority/tenant/platform", 6, &revoked(6));
    let report = fixture.reconcile(&shipped, None);
    assert_eq!(report.finding, Some("trail_forked"), "{report:?}");
    let why = report.why.expect("its words");
    assert!(why.contains("0.6") && !why.contains("0.5"), "{why}");
}

/// SEC-010 and Restore and clone: an Audit Plane restored from before what a settlement judged is
/// `audit_rollback`, its trail gone or shorter, at each restore until it holds it again: a risk
/// accepted meanwhile gives nothing of it up.
fn an_audit_plane_gone_back_is_said_until_it_holds_what_was_judged(mut fixture: Fixture<'_>) {
    const TRAIL: &str = "security:plane/authority";
    let shipped = Shipped::of(&mut fixture);
    shipped.record("plane/authority", 3, &revoked(3));
    shipped.record("plane/authority", 4, &revoked(4));
    assert_eq!(fixture.reconcile(&shipped, None).state, "reconciled");

    let of = (shipped.space.to_string(), TRAIL.to_owned());
    let mut absent = shipped.fetched();
    absent.trails.remove(&of).expect("shipped");
    let mut shorter = shipped.fetched();
    let segment = &mut shorter.trails.get_mut(&of).expect("shipped")[0];
    segment.records.truncate(1);
    segment.seals.truncate(1);
    for (gone_back, settling) in [
        (&absent, None),
        (&shorter, None),
        (&shorter, Some(accept())),
        (&absent, None),
    ] {
        fixture.restored_again();
        let report = fixture.reconcile_of(gone_back, None);
        assert_eq!(report.state, "recovery_uncertain", "{report:?}");
        assert_eq!(report.finding, Some("audit_rollback"), "{report:?}");
        let why = report.why.expect("its words");
        assert!(why.contains(ACTIVE) && why.contains(TRAIL), "{why}");
        // Settled one way or the other, for the next restore to start from.
        let whole = shipped.fetched();
        let of = if settling.is_some() {
            gone_back
        } else {
            &whole
        };
        let report = fixture.reconcile_of(of, settling.as_ref());
        let state = settling.map_or("reconciled", |_| "risk_accepted");
        assert_eq!(report.state, state, "{report:?}");
        // Nothing shows any more that the record still held was judged: it takes access away again.
        let past: &[&str] = match state {
            "risk_accepted" => &["0.3 authority.revocation.recorded"],
            _ => &[],
        };
        assert_eq!(report.applied_past, past, "{report:?}");
        assert_eq!(report.replayed, past.len(), "{report:?}");
    }
    assert_eq!(fixture.state().0, [host(3), host(4)]);
}

#[test]
fn sec_010_an_audit_plane_gone_back_is_said_until_it_holds_what_was_judged() {
    on_a_volume(
        "gone-back",
        an_audit_plane_gone_back_is_said_until_it_holds_what_was_judged,
    );
}

#[cfg(feature = "shared-backend")]
#[test]
fn sec_010_an_audit_plane_gone_back_is_said_until_it_holds_it_on_postgresql_and_s3() {
    on_postgresql_and_s3(
        "gone back on postgresql and s3",
        an_audit_plane_gone_back_is_said_until_it_holds_what_was_judged,
    );
}

#[test]
fn sec_027_what_was_replayed_is_not_in_doubt_at_the_next_restore() {
    on_a_volume(
        "replayed",
        what_was_replayed_is_not_in_doubt_at_the_next_restore,
    );
}

#[cfg(feature = "shared-backend")]
#[test]
fn sec_027_what_was_replayed_is_not_in_doubt_at_the_next_restore_on_postgresql_and_s3() {
    on_postgresql_and_s3(
        "replayed on postgresql and s3",
        what_was_replayed_is_not_in_doubt_at_the_next_restore,
    );
}

#[test]
fn sec_010_what_was_given_up_is_not_asked_again() {
    on_a_volume("given-up", what_was_given_up_is_not_asked_again);
}

#[cfg(feature = "shared-backend")]
#[test]
fn sec_010_what_was_given_up_is_not_asked_again_on_postgresql_and_s3() {
    on_postgresql_and_s3(
        "given up on postgresql and s3",
        what_was_given_up_is_not_asked_again,
    );
}

/// An Audit Plane of the test on the loopback: what it answers at each path, and `503` at every
/// other. Every path asked is kept.
struct Answering {
    url: String,
    asked: Arc<std::sync::Mutex<Vec<String>>>,
}

fn answering(answers: Vec<(String, serde_json::Value)>) -> Answering {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let url = format!("http://{}", listener.local_addr().expect("its address"));
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = Arc::clone(&asked);
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let (mut head, mut byte) = (Vec::new(), [0_u8; 1]);
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
            let mut answers = answers.iter();
            let (status, body) = match answers.find(|(at, _)| *at == path) {
                Some((_, answer)) => ("200 OK", answer.to_string()),
                None => ("503 Service Unavailable", String::new()),
            };
            kept.lock().expect("kept").push(path);
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    Answering { url, asked }
}

impl Answering {
    fn client(&self) -> AuditClient {
        AuditClient::new(
            &self.url,
            &permguard_client::TlsOptions::default(),
            crate::narrator::for_run(false),
        )
        .expect("a client")
    }
}

/// The active Audit Plane, and those before it, the newest first.
const ACTIVE: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/2027";
const BEFORE: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/2026";
const FIRST: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/default";

const ONE: &str = "0198f2aa-0000-7000-8000-000000000001";

/// The Host's view an Audit Plane answers, of `trails`, each a resource of [`ONE`] and its digest.
fn view(trails: &[(&str, &str)]) -> serde_json::Value {
    let trails: Vec<_> = trails
        .iter()
        .map(|(resource, digest)| {
            serde_json::json!({
                "plane_id": ONE, "class": "security", "resource": resource, "digest": digest,
            })
        })
        .collect();
    serde_json::json!({
        "trails": trails, "stated": [{ "plane_id": ONE, "stated_at": "2026-12-30T00:00:00Z" }],
        "gaps": [], "forks": [], "behind": [], "audit_rollback": [],
    })
}

fn exported(record: &str) -> serde_json::Value {
    serde_json::json!({ "records": [{ "record": record }], "checkpoints": [] })
}

fn export_at(digest: &str) -> String {
    format!("/audit/v1/tenants/platform/trails/{digest}/export")
}

/// What was not read of an Audit Plane: its space, its trail and the words saying so.
type Unread<'a> = (Option<&'a str>, Option<&'a str>, &'a str);

/// The trails read, and what is said not to be.
fn read_of(fetched: &Fetched) -> (Vec<&str>, Vec<Unread<'_>>) {
    let trails = fetched.trails.keys().map(|(_, name)| name.as_str());
    let unread = fetched.shortfalls.iter().filter(|(_, shown)| {
        assert_eq!((shown.through, &shown.record), (None, &None));
        shown.finding == Finding::AuditPlaneUnavailable
    });
    let unread = unread.map(|(space, shown)| {
        let words = shown.shown.as_str();
        assert!(words.contains("is not known"), "{words}");
        (space.as_deref(), shown.trail.as_deref(), words)
    });
    (trails.collect(), unread.collect())
}

/// Restore and clone: what could not be read of a trail is missing of that trail alone, said, and
/// what was read of the others is judged; the Audit Planes before the active one are asked whatever
/// it answers, and one that no longer answers is not asked for each trail it lists.
#[test]
fn sec_010_what_an_audit_plane_does_not_answer_is_missing_of_its_trail_alone() {
    let host_id = HostId::from_bytes([1; 16]);
    let at_host = format!("/audit/v1/hosts/{}", host_id.hyphenated());
    let waiting = [Awaiting {
        plane_id: PlaneId::parse(ONE).expect("an id"),
        last: None,
        trails: Some(Vec::new()),
    }];
    let trace = Trace::new(false);
    let fetched = |planes: &[(&str, &Answering)]| {
        let planes: Vec<(String, AuditClient)> = planes
            .iter()
            .map(|(name, plane)| ((*name).to_owned(), plane.client()))
            .collect();
        let active = PermguardId::parse(ACTIVE).expect("an identifier");
        fetched_at(&planes, &host_id, &waiting, Some(&active), &trace)
    };

    // One export refused, one that does not read, and one read.
    let active = answering(vec![
        (
            at_host.clone(),
            view(&[
                ("plane/authority", "one"),
                ("plane/control", "two"),
                ("plane/data", "three"),
            ]),
        ),
        (export_at("two"), exported("not base64!")),
        (export_at("three"), exported("AAAA")),
    ]);
    let before = answering(vec![
        (at_host.clone(), view(&[("plane/authority", "one")])),
        (export_at("one"), exported("BBBB")),
    ]);
    let read = fetched(&[(ACTIVE, &active), (BEFORE, &before)]);
    assert!(read.others.is_empty() && read.before.is_empty());
    assert_eq!(read.answered, [ACTIVE, BEFORE]);
    let (trails, unread) = read_of(&read);
    assert_eq!(trails, ["security:plane/authority", "security:plane/data"]);
    let of: Vec<_> = unread
        .iter()
        .map(|(space, trail, _)| (*space, *trail))
        .collect();
    assert_eq!(
        of,
        [
            (Some(ONE), Some("security:plane/authority")),
            (Some(ONE), Some("security:plane/control"))
        ]
    );
    assert!(unread.iter().all(|(_, _, words)| words.contains(ACTIVE)));

    // The active one down: the one before it is asked, and every space may miss more.
    let down = answering(Vec::new());
    let read = fetched(&[(ACTIVE, &down), (BEFORE, &before)]);
    assert_eq!(read.answered, [BEFORE]);
    let (trails, unread) = read_of(&read);
    assert_eq!(trails, ["security:plane/authority"]);
    let of: Vec<_> = unread
        .iter()
        .map(|(space, trail, _)| (*space, *trail))
        .collect();
    assert_eq!(of, [(None, None)]);

    // The one before it down, and a space nobody asked for: each is said.
    let mut listed = view(&[("plane/data", "three")]);
    listed["trails"][0]["plane_id"] = "0198f2aa-0000-7000-8000-000000000002".into();
    let other = answering(vec![(at_host.clone(), listed)]);
    let read = fetched(&[(ACTIVE, &other), (BEFORE, &down)]);
    assert_eq!(read.before.len(), 1);
    assert_eq!(read.not_answering, [BEFORE]);
    assert_eq!(read_of(&read), (Vec::new(), Vec::new()));
    let others: Vec<_> = read.others.iter().map(String::as_str).collect();
    assert_eq!(others, ["0198f2aa-0000-7000-8000-000000000002"]);

    // It lists many trails and stops answering: each is said, and few are asked.
    let many: Vec<(String, String)> = (0..40)
        .map(|at| (format!("plane/data/{at}"), format!("digest-{at}")))
        .collect();
    let listed: Vec<(&str, &str)> = many
        .iter()
        .map(|(resource, digest)| (resource.as_str(), digest.as_str()))
        .collect();
    let stopping = answering(vec![(at_host, view(&listed))]);
    let read = fetched(&[(ACTIVE, &stopping)]);
    assert_eq!(read_of(&read).1.len(), 40);
    let asked = stopping.asked.lock().expect("kept").len();
    assert!(asked <= 1 + UNANSWERED, "{asked} asked");
}

/// Changing the Audit Plane: one before the active that no longer answers takes nothing from a
/// space the active one proves, and is named where something is missing of the space.
#[test]
fn an_audit_plane_before_the_active_one_that_is_gone_bears_only_on_what_is_missing() {
    on_a_volume("before", |mut fixture| {
        let mut awaiting = fixture.host.marker.awaiting[0].clone();
        let mut fetched = Fetched::default();
        fetched.not_answering((1, "old"), Some(0), "gone", &Trace::new(false));
        let outcome = fixture.host.judge(&awaiting, &fetched);
        assert!(matches!(outcome, Outcome::Proved { .. }), "{outcome:?}");

        awaiting.trails = Some(vec![reconcile::Known {
            name: "security:plane/authority".to_owned(),
            checkpoint: None,
            acknowledged: Some(4),
            last: None,
            judged: None,
        }]);
        fixture.host.marker.awaiting[0] = awaiting.clone();
        let outcome = fixture.host.judge(&awaiting, &fetched);
        let report = fixture.settle(outcome, None).expect("reported");
        assert_eq!(report.finding, Some("audit_plane_unavailable"));
        assert!(report.why.as_deref().is_some_and(|why| why.contains("old")));
        let outcome = fixture.host.judge(&awaiting, &Fetched::default());
        let report = fixture.settle(outcome, None).expect("reported");
        assert_eq!(report.finding, Some("audit_rollback"));
    });
}

/// SEC-027 and Restore and clone: an Audit Plane that does not answer is always named. One the Host
/// may have shipped to since the snapshot, the one its platform record names as active or one that
/// followed it, may alone hold a revocation: the space is `recovery_uncertain`. So is it when nothing
/// says which one that was.
#[test]
fn sec_027_an_audit_plane_shipped_to_since_the_snapshot_and_gone_leaves_the_space_uncertain() {
    on_a_volume("shipped-to", |mut fixture| {
        let host_id = fixture.host.host_id;
        let plane_id = fixture.space.plane_id();
        let answers = |path: String, answer: serde_json::Value| {
            let mut answer = answer;
            answer["stated"][0]["plane_id"] = plane_id.to_string().into();
            answering(vec![(path, answer)])
        };
        let at_host = format!("/audit/v1/hosts/{}", host_id.hyphenated());
        let active = answers(at_host, view(&[]));
        let recovery = answering(vec![(
            format!("/audit/v1/recovery/hosts/{}", host_id.hyphenated()),
            serde_json::json!({
                "plane_id": plane_id.to_string(), "trails": [],
                "completeness": {
                    "stated_at": "2026-12-30T00:00:00Z",
                    "gaps": [], "forks": [], "behind": [], "audit_rollback": [],
                },
            }),
        )]);
        let down = answering(Vec::new());
        let planes = |active: &Answering| {
            [(ACTIVE, active), (BEFORE, &down), (FIRST, &down)]
                .map(|(name, plane)| (name.to_owned(), plane.client()))
        };
        let trace = Trace::new(false);
        let awaiting = fixture.host.marker.awaiting[0].clone();
        let waiting = [awaiting.clone()];
        let other = "permguard://cluster.local/global/local-region/platform/audit-plane/other";
        for (snapshot, missing) in [
            (Some(ACTIVE), vec![]),
            (Some(BEFORE), vec![BEFORE]),
            (Some(FIRST), vec![BEFORE, FIRST]),
            (Some(other), vec![BEFORE, FIRST]),
            (None, vec![BEFORE, FIRST]),
        ] {
            let snapshot = snapshot.map(|text| PermguardId::parse(text).expect("an identifier"));
            let snapshot = snapshot.as_ref();
            for fetched in [
                fetched_at(&planes(&active), &host_id, &waiting, snapshot, &trace),
                recovered_at(&planes(&recovery), &host_id, snapshot, &trace),
            ] {
                assert_eq!(fetched.not_answering, [BEFORE, FIRST]);
                let outcome = fixture.host.judge(&awaiting, &fetched);
                let Outcome::Uncertain { found, .. } = &outcome else {
                    assert!(missing.is_empty(), "{snapshot:?}: {outcome:?}");
                    continue;
                };
                assert_eq!(found.finding, Finding::AuditPlaneUnavailable);
                for plane in &missing {
                    let shown = format!("{plane}, before the active one, did not answer");
                    assert!(found.why.contains(&shown), "{found:?}");
                }
                assert!(!missing.is_empty(), "{snapshot:?}: {found:?}");
            }
        }
        // Named beside a space that is proved, too.
        let snapshot = PermguardId::parse(ACTIVE).expect("an identifier");
        let fetched = fetched_at(
            &planes(&active),
            &host_id,
            &waiting,
            Some(&snapshot),
            &trace,
        );
        let outcome = fixture.host.judge(&awaiting, &fetched);
        let report = fixture.settle_of(outcome, &fetched, None).expect("settled");
        assert_eq!(report.state, "reconciled", "{report:?}");
        assert_eq!(report.not_answering, [BEFORE, FIRST]);
    });
}

/// Restore and clone, the Authority Plane's own export: a trail that does not read is missing of
/// that trail alone, and an Audit Plane that does not answer stops no other from being asked.
#[test]
fn sec_010_what_the_recovery_principal_cannot_read_is_missing_of_its_trail_alone() {
    let host_id = HostId::from_bytes([1; 16]);
    let at = format!("/audit/v1/recovery/hosts/{}", host_id.hyphenated());
    let trail = |resource: &str, record: &str| {
        let mut exported = exported(record);
        exported["trail"] = serde_json::json!({
            "plane_id": ONE, "class": "security", "resource": resource, "digest": resource,
        });
        exported
    };
    let whole = |trails: serde_json::Value| {
        serde_json::json!({
            "plane_id": ONE, "trails": trails,
            "completeness": {
                "stated_at": "2026-12-30T00:00:00Z",
                "gaps": [], "forks": [], "behind": [], "audit_rollback": [],
            },
        })
    };
    let active = answering(vec![(
        at.clone(),
        whole(serde_json::json!([
            trail("plane/authority", "not base64!"),
            trail("host", "AAAA")
        ])),
    )]);
    let before = answering(vec![(
        at,
        whole(serde_json::json!([trail("plane/authority", "BBBB")])),
    )]);
    let trace = Trace::new(false);
    let recovered = |planes: &[(&str, &Answering)]| {
        let planes: Vec<(String, AuditClient)> = planes
            .iter()
            .map(|(name, plane)| ((*name).to_owned(), plane.client()))
            .collect();
        let active = PermguardId::parse(ACTIVE).expect("an identifier");
        recovered_at(&planes, &host_id, Some(&active), &trace)
    };
    let read = recovered(&[(ACTIVE, &active), (BEFORE, &before)]);
    let (trails, unread) = read_of(&read);
    assert_eq!(trails, ["security:host", "security:plane/authority"]);
    assert_eq!(unread.len(), 1, "{unread:?}");
    assert_eq!(unread[0].1, Some("security:plane/authority"));
    assert_eq!(read.answered, [ACTIVE, BEFORE]);

    let down = answering(Vec::new());
    let read = recovered(&[(ACTIVE, &down), (BEFORE, &before)]);
    assert_eq!(read.answered, [BEFORE]);
    let (trails, unread) = read_of(&read);
    assert_eq!(trails, ["security:plane/authority"]);
    assert_eq!((unread.len(), unread[0].1), (1, None));
}

/// SEC-010 and Restore and clone, a Control Plane's space: past the last number proved a Host
/// revoked, at its registrations and at its memberships, is applied, and what enrolls or grants is
/// left, each number answered by what became of its own record whatever the order they hold.
#[test]
fn sec_010_a_control_plane_keeps_what_was_revoked_at_its_registrations_and_memberships() {
    use permguard_host::membership::record::{Entry, Kind as Change};
    use permguard_host::membership::security::{self as memberships, RecordedEntry};
    use permguard_host::registration::registrar::{self, EnrolledHost};

    let enrolled = |name: u8| {
        let identifier = PermguardId::parse(&host(name)).expect("an identifier");
        registrar::Change::Enrolled {
            host_id: HostId::from_bytes([name; 16]),
            host: EnrolledHost {
                identifier,
                host_key: "sha256:key".to_owned(),
                suite: "ed25519-sha256-v1".to_owned(),
                epoch: 1,
                public_key: "a key".to_owned(),
                enrollment: "an enrollment".to_owned(),
                revoked_at: None,
                reported: false,
            },
        }
    };
    let revoked = |name: u8| registrar::Change::HostRevoked {
        host_id: HostId::from_bytes([name; 16]),
        at: 7,
    };
    let registration = |change: registrar::Change| {
        let after = serde_json::to_string(&change).expect("JSON");
        record(
            registrar::AUDIT_RECORDED,
            &[("after", FactValue::Text(after))],
        )
    };
    let membership = |seq: u64, kind: Change, subject: u8| {
        let entry = Entry {
            seq,
            kind,
            subject: [subject; 16],
            epoch: None,
            at: 7,
            operation_id: None,
            previous: Digest::compute(b"before"),
            detail: None,
            statements: Vec::new(),
        };
        let after = memberships::Recorded {
            entries: vec![RecordedEntry {
                entry: URL_SAFE_NO_PAD.encode(entry.encode().expect("encodes")),
                revision: 1,
            }],
        };
        let after = serde_json::to_string(&after).expect("JSON");
        let facts = [("change", kind.as_str().to_owned()), ("after", after)];
        record(
            memberships::AUDIT_RECORDED,
            &facts.map(|(name, value)| (name, FactValue::Text(value))),
        )
    };
    on_a_volume_of(CONTROL, "control", |mut fixture| {
        let outcome = Outcome::Uncertain {
            found: Found::new(Finding::NumberMissing, "0.5 is missing"),
            proved: Some(seq(0, 4)),
            mutations: vec![
                numbered(3, Standing::Proved, registration(enrolled(1))),
                numbered(4, Standing::Proved, membership(1, Change::HostRevoked, 3)),
                numbered(6, Standing::Past, membership(2, Change::Granted, 8)),
                numbered(7, Standing::Past, registration(enrolled(2))),
                numbered(8, Standing::Past, membership(3, Change::HostRevoked, 1)),
                numbered(9, Standing::Past, registration(revoked(1))),
            ],
        };
        let report = fixture.settle(outcome, Some(&accept())).expect("settled");
        assert_eq!(report.state, "risk_accepted", "{report:?}");
        assert_eq!(report.replayed, 4, "{report:?}");
        let left = [
            format!("0.6 {}", memberships::AUDIT_RECORDED),
            format!("0.7 {}", registrar::AUDIT_RECORDED),
        ];
        assert_eq!(report.not_applied, left);
        let stores = (fixture.host.stores)(Some(&fixture.space));
        let Some(Stores::Control {
            registrations,
            members,
            ..
        }) = stores.ok()
        else {
            unreachable!("a Control Plane's")
        };
        let hosts = registrations.load().expect("read").hosts;
        let held: Vec<_> = hosts
            .iter()
            .map(|(host_id, held)| (*host_id, held.revoked_at))
            .collect();
        assert_eq!(held, [(HostId::from_bytes([1; 16]), Some(7))]);
        let entries = members.entries().expect("read");
        assert_eq!(entries.len(), 2, "both revocations: {entries:?}");
        let recorded = fixture.recorded(restore::AUDIT_RISK_ACCEPTED);
        let [(_, opening)] = &recorded[..] else {
            panic!("one record: {recorded:?}");
        };
        assert_eq!(text(opening, "not_applied"), "0.6-0.7");
    });
}

/// SEC-010 and Restore and clone, the Host's own space: past the last number proved a key revoked is
/// revoked again in its ring, and an Authority Plane's fingerprint is not trusted; the epoch opens in
/// the Host's own trail.
#[test]
fn sec_010_the_host_s_own_space_keeps_a_key_revoked_and_trusts_nothing_new() {
    use permguard_host::restore::host;
    use permguard_host_core::rings::HOST_OPERATIONS;

    on_a_volume("own", |mut fixture| {
        let Some(Stores::Host(state)) = (fixture.host.stores)(None).ok() else {
            unreachable!("the Host's")
        };
        let ring = Arc::clone(&state.rings[0]);
        let kid = ring.view().expect("a view").keys[0].kid.clone();
        assert!(ring.check_revocable(&kid).is_ok());
        let facts = |facts: &[(&'static str, &str)]| -> Vec<(&'static str, FactValue)> {
            let facts = facts.iter();
            facts
                .map(|(name, value)| (*name, FactValue::Text((*value).to_owned())))
                .collect()
        };
        let revoked = facts(&[
            ("ring", HOST_OPERATIONS),
            ("kid", &kid),
            ("reason", "key-compromise"),
        ]);
        let identity = format!("sha256:{}", "0123456789abcdef".repeat(4));
        let trusted = facts(&[("identity", &identity), ("issuer", AUTHORITY)]);
        let outcome = Outcome::Uncertain {
            found: Found::new(Finding::NumberMissing, "0.3 is missing"),
            proved: Some(seq(0, 2)),
            mutations: vec![
                numbered(4, Standing::Past, record(host::TRUSTED, &trusted)),
                numbered(5, Standing::Past, record(host::REVOKED, &revoked)),
            ],
        };
        let report = fixture.settle_own(outcome, &accept());
        assert_eq!(report.state, "risk_accepted", "{report:?}");
        assert_eq!(report.replayed, 1);
        assert_eq!(report.not_applied, [format!("0.4 {}", host::TRUSTED)]);
        assert!(ring.check_revocable(&kid).is_err(), "revoked again");
        assert!(state.held.keys().expect("read").is_none());
        let recorded = fixture.recorded(restore::AUDIT_RISK_ACCEPTED);
        let [(resource, opening)] = &recorded[..] else {
            panic!("one record: {recorded:?}");
        };
        assert_eq!(resource, "host");
        assert_eq!(text(opening, "not_applied"), "0.4");
    });
}
