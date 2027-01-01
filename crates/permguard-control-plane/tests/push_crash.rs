// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! WP-7.12: a push interrupted at every step recovers to a consistent store.
//!
//! The test binary runs itself as the child: an ignored test pushes one commit through the engine
//! (negotiate, upload, commit) on the directory the parent names, and aborts at the crash point and
//! pass the parent chose (`PERMGUARD_CRASH_AT`, `PERMGUARD_CRASH_HIT`): every phase of the mutation
//! transaction the ref update runs in, and every step of the atomic writes of the session records
//! and the ref. The parent resolves what the crash left open, as a starting Control Plane does,
//! then retries the same push as a client would, and requires the ref at the pushed head at
//! counter 1, the session committed with nothing left reserved, and no operation left open.
//! Every head statement the child signed before it crashed names a ref state the store committed
//! (SEC-006). The same push on `postgresql-s3` is crashed on both sides of the commit of each
//! operation it runs, the one durable step of that backend's mutation engine. Built with the
//! `crash-points` feature only.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use permguard_control_plane::engine::{
    ANNOTATION_POLICY_ID, ANNOTATION_POLICY_KIND, Engine, EngineError, EngineLimits,
    LedgerIdentity, MEDIA_TYPE_MANIFEST, MEDIA_TYPE_POLICY_CEDAR, TransferPolicy,
};
use permguard_control_plane::store::Ledgers as _;
use permguard_control_plane::store::{FileLedgers, FileObjectStore, LedgerStore, RefDomain};
use permguard_control_plane::transfer::{Direction, State};
use permguard_core::identifier::{HostId, LedgerId, ZoneId};
use permguard_host::composition::MutationHandle;
use permguard_host::operations::mutation::Mutations;
use permguard_notp::{CommitPushRequest, NegotiatePushRequest, ObjectClaim, UploadObjectsRequest};
use permguard_objects::digest::Digest;
use permguard_objects::manifest::{
    KIND_POLICY, Manifest, PROFILE_PDP_V1, Partition, Profile, Requirement, Runtime,
};
use permguard_objects::object::{Blob, Commit, Kind, Tree, TreeEntry};
use permguard_objects::policy_id::derive_policy_id;
use permguard_objects::semver::Constraint;
use permguard_objects::statement::SignedHead;
use ring::signature::Ed25519KeyPair;

const CHILD_DIRECTORY: &str = "PERMGUARD_PUSH_CRASH_DIRECTORY";
/// On `postgresql-s3`, the schema and the bucket's prefix of the ledger the child pushes to.
const CHILD_SCHEMA: &str = "PERMGUARD_PUSH_CRASH_SCHEMA";
const CHILD_PREFIX: &str = "PERMGUARD_PUSH_CRASH_PREFIX";
const ZONE: ZoneId = ZoneId::from_bytes([0xa1; 16]);
const LEDGER: LedgerId = LedgerId::from_bytes([0xb1; 16]);
const REQUEST: &str = "push-1";
/// A fixed key: the child and the parent sign alike.
const SEED: [u8; 32] = [0x2a; 32];

/// The crash points a push passes through: the transaction's phases and the atomic writes.
const POINTS: &[&str] = &[
    "mutation.intent_written",
    "mutation.intent_audited",
    "mutation.applied",
    "mutation.committed",
    "mutation.applied_audited",
    "mutation.projected",
    "view.temp_written",
    "view.temp_flushed",
    "view.renamed",
    "view.parent_flushed",
    "journal.frame_written",
    "journal.frame_flushed",
];

/// The passes tried at each point: the session records, the ref and the audit records each pass
/// through the writes, so the n-th pass is a different step of the push.
const HITS: u64 = 4;

fn manifest() -> Manifest {
    Manifest {
        kind: KIND_POLICY.into(),
        name: "crash".into(),
        description: String::new(),
        author: String::new(),
        license: String::new(),
        runtimes: BTreeMap::from([(
            "cedar".to_owned(),
            Runtime {
                language: Requirement {
                    name: "cedar".into(),
                    constraint: Constraint::parse(">=4.0.0").unwrap(),
                },
                engine: Requirement {
                    name: "permguard".into(),
                    constraint: Constraint::parse(">=0.1.0 <0.2.0").unwrap(),
                },
            },
        )]),
        partitions: BTreeMap::from([(
            "cedar".to_owned(),
            Partition {
                interfaces: Vec::new(),
                runtime: "cedar".into(),
                media_types: vec![MEDIA_TYPE_POLICY_CEDAR.to_owned()],
                schema: false,
                artifacts: Vec::new(),
                history: None,
                input: None,
            },
        )]),
        profiles: BTreeMap::from([(
            "default".to_owned(),
            Profile {
                r#type: PROFILE_PDP_V1.into(),
                partitions: vec!["cedar".into()],
            },
        )]),
    }
}

/// One commit's closure, and its head.
fn commit() -> (Vec<Vec<u8>>, Digest) {
    let source = "permit(principal, action, resource);";
    let policy = Blob {
        media_type: MEDIA_TYPE_POLICY_CEDAR.into(),
        data: source.as_bytes().to_vec(),
    }
    .encode()
    .unwrap();
    let manifest = Blob {
        media_type: MEDIA_TYPE_MANIFEST.into(),
        data: manifest().encode().unwrap(),
    }
    .encode()
    .unwrap();
    let annotations = BTreeMap::from([
        (
            ANNOTATION_POLICY_ID.to_owned(),
            derive_policy_id(source.as_bytes()),
        ),
        (ANNOTATION_POLICY_KIND.to_owned(), "policy".to_owned()),
    ]);
    let partition = Tree {
        entries: vec![TreeEntry {
            kind: Kind::Blob,
            digest: Digest::compute(&policy),
            name: "rules.cedar".into(),
            annotations,
        }],
    }
    .encode()
    .unwrap();
    let root = Tree {
        entries: vec![
            TreeEntry {
                kind: Kind::Tree,
                digest: Digest::compute(&partition),
                name: "cedar".into(),
                annotations: BTreeMap::new(),
            },
            TreeEntry {
                kind: Kind::Blob,
                digest: Digest::compute(&manifest),
                name: "manifest".into(),
                annotations: BTreeMap::new(),
            },
        ],
    }
    .encode()
    .unwrap();
    let commit = Commit {
        tree: Digest::compute(&root),
        manifest: Digest::compute(&manifest),
        predecessors: Vec::new(),
        author: "crash".into(),
        author_at: 1_787_836_800,
        message: "crash".into(),
    }
    .encode()
    .unwrap();
    let head = Digest::compute(&commit);
    (vec![policy, manifest, partition, root, commit], head)
}

/// The pieces of a Control Plane: the ledger's store and the mutation transaction, and `root`,
/// where the statements it signs are kept as they leave the signer.
struct Plane {
    root: PathBuf,
    store: Arc<dyn LedgerStore>,
    mutations: MutationHandle,
    /// The file engine, whose journal a crash may leave an operation open in; none on
    /// `postgresql-s3`, where an operation is one transaction.
    engine: Option<Arc<Mutations>>,
    key: Ed25519KeyPair,
}

impl Plane {
    fn open(root: &Path) -> Self {
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root.join("volume"),
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("the volume is claimed");
        let engine = Arc::new(
            Mutations::open_offline(&volume, permguard_host::audit::REGISTRY, "crash")
                .expect("it opens"),
        );
        std::mem::forget(volume);
        Self {
            root: root.to_path_buf(),
            store: Arc::new(FileObjectStore::new(
                root.join("zones")
                    .join("tenants")
                    .join("platform")
                    .join("zones")
                    .join(ZONE.to_string())
                    .join("ledgers")
                    .join(LEDGER.to_string()),
            )),
            mutations: MutationHandle::new(
                Arc::clone(&engine),
                permguard_control_plane::store::REFS_DOMAIN,
            ),
            engine: Some(engine),
            key: Ed25519KeyPair::from_seed_unchecked(&SEED).expect("the key"),
        }
    }

    /// The same Control Plane on `postgresql-s3`: its ledger's rows in `schema`, its objects under
    /// `prefix` of the test bucket, every ref update an operation of that backend's engine; the
    /// statements it signs kept in `root`. `None` when the run names no servers.
    fn on_postgres(root: &Path, schema: &str, prefix: &str) -> Option<Self> {
        let test = "sec_006_a_head_statement_is_signed_only_once_its_ref_update_commits_on_postgresql_and_s3";
        let server = permguard_host_postgres::testing::server(test)?;
        let database = permguard_postgres::Database::connect(
            permguard_host_postgres::testing::config(&server, Some(schema.to_owned()), 4),
        )
        .expect("the database answers");
        let tls = permguard_s3::testing::roots()
            .map_or(permguard_s3::Tls::Disabled, permguard_s3::Tls::Verified);
        let bucket =
            permguard_s3::Bucket::connect(permguard_s3::testing::config(test, prefix, tls)?)
                .expect("the bucket answers");
        Some(Self {
            root: root.to_path_buf(),
            store: permguard_control_plane_postgres_s3::PostgresLedgers::new(
                database.clone(),
                bucket,
                permguard_host_core::ids::PlaneId::from_bytes([0x5c; 16]),
            )
            .ledger(permguard_core::identifier::Tenant::Platform, ZONE, LEDGER),
            mutations: MutationHandle::over(
                Arc::new(permguard_host_postgres::testing::engine(database)),
                permguard_control_plane::store::REFS_DOMAIN,
            ),
            engine: None,
            key: Ed25519KeyPair::from_seed_unchecked(&SEED).expect("the key"),
        })
    }

    /// The operations a crash left open: none once a start has resolved them.
    fn open_operations(&self) -> usize {
        self.engine
            .as_ref()
            .map_or(0, |engine| engine.open_intents().len())
    }

    fn engine(&self) -> Engine<'_> {
        Engine {
            store: &*self.store,
            identity: LedgerIdentity {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone_id: ZONE,
                ledger_id: LEDGER,
            },
            authority: HostId::from_bytes([0x11; 16]),
            ring: (0, Digest::from_raw([0; 32])),
            limits: EngineLimits {
                max_batch_bytes: 8 * 1024 * 1024,
                max_batch_objects: 100,
                max_push_objects: 100,
                max_push_bytes: 8 * 1024 * 1024,
                ledger_quota_bytes: 64 * 1024 * 1024,
            },
            enabled: permguard_languages::registry::Enabled::everything(),
            clock: &permguard_core::time::SystemClock,
            caller: "operator".into(),
            transfer: TransferPolicy {
                ttl: std::time::Duration::from_secs(900),
                grace: std::time::Duration::from_secs(3600),
            },
            mutations: &self.mutations,
        }
    }

    /// One whole push, as a client runs it: negotiate (resuming a session it opened before),
    /// upload what is missing, commit.
    fn push(&self) -> Result<u64, EngineError> {
        let (objects, head) = commit();
        let engine = self.engine();
        let negotiated = engine.negotiate_push(&NegotiatePushRequest {
            r#ref: "main".into(),
            new_head: head.clone(),
            expected_ref: None,
            closure: objects
                .iter()
                .map(|bytes| ObjectClaim {
                    digest: Digest::compute(bytes),
                    size: bytes.len() as u64,
                })
                .collect(),
            request_id: REQUEST.into(),
        })?;
        let missing: Vec<Vec<u8>> = objects
            .into_iter()
            .filter(|bytes| negotiated.missing.contains(&Digest::compute(bytes)))
            .collect();
        if !missing.is_empty() {
            engine.upload(&UploadObjectsRequest {
                objects: missing,
                compression: None,
                transfer_id: negotiated.transfer_id,
            })?;
        }
        // Each statement signed is kept beside the volume as it leaves the signer: what a crash
        // after it could have answered.
        let signer = |statement: &permguard_objects::statement::HeadStatement| {
            let envelope = SignedHead::sign(statement, &self.key, b"crash")
                .and_then(|signed| signed.encode())
                .map_err(|error| EngineError::Internal {
                    detail: error.to_string(),
                })?;
            std::fs::write(
                self.root.join(format!("signed-{}", statement.counter)),
                &envelope,
            )
            .map_err(|error| EngineError::Internal {
                detail: error.to_string(),
            })?;
            Ok(envelope)
        };
        engine
            .commit_push(
                &CommitPushRequest {
                    r#ref: "main".into(),
                    new_head: head,
                    expected_ref: None,
                    transfer_id: negotiated.transfer_id,
                    request_id: REQUEST.into(),
                },
                &signer,
            )
            .map(|committed| committed.counter)
    }
}

/// The child: pushes until the crash point the parent chose aborts it.
#[test]
#[ignore = "the crash test's child, run by `a_push_interrupted_at_every_step_recovers`"]
fn child_pushes_until_it_crashes() {
    let Ok(root) = std::env::var(CHILD_DIRECTORY) else {
        return;
    };
    let plane = match (std::env::var(CHILD_SCHEMA), std::env::var(CHILD_PREFIX)) {
        (Ok(schema), Ok(prefix)) => {
            Plane::on_postgres(Path::new(&root), &schema, &prefix).expect("the servers")
        }
        _ => Plane::open(Path::new(&root)),
    };
    let _ = plane.push();
}

fn crash(root: &Path, point: &str, hit: u64) -> std::process::ExitStatus {
    crash_on(root, None, point, hit)
}

/// The child pushing to the ledger in `root`, or with `backend` (its schema and its bucket's
/// prefix) on `postgresql-s3`, crashed at `point`'s `hit`-th pass.
fn crash_on(
    root: &Path,
    backend: Option<(&str, &str)>,
    point: &str,
    hit: u64,
) -> std::process::ExitStatus {
    let mut child = Command::new(std::env::current_exe().expect("the test binary is known"));
    child
        .args([
            "--ignored",
            "--exact",
            "child_pushes_until_it_crashes",
            "--nocapture",
        ])
        .env(CHILD_DIRECTORY, root)
        .env(permguard_host_core::storage::crash::CRASH_AT, point)
        .env(
            permguard_host_core::storage::crash::CRASH_HIT,
            hit.to_string(),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some((schema, prefix)) = backend {
        child.env(CHILD_SCHEMA, schema).env(CHILD_PREFIX, prefix);
    }
    child.status().expect("the child runs")
}

#[cfg(unix)]
fn aborted(status: std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt as _;
    status.signal() == Some(6)
}

#[cfg(not(unix))]
fn aborted(status: std::process::ExitStatus) -> bool {
    matches!(status.code(), Some(3) | Some(-1_073_740_791))
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pg-push-crash-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory");
    dir
}

#[test]
fn a_push_interrupted_at_every_step_recovers() {
    let mut crashed = 0;
    for point in POINTS {
        for hit in 1..=HITS {
            let root = scratch(&format!("{}-{hit}", point.replace('.', "-")));
            let status = crash(&root, point, hit);
            if !aborted(status) {
                // The push passes the point fewer times than `hit`: it finished whole.
                assert!(
                    status.success(),
                    "{point} pass {hit}: the child failed otherwise"
                );
                continue;
            }
            crashed += 1;

            // What a starting Control Plane does: resolve the ref updates the crash left open.
            let plane = Plane::open(&root);
            plane
                .mutations
                .recover(&RefDomain {
                    ledgers: std::sync::Arc::new(FileLedgers::new(root.join("zones"))),
                })
                .expect("recovery runs");
            assert_eq!(
                plane.open_operations(),
                0,
                "{point} pass {hit}: an operation is left open"
            );

            // The client retries the same push, and it lands once.
            let counter = plane
                .push()
                .unwrap_or_else(|error| panic!("{point} pass {hit}: the retry failed: {error}"));
            assert_eq!(counter, 1, "{point} pass {hit}: the ref moved twice");
            let (_, head) = commit();
            let state = plane.store.read_ref("main").unwrap().expect("the ref");
            assert_eq!((state.head, state.counter), (head, 1), "{point} pass {hit}");
            let transfers = plane.store.transfers().unwrap();
            let session = transfers
                .find_request("operator", Direction::Push, REQUEST)
                .unwrap()
                .expect("the session is kept");
            assert_eq!(session.state, State::Committed, "{point} pass {hit}");
            assert_eq!(transfers.reserved().unwrap(), 0, "{point} pass {hit}");
            assert_eq!(
                plane.open_operations(),
                0,
                "{point} pass {hit}: the retry left an operation open"
            );
        }
    }
    assert!(
        crashed >= POINTS.len(),
        "only {crashed} rounds crashed: the points are not on the push's path"
    );
}

/// The head statements the child signed before it crashed, as they left the signer.
fn statements(root: &Path) -> Vec<Vec<u8>> {
    std::fs::read_dir(root)
        .expect("the scratch directory")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("signed-"))
        .map(|entry| std::fs::read(entry.path()).expect("the statement"))
        .collect()
}

/// What SEC-006 asks of a crash at `point`'s `hit`-th pass, once a start resolved it: with no ref
/// committed, no statement was signed; every statement signed names the ref state committed.
/// Whether the ref's update committed.
fn signed_only_what_committed(plane: &Plane, signed: Vec<Vec<u8>>, point: &str, hit: u64) -> bool {
    let held = plane.store.read_ref("main").unwrap();
    if held.is_none() {
        assert!(
            signed.is_empty(),
            "{point} pass {hit}: signed, and no ref committed"
        );
    }
    for envelope in signed {
        let statement = SignedHead::decode(&envelope)
            .and_then(|head| head.statement_unverified())
            .expect("a statement");
        let held = held
            .as_ref()
            .unwrap_or_else(|| panic!("{point} pass {hit}: signed, and no ref committed"));
        assert_eq!(
            (&held.head, held.counter),
            (&statement.digest, statement.counter),
            "{point} pass {hit}: the statement names the state committed"
        );
    }
    held.is_some()
}

/// SEC-006 (`req1-iam-community.md` One identifier, one writer): nothing is signed for a state
/// not yet durable. A push crashed at every step of the transaction that moves its ref, before
/// its commit and after it, signed a head statement only for a ref update that committed: a crash
/// before the commit left no statement, and any statement that left the signer names the ref state
/// a starting Control Plane finds.
#[test]
fn sec_006_a_head_statement_is_signed_only_once_its_ref_update_commits() {
    let mut crashed = 0;
    let (mut committed, mut uncommitted) = (0, 0);
    for point in POINTS {
        for hit in 1..=HITS {
            let root = scratch(&format!("sec-006-{}-{hit}", point.replace('.', "-")));
            if !aborted(crash(&root, point, hit)) {
                continue;
            }
            crashed += 1;
            let signed = statements(&root);
            let plane = Plane::open(&root);
            plane
                .mutations
                .recover(&RefDomain {
                    ledgers: std::sync::Arc::new(FileLedgers::new(root.join("zones"))),
                })
                .expect("recovery runs");
            if signed_only_what_committed(&plane, signed, point, hit) {
                committed += 1;
            } else {
                uncommitted += 1;
            }
        }
    }
    assert!(crashed >= POINTS.len(), "the points are on the push's path");
    assert!(
        committed > 0 && uncommitted > 0,
        "crashes on both sides of the ref's commit: {committed} after it, {uncommitted} before"
    );
}

/// SEC-006 and SEC-042 on `postgresql-s3` (D-1088): the PostgreSQL ledger's crash round. The
/// same push, its objects in the bucket and every session record and ref update an operation of
/// that backend's engine, crashed before the commit of each operation and right after it. A
/// crash before the ref's update commits leaves no ref and no statement; any statement signed
/// names the ref state committed; and the push sent again lands once, its session committed and
/// nothing left reserved.
#[test]
fn sec_006_a_head_statement_is_signed_only_once_its_ref_update_commits_on_postgresql_and_s3() {
    let test =
        "sec_006_a_head_statement_is_signed_only_once_its_ref_update_commits_on_postgresql_and_s3";
    let Some(server) = permguard_host_postgres::testing::server(test) else {
        return;
    };
    if permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled).is_none() {
        return;
    }
    let points = permguard_host_postgres::mutations::CRASH_POINTS;
    let mut crashed = 0;
    let (mut committed, mut uncommitted) = (0, 0);
    for point in points {
        for hit in 1..=HITS {
            let tag = format!("pg-sec-006-{}-{hit}", point.replace('.', "-"));
            let root = scratch(&tag);
            let case = permguard_host_postgres::testing::scratch_for(
                &server,
                8,
                &[permguard_control_plane::database::SCHEMA],
            );
            let prefix = format!("{tag}-{}-{}/", std::process::id(), case.schema);
            let status = crash_on(&root, Some((&case.schema, &prefix)), point, hit);
            if !aborted(status) {
                // The push runs fewer operations than `hit`: it finished whole.
                assert!(
                    status.success(),
                    "{point} pass {hit}: the child failed otherwise"
                );
                continue;
            }
            crashed += 1;
            let signed = statements(&root);
            let plane =
                Plane::on_postgres(&root, &case.schema, &prefix).expect("the servers answer");
            if signed_only_what_committed(&plane, signed, point, hit) {
                committed += 1;
            } else {
                uncommitted += 1;
            }

            // The client sends the same push again, and it lands once.
            let counter = plane
                .push()
                .unwrap_or_else(|error| panic!("{point} pass {hit}: the retry failed: {error}"));
            assert_eq!(counter, 1, "{point} pass {hit}: the ref moved twice");
            let (_, head) = commit();
            let state = plane.store.read_ref("main").unwrap().expect("the ref");
            assert_eq!((state.head, state.counter), (head, 1), "{point} pass {hit}");
            let transfers = plane.store.transfers().unwrap();
            let session = transfers
                .find_request("operator", Direction::Push, REQUEST)
                .unwrap()
                .expect("the session is kept");
            assert_eq!(session.state, State::Committed, "{point} pass {hit}");
            assert_eq!(transfers.reserved().unwrap(), 0, "{point} pass {hit}");
        }
    }
    assert!(
        crashed >= points.len(),
        "only {crashed} rounds crashed: the points are not on the push's path"
    );
    assert!(
        committed > 0 && uncommitted > 0,
        "crashes on both sides of the ref's commit: {committed} after it, {uncommitted} before"
    );
}
