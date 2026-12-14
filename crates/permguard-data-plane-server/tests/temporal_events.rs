// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The temporal interface, end to end: a real ledger on a real volume, a real journal on a real
//! disk, and the real submission path, over both transports.
//!
//! Nothing here is a stand-in. The ledger is built out of the same objects a `permguard apply`
//! pushes, the artifacts are Dogwood's own from its `read_login_not_logout` example, and the
//! journal is the one a plane writes — because what is worth testing is precisely that *those*
//! turn into an answer, and that the answer is the one upstream records for the same trace.
//!
//! | | |
//! | --- | --- |
//! | upstream's own trace produces upstream's own verdicts, through Permguard's contract | |
//! | a history-only kind returns a receipt and never a fabricated verdict | |
//! | the event is durable before the answer leaves, and the watermark says where | |
//! | a retry of one occurrence is answered as one, and never observed twice | |
//! | one id with different content is a conflict, resolved by neither | |
//! | a caller cannot pin its own history, name its own producer, or state its own sequence | |
//! | HTTP and gRPC answer the same thing, from the same path | |

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod recorder;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use permguard_core::{Disclosure, Metrics};
use permguard_data_plane::authz::cache::Cache;
use permguard_data_plane::authz::decide::Decider;
use permguard_data_plane::authz::store::{Identity, Mirror};
use permguard_data_plane::blocking::Blocking;
use permguard_data_plane::temporal::configuration;
use permguard_data_plane::temporal::streams::Streams;
use permguard_data_plane::temporal::submit::Submitter;
use permguard_events::journal::Bounds;
use permguard_languages::dogwood_artifacts;
use permguard_languages::registry;
use permguard_mirror::objects;
use permguard_mirror::store::FsStore;

fn blocking() -> Blocking {
    Blocking::new(
        permguard_core::config::default_max_blocking(),
        Metrics::none(),
    )
}
use permguard_objects::manifest::{
    ArtifactContract, Manifest, Partition, Profile, Requirement, Runtime,
};
use permguard_objects::object::{Blob, Commit, Kind, Tree, TreeEntry};
use permguard_objects::policy_id::{ANNOTATION_POLICY_ID, ANNOTATION_POLICY_KIND};
use permguard_objects::semver::Constraint;

/// The authority every mirror of these tests lives under (WP-7.2a): a mirror in a configured URL's
/// shape is never served since WP-7.7.
const MIRROR_AUTHORITY: &str = "11111111111111111111111111111111";
/// The task the mirrors of these tests were listed by: the local task.
const MIRROR_TASK: &str = "00000000-0000-0000-0000-000000000000/local";

const POLICY: &str =
    include_str!("../../permguard-data-plane/tests/fixtures/read-login-not-logout.dw");
const ACTION_SCHEMA: &str =
    include_str!("../../permguard-data-plane/tests/fixtures/read-login-not-logout.cedarschema");
const EVENT_SCHEMA: &str =
    include_str!("../../permguard-data-plane/tests/fixtures/pinned.dwschema");

const ZONE: &str = "acme";
const LEDGER: &str = "agent-governance";
/// What storage is keyed by: a request may name either, and one ledger keeps one journal.
/// The zone's shared pseudonyms, as the Host's coordinator holds them (WP-3.3).
fn subjects() -> Option<Arc<permguard_host::secrets::ZoneHandle>> {
    let coordinator = permguard_host::secrets::Coordinator::new(
        permguard_host::secrets::Root::from_material(
            &[0x5a; 32],
            permguard_host::secrets::KeyVersion::new(1).expect("v1"),
        )
        .expect("a root"),
        [1; 16],
    );
    Some(Arc::new(permguard_host::secrets::ZoneHandle::coordinated(
        permguard_host::secrets::ZonePurpose::AuditPseudonym,
        coordinator,
    )))
}

const ZONE_ID: &str = "01a3185c-5000-7000-8000-000000000a01";
const LEDGER_ID: &str = "01a3185c-5000-7000-8000-000000000b01";
const PROFILE: &str = "temporal";
/// The second profile of [`manifest_two_profiles`], over its own identical partition.
const AUDIT_PROFILE: &str = "audit";

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pg-temporal-e2e-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");

    dir
}

/// The manifest of a Dogwood ledger with one temporal profile.
fn manifest() -> Manifest {
    let mut runtimes = BTreeMap::new();
    runtimes.insert(
        permguard_languages::DOGWOOD.to_owned(),
        Runtime {
            language: Requirement {
                name: permguard_languages::DOGWOOD.to_owned(),
                constraint: Constraint::parse(">=1.0.0").expect("a constraint"),
            },
            engine: Requirement {
                name: registry::ENGINE_NAME.to_owned(),
                constraint: Constraint::parse(">=0.0.0").expect("a constraint"),
            },
        },
    );

    let mut media_types = vec![permguard_languages::MEDIA_TYPE_POLICY_DOGWOOD.to_owned()];
    media_types.extend(
        dogwood_artifacts::all()
            .iter()
            .map(|artifact| artifact.media_type().to_owned()),
    );
    media_types.sort();

    let mut partitions = BTreeMap::new();
    partitions.insert(
        "governance".to_owned(),
        Partition {
            interfaces: Vec::new(),
            runtime: permguard_languages::DOGWOOD.to_owned(),
            media_types,
            // A Dogwood partition states its contents by name: `schema: bool` cannot say which of
            // several schemas is meant.
            schema: false,
            artifacts: vec![
                ArtifactContract {
                    r#type: dogwood_artifacts::ACTION_SCHEMA.to_owned(),
                    required: true,
                },
                ArtifactContract {
                    r#type: dogwood_artifacts::EVENT_SCHEMA.to_owned(),
                    required: false,
                },
            ],
            history: None,
            input: Some(permguard_objects::manifest::InputContract {
                r#type: permguard_languages::event::EVENT_TYPE.to_owned(),
                required: true,
            }),
        },
    );

    let mut profiles = BTreeMap::new();
    profiles.insert(
        PROFILE.to_owned(),
        Profile {
            r#type: permguard_objects::manifest::PROFILE_PDP_TEMPORAL_V1ALPHA1.to_owned(),
            partitions: vec!["governance".to_owned()],
        },
    );

    Manifest {
        kind: "policy".to_owned(),
        name: "temporal-e2e".to_owned(),
        description: "a Dogwood ledger built by the temporal tests".to_owned(),
        author: "Nitro Agility S.r.l.".to_owned(),
        license: "Apache-2.0".to_owned(),
        runtimes,
        partitions,
        profiles,
    }
}

/// The same ledger, with a second partition identical to the first behind its own profile.
///
/// Two profiles that range over one history is the shape the per-partition replay note exists for:
/// each profile's rebuild touches only its own partitions, and a note kept per history would let
/// one profile's rebuild mark the other's engine clean.
fn manifest_two_profiles() -> Manifest {
    let mut manifest = manifest();
    let audit = manifest
        .partitions
        .get("governance")
        .expect("the base manifest declares governance")
        .clone();
    manifest.partitions.insert("audit".to_owned(), audit);
    manifest.profiles.insert(
        AUDIT_PROFILE.to_owned(),
        Profile {
            r#type: permguard_objects::manifest::PROFILE_PDP_TEMPORAL_V1ALPHA1.to_owned(),
            partitions: vec!["audit".to_owned()],
        },
    );

    manifest
}

/// Writes a mirror the way a synchronization round leaves one.
fn provision(root: &Path, manifest: &Manifest) -> Mirror {
    provision_with(
        root,
        manifest,
        ("01a0-read-login-not-logout", POLICY),
        &[
            (dogwood_artifacts::ACTION_SCHEMA, ACTION_SCHEMA),
            (dogwood_artifacts::EVENT_SCHEMA, EVENT_SCHEMA),
        ],
    )
}

/// The same mirror, holding the policy and the artifacts a test chooses.
fn provision_with(
    root: &Path,
    manifest: &Manifest,
    (policy_id, policy): (&str, &str),
    artifacts: &[(&str, &str)],
) -> Mirror {
    let path = root.join(MIRROR_AUTHORITY).join(ZONE_ID).join(LEDGER_ID);
    std::fs::create_dir_all(&path).expect("the mirror directory is created");
    let store = FsStore::new(&path);

    let put_blob = |media_type: &str, data: &[u8]| {
        let blob = Blob {
            media_type: media_type.to_owned(),
            data: data.to_vec(),
        };
        let bytes = blob.encode().expect("the blob encodes");

        objects::put(&store, "objects", &bytes).expect("the blob is stored")
    };

    let manifest_digest = put_blob(
        permguard_objects::manifest::MEDIA_TYPE,
        &manifest.encode().expect("it encodes"),
    );

    let mut entries = Vec::new();
    let digest = put_blob(
        permguard_languages::MEDIA_TYPE_POLICY_DOGWOOD,
        policy.as_bytes(),
    );
    let mut annotations = BTreeMap::new();
    annotations.insert(ANNOTATION_POLICY_ID.to_owned(), policy_id.to_owned());
    annotations.insert(ANNOTATION_POLICY_KIND.to_owned(), "policy".to_owned());
    entries.push(TreeEntry {
        kind: Kind::Blob,
        digest,
        name: "policy.dw".to_owned(),
        annotations,
    });
    for (type_name, source) in artifacts.iter().copied() {
        let artifact = permguard_languages::artifact::artifact_type(type_name).expect("registered");
        let digest = put_blob(artifact.media_type(), source.as_bytes());
        entries.push(TreeEntry {
            kind: Kind::Blob,
            digest,
            name: artifact
                .canonical_filename()
                .expect("these two reserve a name")
                .to_owned(),
            annotations: BTreeMap::new(),
        });
    }
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    let tree = Tree { entries };
    let bytes = tree.encode().expect("the tree encodes");
    let partition_digest = objects::put(&store, "objects", &bytes).expect("the tree is stored");

    // One entry per declared partition, all pointing at the same tree: the tests that need two
    // partitions need them to hold the same policy, not different ones.
    let root_tree = Tree {
        entries: manifest
            .partitions
            .keys()
            .map(|name| TreeEntry {
                kind: Kind::Tree,
                digest: partition_digest.clone(),
                name: name.clone(),
                annotations: BTreeMap::new(),
            })
            .collect(),
    };
    let root_bytes = root_tree.encode().expect("the root tree encodes");
    let root_digest = objects::put(&store, "objects", &root_bytes).expect("the tree is stored");

    let commit = Commit {
        tree: root_digest,
        manifest: manifest_digest,
        predecessors: Vec::new(),
        author: "tests".to_owned(),
        author_at: 1_700_000_000,
        message: "the ledger these tests submit to".to_owned(),
    };
    let commit_bytes = commit.encode().expect("the commit encodes");
    let commit_digest = objects::put(&store, "objects", &commit_bytes).expect("stored");

    permguard_mirror::checkpoint::write(
        &store,
        "refs/main",
        &permguard_mirror::checkpoint::Checkpoint {
            head: commit_digest.to_string(),
            counter: 1,
            ref_digest: None,
            ..Default::default()
        },
    )
    .expect("the checkpoint is written");

    let identity = Identity {
        tenant: permguard_core::identifier::Tenant::Application,
        task: Some(MIRROR_TASK.to_owned()),
        authority: Some(MIRROR_AUTHORITY.to_owned()),
        zone_id: ZONE_ID.to_owned(),
        zone_name: ZONE.to_owned(),
        ledger_id: LEDGER_ID.to_owned(),
        ledger_name: LEDGER.to_owned(),
        server: "http://127.0.0.1:6443".to_owned(),
    };
    permguard_data_plane::authz::store::record(&path, &identity).expect("the identity is recorded");
    confirm_fences(&path, MIRROR_AUTHORITY);

    Mirror { path, identity }
}

/// A whole plane: a provisioned mirror, a decider over it, and a journal beside it.
struct Plane {
    submitter: Arc<Submitter>,
    events: PathBuf,
    /// The journals, so a test can ask what order the ledger applied.
    streams: Arc<Streams>,
    /// The policy state the decider reads, so a test can take it away.
    mirrors: PathBuf,
    /// Where the decision journal writes, for a plane built with one.
    decisions: PathBuf,
}

fn plane(tag: &str) -> Plane {
    plane_of(tag, &manifest(), blocking())
}

/// The same plane, against a blocking budget the test chooses.
fn plane_with(tag: &str, blocking: Blocking) -> Plane {
    plane_of(tag, &manifest(), blocking)
}

/// The same plane, against a manifest the test chooses.
fn plane_of(tag: &str, manifest: &Manifest, blocking: Blocking) -> Plane {
    plane_measured(tag, manifest, blocking, Metrics::none())
}

/// The same plane, recording into `metrics`.
fn plane_measured(tag: &str, manifest: &Manifest, blocking: Blocking, metrics: Metrics) -> Plane {
    plane_built(tag, blocking, metrics, false, |mirrors| {
        provision(mirrors, manifest);
    })
}

/// The same plane, over the ledger `build` provisions under the mirrors root, recording its
/// decisions when `journalled`.
fn plane_built(
    tag: &str,
    blocking: Blocking,
    metrics: Metrics,
    journalled: bool,
    build: impl FnOnce(&Path),
) -> Plane {
    plane_built_under(
        tag,
        permguard_core::assurance::AssuranceProfile::Development,
        blocking,
        metrics,
        journalled,
        build,
    )
}

/// The same plane, loading its partitions under the assurance `profile`.
fn plane_built_under(
    tag: &str,
    profile: permguard_core::assurance::AssuranceProfile,
    blocking: Blocking,
    metrics: Metrics,
    journalled: bool,
    build: impl FnOnce(&Path),
) -> Plane {
    // The clock bounds are widened for the tests only, and deliberately: upstream's trace is dated
    // at the epoch, and what these tests are about is the temporal semantics rather than the skew
    // rule — which has tests of its own, with the bounds the shipped configuration uses.
    let bounds = Bounds {
        retention_minimum: std::time::Duration::MAX,
        allowed_lateness: std::time::Duration::from_secs(u32::MAX.into()),
        clock_skew: std::time::Duration::from_secs(u32::MAX.into()),
        ..Bounds::default()
    };
    plane_built_bounded(tag, profile, blocking, metrics, journalled, build, bounds)
}

/// The same plane, its event journal under `bounds`.
fn plane_built_bounded(
    tag: &str,
    profile: permguard_core::assurance::AssuranceProfile,
    blocking: Blocking,
    metrics: Metrics,
    journalled: bool,
    build: impl FnOnce(&Path),
    bounds: Bounds,
) -> Plane {
    let root = scratch(tag);
    let mirrors = root.join("mirrors");
    std::fs::create_dir_all(&mirrors).expect("the mirrors root is created");
    build(&mirrors);

    let decisions = root.join("decisions");
    let decider = Decider::new(
        mirrors.clone(),
        Arc::new(Cache::new(64, 32 * 1024 * 1024)),
        metrics.clone(),
        None,
        256,
    )
    .with_profile(profile);
    let decider = Arc::new(if journalled {
        let journal = recorder::TestRecorder::open(
            &decisions,
            recorder::WhenFull::Open,
            permguard_decisions::spool::Bounds {
                bytes: 64 * 1024 * 1024,
                age: std::time::Duration::from_secs(3600),
                segment_bytes: 1024 * 1024,
            },
        )
        .expect("the journal opens");
        decider.with_journal(
            Some(Arc::new(journal)),
            subjects(),
            permguard_core::decisions::IncludeSection::default(),
        )
    } else {
        decider
    });
    let events = root.join("events");
    let streams = Arc::new(
        Streams::new(
            events.clone(),
            root.join("planes"),
            permguard_data_plane::temporal::testing::host_side(&events),
            bounds,
        )
        .expect("the floor is registered")
        .with_metrics(metrics.clone()),
    );

    Plane {
        submitter: Arc::new(Submitter::new(
            decider,
            Arc::clone(&streams),
            blocking,
            metrics,
        )),
        events,
        streams,
        mirrors,
        decisions,
    }
}

/// One occurrence of upstream's trace, in Permguard's own event contract.
fn submission(at: i64, action: &str, kind: &str, user: &str, input: Value) -> Value {
    submission_to(PROFILE, at, action, kind, user, input)
}

/// The same occurrence, addressed to a stated profile.
fn submission_to(
    profile: &str,
    at: i64,
    action: &str,
    kind: &str,
    user: &str,
    input: Value,
) -> Value {
    let occurred_at =
        permguard_events::index::render_epoch_seconds(at).expect("the timepoint is an instant");

    json!({
        "store": {"zone": ZONE, "ledger": LEDGER, "profile": profile},
        "event": {
            "type": permguard_languages::event::EVENT_TYPE,
            "data": {
                "event_id": format!("{action}-{kind}-{at}"),
                "kind": kind,
                "action": action,
                "principal": format!("Drupe::OAuthUser::\"{user}\""),
                "resource": "Drupe::Gateway::\"gw1\"",
                "logged": {"input": input},
                "request_context": {"input": input},
                "occurred_at": occurred_at,
            }
        }
    })
}

fn surface(plane: &Plane) -> axum::Router {
    http::routes(http::Surface {
        submitter: Arc::clone(&plane.submitter),
        disclosure: Disclosure::Full,
        base_url: "http://plane.test".to_owned(),
        describer: permguard_core::stages::Describer::detached("data-plane"),
        pdp: "test-plane".to_owned(),
        authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
    })
}

async fn post(router: &axum::Router, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(permguard_languages::temporal::SUBMISSION_PATH)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("the request builds");
    let response = router
        .clone()
        .oneshot(request)
        .await
        .expect("the surface answers");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("the body is read")
        .to_bytes();

    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Upstream's `expected.out` for this policy, this schema and this trace.
const TRACE: [(i64, &str, &str, &str); 5] = [
    (0, "Drupe::Action::Login", "request", "alice"),
    (5, "Drupe::Action::Login", "response", "alice"),
    (100, "Drupe::Action::Read", "request", "alice"),
    (4000, "Drupe::Action::Read", "request", "alice"),
    (4100, "Drupe::Action::Read", "request", "bob"),
];

fn input_of(at: i64, action: &str, kind: &str, user: &str) -> Value {
    match (action, kind) {
        ("Drupe::Action::Login", "response") => {
            json!({"user": user, "server": "s1"})
        }
        ("Drupe::Action::Login", _) => json!({"user": user, "server": "s1"}),
        _ => json!({"user": user, "document": format!("doc{at}")}),
    }
}

#[tokio::test]
async fn the_upstream_trace_reproduces_the_verdicts_upstream_records() {
    let plane = plane("trace");
    let router = surface(&plane);

    let mut verdicts = Vec::new();
    for (at, action, kind, user) in TRACE {
        let (status, body) = post(
            &router,
            submission(at, action, kind, user, input_of(at, action, kind, user)),
        )
        .await;

        assert_eq!(status, StatusCode::OK, "@{at}: {body}");
        match body["outcome"].as_str() {
            Some("decided") => verdicts.push((at, body["decision"].as_bool().unwrap())),
            Some("accepted") => {
                // A history-only kind. Nothing is invented for it.
                assert!(body.get("decision").is_none(), "@{at}: {body}");
            }
            other => panic!("@{at}: an outcome of {other:?}"),
        }
    }

    assert_eq!(
        verdicts,
        vec![(0, false), (100, true), (4000, false), (4100, false)],
        "upstream records DENY, ALLOW, DENY, DENY for this trace"
    );
}

/// The receipt says where the occurrence sits, and the journal is the reason it can.
#[tokio::test]
async fn the_event_is_durable_before_the_answer_leaves_and_the_watermark_says_where() {
    let plane = plane("durable");
    let router = surface(&plane);

    let (status, body) = post(
        &router,
        submission(
            0,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        ),
    )
    .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["outcome"], "accepted");
    assert_eq!(body["watermark"]["sequence"], 1);
    assert!(
        body["watermark"]["instance"]
            .as_str()
            .is_some_and(|held| !held.is_empty()),
        "the receipt names the producer instance: {body}"
    );
    // The pinned schema pins `callerPrincipal`, so the receipt carries a history key.
    assert!(
        body["watermark"]["history"]
            .as_str()
            .is_some_and(|held| held.starts_with("sha256:") || !held.is_empty()),
        "{body}"
    );

    // And it is on the Host's stream before any of that was said, naming the Host and the run
    // the receipt names (WP-6.2a).
    let held = plane
        .streams
        .read_from(ZONE_ID, LEDGER_ID, 0, 10)
        .expect("the stream reads back");
    assert_eq!(held.len(), 1);
    assert_eq!(
        held[0]["event"]["action"], "Drupe::Action::Login",
        "{}",
        held[0]
    );
    assert_eq!(
        held[0]["stream"]["producer"]["instance"], body["watermark"]["instance"],
        "{body}"
    );
    assert!(
        !plane.events.join(ZONE_ID).join(LEDGER_ID).exists(),
        "and no legacy journal was created"
    );
}

/// Concurrent submissions reach the histories in the order the journal made them durable.
///
/// # What this pins down
///
/// Journalling an occurrence and observing it are two steps, and between them the thread carrying
/// sequence 5 is an ordinary thread that can be descheduled while the one carrying 6 runs on. The
/// Dogwood history takes a lock, so the two never interleave *inside* an evaluation — but a lock
/// is taken in scheduling order, and a temporal policy is a statement about order. Without a
/// sequencer this ledger could observe 6 before 5 under load, and answer on replay differently
/// from how it answered live.
///
/// The race is timing-dependent, so this does not try to catch it by luck. It asserts the
/// invariants that hold only if every occurrence went through its turn: each sequence assigned
/// exactly once with no gap, and the ledger's applied mark standing at the journal's tail — which
/// is reached only by every turn being taken and given back. The adversarial interleaving itself
/// is forced in the sequencer's own tests, where the order can be controlled.
#[tokio::test]
async fn concurrent_submissions_are_applied_in_the_order_the_journal_assigned() {
    const SUBMISSIONS: usize = 24;

    let plane = plane("ordered-under-load");
    let router = surface(&plane);

    // One history — the pinned schema keys it by caller — so every one of these is a turn in the
    // same queue rather than independent work that never had to be ordered.
    // One instant for all of them, and the identifiers made distinct on their own.
    //
    // They used to carry rising instants, which is a shape this plane cannot honour concurrently:
    // the journal assigns sequences in arrival order, so a submission whose instant is older than
    // one already recorded is refused rather than applied behind it — see
    // `an_occurrence_behind_what_the_history_holds_is_refused`. Racing rising instants therefore
    // made the outcome depend on the scheduler. What this test is about is the sequencer, and the
    // instants were only ever a convenient way to tell twenty-four occurrences apart.
    let mut inflight = Vec::with_capacity(SUBMISSIONS);
    for nth in 0..SUBMISSIONS {
        let router = router.clone();
        let mut body = submission(
            0,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": format!("s{nth}")}),
        );
        body["event"]["data"]["event_id"] = json!(format!("login-response-{nth}"));
        inflight.push(tokio::spawn(async move { post(&router, body).await }));
    }

    let mut sequences = Vec::with_capacity(SUBMISSIONS);
    for handle in inflight {
        let (status, body) = handle.await.expect("the submission finishes");
        assert_eq!(status, StatusCode::OK, "{body}");
        sequences.push(
            body["watermark"]["sequence"]
                .as_u64()
                .unwrap_or_else(|| panic!("every receipt names its sequence: {body}")),
        );
    }

    sequences.sort_unstable();
    assert_eq!(
        sequences,
        (1..=SUBMISSIONS as u64).collect::<Vec<u64>>(),
        "every occurrence got its own sequence, with no gap and no sequence twice"
    );

    let applied = plane
        .streams
        .sequencer(ZONE_ID, LEDGER_ID)
        .expect("the ledger is open")
        .applied_through();
    assert_eq!(
        applied, SUBMISSIONS as u64,
        "the ledger applied through its journal's tail: every turn was taken and given back"
    );
}

/// A hole in the shared history stops `shared-bounded` from deciding, until somebody accepts it.
///
/// # What this is not
///
/// It is not staleness. Staleness is history this plane has not caught up with *yet* and will, so
/// a freshness bound is the right instrument. A gap is history it will never hold — the control
/// plane had aged it out before this plane came back — and waiting does not fix it. Before the gap
/// was recorded, the subscription resumed from the oldest still held and then reported itself
/// perfectly fresh, so `shared-bounded` decided over a history with a hole in it and said nothing.
#[tokio::test]
async fn a_recorded_gap_stops_a_bounded_plane_from_deciding_until_it_is_accepted() {
    let root = scratch("bounded-gap");
    let mirrors = root.join("mirrors");
    std::fs::create_dir_all(&mirrors).expect("the mirrors root is created");
    provision(&mirrors, &manifest());

    let decider = Arc::new(Decider::new(
        mirrors.clone(),
        Arc::new(Cache::new(64, 32 * 1024 * 1024)),
        Metrics::none(),
        None,
        256,
    ));
    let bounds = Bounds {
        retention_minimum: std::time::Duration::MAX,
        allowed_lateness: std::time::Duration::from_secs(u32::MAX.into()),
        clock_skew: std::time::Duration::from_secs(u32::MAX.into()),
        ..Bounds::default()
    };
    let streams = Arc::new(
        Streams::new(
            root.join("events"),
            root.join("events").join("planes"),
            permguard_data_plane::temporal::testing::host_side(&root.join("events")),
            bounds,
        )
        .expect("the floor is registered"),
    );
    let imports = Arc::new(permguard_data_plane::temporal::imports::Imports::new(
        root.join("pull"),
    ));
    // Caught up a moment ago: nothing here is refused for being stale.
    imports
        .advance(ZONE_ID, LEDGER_ID, "offset-1")
        .expect("the cursor advances");

    let plane = Plane {
        mirrors: mirrors.clone(),
        submitter: Arc::new(
            Submitter::new(decider, Arc::clone(&streams), blocking(), Metrics::none())
                .with_shared_history(
                    permguard_core::config::Consistency::SharedBounded,
                    Arc::clone(&imports),
                    std::time::Duration::from_secs(3600),
                ),
        ),
        events: root.join("events"),
        streams,
        decisions: PathBuf::new(),
    };
    let router = surface(&plane);
    let body = || {
        submission(
            0,
            "Drupe::Action::Login",
            "request",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        )
    };

    // Whole history, fresh cursor: it decides.
    let (status, answered) = post(&router, body()).await;
    assert_eq!(status, StatusCode::OK, "{answered}");

    // The control plane aged out where this plane stood, and the hole is recorded.
    imports
        .record_gap(
            ZONE_ID,
            LEDGER_ID,
            "offset-oldest",
            permguard_data_plane::temporal::imports::Gap {
                zone: ZONE_ID.to_owned(),
                ledger: LEDGER_ID.to_owned(),
                from_sequence: 40,
                to_sequence: 91,
                at: "2026-08-29T00:00:00Z".to_owned(),
                consistency: "shared-bounded".to_owned(),
                resolved: false,
            },
        )
        .expect("the hole is recorded");

    let (status, refused) = post(
        &router,
        submission(
            1,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s2"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert_eq!(refused["code"], "history_incomplete", "{refused}");
    assert!(
        refused["message"]
            .as_str()
            .is_some_and(|held| held.contains("40") && held.contains("91")),
        "the refusal names what was lost: {refused}"
    );

    // The event was still recorded — only the answer is withheld.
    assert_eq!(
        plane
            .streams
            .read_from(ZONE_ID, LEDGER_ID, 0, 100)
            .expect("the journal reads")
            .len(),
        2,
        "the history is kept whole locally whatever the shared one is missing"
    );

    // Accepted explicitly. The next event is a read, so it only permits if the login response
    // that was journalled while the gap was open is replayed now, in this same process. This is
    // the crash-free form of the post-append hole that used to be repaired only by a restart.
    assert_eq!(
        imports
            .resolve_gaps(ZONE_ID, LEDGER_ID)
            .expect("it resolves"),
        1
    );
    let (status, answered) = post(
        &router,
        submission(
            100,
            "Drupe::Action::Read",
            "request",
            "alice",
            json!({"user": "alice", "document": "doc1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["decision"], true, "{answered}");
}

/// A retry is one occurrence, and one occurrence is observed once.
#[tokio::test]
async fn a_retry_of_one_occurrence_is_answered_as_one_and_never_observed_twice() {
    let plane = plane("retry");
    let router = surface(&plane);
    let body = submission(
        0,
        "Drupe::Action::Login",
        "response",
        "alice",
        json!({"user": "alice", "server": "s1"}),
    );

    let (first, original) = post(&router, body.clone()).await;
    assert_eq!(first, StatusCode::OK, "{original}");

    // A retry is not a conflict: it is what a client does when it did not see the first reply, and
    // refusing it leaves that client with no way to learn its own occurrence's verdict. So it is
    // answered exactly as it was answered the first time — the same position, the same verdict —
    // with nothing recorded and nothing observed a second time.
    let (second, answered) = post(&router, body).await;
    assert_eq!(second, StatusCode::OK, "{answered}");
    assert_eq!(
        answered, original,
        "the retry is answered with the answer the original got"
    );
    assert_eq!(
        answered["watermark"]["sequence"], 1,
        "and it still names the one position the occurrence occupies: {answered}"
    );

    // The occurrence was observed once. A second observation would make a temporal engine count
    // one thing twice, which is the failure the whole retry rule exists to prevent.
    assert_eq!(
        plane
            .streams
            .read_from(ZONE_ID, LEDGER_ID, 0, 100)
            .expect("the journal reads")
            .len(),
        1,
        "one occurrence, one record"
    );
}

/// One id carrying two occurrences is neither of them.
#[tokio::test]
async fn one_event_id_with_different_content_is_a_conflict_resolved_by_neither() {
    let plane = plane("conflict");
    let router = surface(&plane);

    let (first, _) = post(
        &router,
        submission(
            0,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        ),
    )
    .await;
    assert_eq!(first, StatusCode::OK);

    // The same id — it is derived from action, kind and timepoint — carrying a different server.
    let (second, answered) = post(
        &router,
        submission(
            0,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s2"}),
        ),
    )
    .await;

    assert_eq!(second, StatusCode::CONFLICT, "{answered}");
    assert_eq!(answered["code"], "event_id_conflict", "{answered}");
}

/// The temporal contract's status table: a conflict is `409` over HTTP and `ABORTED` over gRPC,
/// with the same class and code on both — not the `FAILED_PRECONDITION` other interfaces use.
#[tokio::test]
async fn an_event_id_conflict_is_409_over_http_and_aborted_over_grpc() {
    use permguard_data_plane_server::temporal::grpc;
    use permguard_data_plane_server::v1::temporal_policy_decision_point_server::TemporalPolicyDecisionPoint as _;

    let plane = plane("conflict-parity");
    let router = surface(&plane);
    let api = grpc::TemporalPdpApi {
        submitter: Arc::clone(&plane.submitter),
        disclosure: Disclosure::Full,
        base_url: "http://plane.test".to_owned(),
        describer: permguard_core::stages::Describer::detached("data-plane"),
        pdp: "test-plane".to_owned(),
        authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
    };
    let occurrence = |server: &str| {
        submission(
            0,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": server}),
        )
    };

    let (first, _) = post(&router, occurrence("s1")).await;
    assert_eq!(first, StatusCode::OK);
    let (over_http, answered) = post(&router, occurrence("s2")).await;
    assert_eq!(over_http, StatusCode::CONFLICT, "{answered}");
    assert_eq!(answered["class"], "conflict", "{answered}");
    assert_eq!(answered["code"], "event_id_conflict", "{answered}");

    let body = occurrence("s3");
    let proto = permguard_data_plane_server::v1::SubmitEventRequest {
        store: Some(permguard_data_plane_server::v1::EventStore {
            zone: ZONE.to_owned(),
            ledger: LEDGER.to_owned(),
            profile: PROFILE.to_owned(),
        }),
        event: Some(permguard_data_plane_server::v1::TypedEvent {
            r#type: permguard_languages::event::EVENT_TYPE.to_owned(),
            data: Some(
                permguard_data_plane_server::authz::translate::struct_from_map(
                    body["event"]["data"].as_object().expect("an object"),
                ),
            ),
        }),
    };
    let over_grpc = api
        .submit_event(anonymous(proto))
        .await
        .expect_err("a conflicting occurrence is refused");
    assert_eq!(over_grpc.code(), tonic::Code::Aborted, "{over_grpc:?}");
    assert_eq!(
        over_grpc
            .metadata()
            .get("permguard-error-class")
            .and_then(|value| value.to_str().ok()),
        Some("conflict")
    );
    assert_eq!(
        over_grpc
            .metadata()
            .get("permguard-error-code")
            .and_then(|value| value.to_str().ok()),
        Some("event_id_conflict")
    );
}

/// A caller may not choose its own history, its own producer, or its own position.
#[tokio::test]
async fn a_caller_cannot_state_what_the_server_binds() {
    let plane = plane("bound");
    let router = surface(&plane);

    for smuggled in ["pins", "producer", "seq", "history_key", "observed_at"] {
        let mut body = submission(
            0,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        );
        body["event"]["data"][smuggled] = json!("mine");

        let (status, answered) = post(&router, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "`{smuggled}`: {answered}");
    }
}

/// A profile nobody declared is refused exactly as the stateless interface refuses one.
///
/// The same code and the same status, because it is the same mistake seen from the other
/// interface, and a caller that learned one convention should not have to learn a second.
#[tokio::test]
async fn a_profile_this_ledger_does_not_declare_is_refused_as_the_other_interface_refuses_it() {
    let plane = plane("profile");
    let router = surface(&plane);
    let mut body = submission(
        0,
        "Drupe::Action::Login",
        "response",
        "alice",
        json!({"user": "alice", "server": "s1"}),
    );
    body["store"]["profile"] = json!("nonexistent");

    let (status, answered) = post(&router, body).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{answered}");
    assert_eq!(answered["code"], "profile_unknown", "{answered}");
    assert!(
        answered["message"]
            .as_str()
            .is_some_and(|held| held.contains("temporal")),
        "the refusal lists what the ledger does declare: {answered}"
    );
}

/// An event type nothing registers is refused before anything is read.
#[tokio::test]
async fn an_event_type_this_plane_does_not_accept_is_refused_by_name() {
    let plane = plane("type");
    let router = surface(&plane);
    let mut body = submission(
        0,
        "Drupe::Action::Login",
        "response",
        "alice",
        json!({"user": "alice", "server": "s1"}),
    );
    body["event"]["type"] = json!("acme.whatever.v1");

    let (status, answered) = post(&router, body).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{answered}");
    assert_eq!(answered["code"], "event_type_unsupported", "{answered}");
    assert!(
        answered["message"]
            .as_str()
            .is_some_and(|held| held.contains(permguard_languages::event::EVENT_TYPE)),
        "the refusal says what it does accept: {answered}"
    );
}

/// The clock bounds the shipped configuration publishes (`clock_skew`, `allowed_lateness`): an
/// occurrence further ahead of this plane's clock than the skew, or further behind it than the
/// lateness, is refused with its own code and records nothing; one inside both is accepted.
#[tokio::test]
async fn an_occurrence_outside_the_clock_bounds_is_refused_by_its_own_code() {
    let shipped = Bounds {
        retention_minimum: std::time::Duration::MAX,
        ..Bounds::default()
    };
    let plane = plane_built_bounded(
        "clock-bounds",
        permguard_core::assurance::AssuranceProfile::Development,
        blocking(),
        Metrics::none(),
        false,
        |mirrors| {
            provision(mirrors, &manifest());
        },
        shipped,
    );
    let router = surface(&plane);
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs(),
    )
    .expect("an instant");
    let skew = i64::try_from(shipped.clock_skew.as_secs()).expect("seconds");
    let lateness = i64::try_from(shipped.allowed_lateness.as_secs()).expect("seconds");
    let login = |at: i64, user: &str| {
        submission(
            at,
            "Drupe::Action::Login",
            "response",
            user,
            json!({"user": user, "server": "s1"}),
        )
    };

    let (status, answered) = post(&router, login(now + skew + 600, "ahead")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answered}");
    assert_eq!(answered["code"], "event_ahead_of_clock", "{answered}");

    let (status, answered) = post(&router, login(now - lateness - 600, "late")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answered}");
    assert_eq!(answered["code"], "event_too_late", "{answered}");
    let held = |plane: &Plane| {
        plane
            .streams
            .read_from(ZONE_ID, LEDGER_ID, 0, 10)
            .expect("the stream reads back")
            .len()
    };
    assert_eq!(held(&plane), 0, "a refused occurrence records nothing");

    let (status, answered) = post(&router, login(now, "in-time")).await;
    assert_eq!(status, StatusCode::OK, "inside both bounds: {answered}");
    assert_eq!(
        held(&plane),
        1,
        "only the occurrence inside both bounds is recorded"
    );
}

/// BUG-0158: an occurrence dated ahead of this plane's clock within `clock_skew` does not make
/// the on-time reads of its history undecidable: each is decided on the history up to its own
/// instant, the one dated ahead left out of it, and the history is whole again for the next.
#[tokio::test]
async fn an_occurrence_dated_ahead_within_the_skew_does_not_block_on_time_reads() {
    let shipped = Bounds {
        retention_minimum: std::time::Duration::MAX,
        ..Bounds::default()
    };
    let plane = plane_built_bounded(
        "ahead-within-skew",
        permguard_core::assurance::AssuranceProfile::Development,
        blocking(),
        Metrics::none(),
        false,
        |mirrors| {
            provision(mirrors, &manifest());
        },
        shipped,
    );
    let router = surface(&plane);
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs(),
    )
    .expect("an instant");
    let skew = i64::try_from(shipped.clock_skew.as_secs()).expect("seconds");
    assert!(skew > 2, "the shipped skew admits an occurrence ahead");

    // A login dated ahead, inside the skew: accepted.
    let (status, ahead) = post(
        &router,
        submission(
            now + skew - 1,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ahead}");

    // On-time reads of the same history: decided, never `409 event_out_of_order`. The login
    // dated ahead has not happened by their instant, so it does not permit them.
    for (offset, document) in [(0, "doc1"), (1, "doc2")] {
        let (status, body) = post(
            &router,
            submission(
                now + offset,
                "Drupe::Action::Read",
                "request",
                "alice",
                json!({"user": "alice", "document": document}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["outcome"], "decided", "{body}");
        assert_eq!(body["decision"], false, "{body}");
    }

    // A read dated after the login, inside the skew too: it sees the login, in order.
    let (status, body) = post(
        &router,
        submission(
            now + skew,
            "Drupe::Action::Read",
            "request",
            "alice",
            json!({"user": "alice", "document": "doc3"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["decision"], true, "{body}");
}

/// BUG-0159: a late history-only occurrence inside `allowed_lateness` is answered accepted, and
/// an identical retry is answered as it was the first time, within the lateness and after it,
/// without recording it again.
#[tokio::test]
async fn a_late_occurrence_is_accepted_and_its_retry_answered_after_the_lateness() {
    let bounds = Bounds {
        retention_minimum: std::time::Duration::MAX,
        allowed_lateness: std::time::Duration::from_secs(3),
        ..Bounds::default()
    };
    let plane = plane_built_bounded(
        "late-retry",
        permguard_core::assurance::AssuranceProfile::Development,
        blocking(),
        Metrics::none(),
        false,
        |mirrors| {
            provision(mirrors, &manifest());
        },
        bounds,
    );
    let router = surface(&plane);
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs(),
    )
    .expect("an instant");
    let read = submission(
        now,
        "Drupe::Action::Read",
        "request",
        "alice",
        json!({"user": "alice", "document": "doc1"}),
    );
    let (status, body) = post(&router, read).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let login = submission(
        now - 1,
        "Drupe::Action::Login",
        "response",
        "alice",
        json!({"user": "alice", "server": "s1"}),
    );
    let (status, first) = post(&router, login.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["outcome"], "accepted", "{first}");
    let (status, again) = post(&router, login.clone()).await;
    assert_eq!(
        (status, &again),
        (StatusCode::OK, &first),
        "a retry inside the lateness"
    );

    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let (status, later) = post(&router, login).await;
    assert_eq!(
        (status, &later),
        (StatusCode::OK, &first),
        "a retry after the lateness is answered from what was recorded"
    );
    assert_eq!(
        plane
            .streams
            .read_from(ZONE_ID, LEDGER_ID, 0, 10)
            .expect("the stream reads back")
            .len(),
        2,
        "the read and the login, each recorded once"
    );
}

/// A temporal contract whose window can outlive the history this plane keeps is refused before it
/// decides anything (`history_retention_insufficient`): a retention shorter than the policies'
/// window, plus the lateness and the skew, would let eviction change what they answer.
#[tokio::test]
async fn a_contract_whose_window_outlives_the_retention_is_refused() {
    let short = Bounds {
        retention_minimum: std::time::Duration::from_secs(1),
        ..Bounds::default()
    };
    let plane = plane_built_bounded(
        "retention-short",
        permguard_core::assurance::AssuranceProfile::Development,
        blocking(),
        Metrics::none(),
        false,
        |mirrors| {
            provision(mirrors, &manifest());
        },
        short,
    );
    let router = surface(&plane);
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs(),
    )
    .expect("an instant");
    let (status, answered) = post(
        &router,
        submission(
            now,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answered}");
    assert_eq!(
        answered["code"], "history_retention_insufficient",
        "{answered}"
    );
    assert!(
        answered["message"]
            .as_str()
            .is_some_and(|message| message.contains("cannot activate its temporal contract")),
        "{answered}"
    );
}

/// The document advertises the route the router actually mounts.
#[tokio::test]
async fn the_discovery_document_names_the_route_this_plane_answers() {
    let plane = plane("discovery");
    let router = surface(&plane);

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(configuration::CONFIGURATION_PATH)
                .body(Body::empty())
                .expect("the request builds"),
        )
        .await
        .expect("the surface answers");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("the body is read")
        .to_bytes();
    let document: Value = serde_json::from_slice(&bytes).expect("the document parses");

    assert_eq!(
        document["interface"],
        permguard_languages::temporal::INTERFACE
    );
    let advertised = document["endpoints"]["submission"]
        .as_str()
        .expect("an endpoint");
    assert!(
        advertised.ends_with(permguard_languages::temporal::SUBMISSION_PATH),
        "{advertised}"
    );
    // And the advertised route answers.
    let (status, _) = post(
        &router,
        submission(
            0,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// WP-7.4a, owner decisions of 2026-10-21: the temporal document's common header is the same over
/// HTTP and over gRPC, and a retired interface's document is refused `interface_retired`.
#[tokio::test]
async fn the_temporal_document_carries_the_header_on_both_transports() {
    use permguard_core::stages::{Describer, Registered, Stage};
    use permguard_data_plane_server::temporal::grpc;
    use permguard_data_plane_server::v1::temporal_policy_decision_point_server::TemporalPolicyDecisionPoint as _;

    static RETIRED: &[Registered] = &[Registered {
        id: permguard_core::domains::interface::PDP_TEMPORAL_V1ALPHA1,
        stage: Stage::Retired,
    }];
    let plane = plane("header-parity");
    let response = surface(&plane)
        .oneshot(
            Request::builder()
                .uri(configuration::CONFIGURATION_PATH)
                .body(Body::empty())
                .expect("the request builds"),
        )
        .await
        .expect("the surface answers");
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("the body is read")
        .to_bytes();
    let over_http: Value = serde_json::from_slice(&bytes).expect("the document parses");

    let api = |describer: Describer| grpc::TemporalPdpApi {
        submitter: Arc::clone(&plane.submitter),
        disclosure: Disclosure::Full,
        base_url: "http://plane.test".to_owned(),
        describer,
        pdp: "test-plane".to_owned(),
        authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
    };
    let over_grpc = api(Describer::detached("data-plane"))
        .get_temporal_configuration(tonic::Request::new(
            permguard_data_plane_server::v1::GetTemporalConfigurationRequest {},
        ))
        .await
        .expect("answered")
        .into_inner();
    assert_eq!(over_http["component"], over_grpc.component.as_str());
    assert_eq!(over_http["state"], over_grpc.state.as_str());
    assert_eq!(over_http["stage"], over_grpc.stage.as_str());
    assert_eq!(over_http["version"], over_grpc.version.as_str());
    assert_eq!(over_grpc.stage, "v1alpha1");
    assert!(over_grpc.sunset.is_none() && over_http.get("sunset").is_none());
    assert_eq!(over_http["limits"], json!({}));
    assert!(over_grpc.limits.is_empty());

    let refused = api(Describer::detached("data-plane").with_registry(RETIRED))
        .get_temporal_configuration(tonic::Request::new(
            permguard_data_plane_server::v1::GetTemporalConfigurationRequest {},
        ))
        .await
        .expect_err("retired");
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    assert_eq!(
        refused
            .metadata()
            .get(permguard_core::GRPC_ERROR_CODE)
            .and_then(|value| value.to_str().ok()),
        Some("interface_retired")
    );
}

/// The two transports are one interface: same request, same answer, same path underneath.
#[tokio::test]
async fn grpc_and_http_answer_the_same_submission_identically() {
    use permguard_data_plane_server::temporal::grpc;
    use permguard_data_plane_server::v1::temporal_policy_decision_point_server::TemporalPolicyDecisionPoint as _;

    let over_http = plane("http-parity");
    let over_grpc = plane("grpc-parity");

    // The same trace on both, so the histories they decide against are the same.
    let http_router = surface(&over_http);
    let api = grpc::TemporalPdpApi {
        submitter: Arc::clone(&over_grpc.submitter),
        disclosure: Disclosure::Full,
        base_url: "http://plane.test".to_owned(),
        describer: permguard_core::stages::Describer::detached("data-plane"),
        pdp: "test-plane".to_owned(),
        authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
    };

    for (at, action, kind, user) in TRACE {
        let body = submission(at, action, kind, user, input_of(at, action, kind, user));
        let (status, answered) = post(&http_router, body.clone()).await;
        assert_eq!(status, StatusCode::OK, "@{at}: {answered}");

        let proto = permguard_data_plane_server::v1::SubmitEventRequest {
            store: Some(permguard_data_plane_server::v1::EventStore {
                zone: ZONE.to_owned(),
                ledger: LEDGER.to_owned(),
                profile: PROFILE.to_owned(),
            }),
            event: Some(permguard_data_plane_server::v1::TypedEvent {
                r#type: permguard_languages::event::EVENT_TYPE.to_owned(),
                data: Some(
                    permguard_data_plane_server::authz::translate::struct_from_map(
                        body["event"]["data"].as_object().expect("an object"),
                    ),
                ),
            }),
        };
        let over_the_wire = api
            .submit_event(anonymous(proto))
            .await
            .expect("the gRPC surface answers")
            .into_inner();

        assert_eq!(
            over_the_wire.event_id, answered["event_id"],
            "@{at}: the two transports name the same occurrence"
        );
        assert_eq!(
            over_the_wire.decision,
            answered["decision"].as_bool(),
            "@{at}: the two transports decide the same"
        );
        // A history-only kind leaves the verdict unset over both, rather than sending `false`.
        assert_eq!(
            over_the_wire.decision.is_none(),
            answered.get("decision").is_none(),
            "@{at}: {answered}"
        );
        assert_eq!(
            over_the_wire
                .watermark
                .as_ref()
                .map(|held| held.sequence)
                .unwrap_or_default(),
            answered["watermark"]["sequence"]
                .as_u64()
                .unwrap_or_default(),
            "@{at}: the two transports place it at the same position"
        );
    }
}

/// WP-7.5b, IFACE-06: a number at the edges of the domain both transports carry exactly meets the
/// same outcome in an occurrence submitted over REST and over gRPC: past ±2^53 — an even integer
/// a JSON reader keeps exactly — refused `value_unrepresentable` on both, a whole number written
/// as a decimal read as the integer it is on both, 2^53 itself carried by both.
#[tokio::test]
async fn a_number_at_the_edge_of_the_domain_meets_the_same_outcome_over_both_transports() {
    use permguard_data_plane_server::temporal::grpc;
    use permguard_data_plane_server::v1::temporal_policy_decision_point_server::TemporalPolicyDecisionPoint as _;

    let over_http = plane("http-numbers");
    let over_grpc = plane("grpc-numbers");
    let http_router = surface(&over_http);
    let api = grpc::TemporalPdpApi {
        submitter: Arc::clone(&over_grpc.submitter),
        disclosure: Disclosure::Full,
        base_url: "http://plane.test".to_owned(),
        describer: permguard_core::stages::Describer::detached("data-plane"),
        pdp: "test-plane".to_owned(),
        authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
    };
    let (first, action, kind, user) = TRACE[0];
    let cases = [
        ("2^54", json!(18_014_398_509_481_984_u64), true),
        ("-(2^53 + 2)", json!(-9_007_199_254_740_994_i64), true),
        ("2^53", json!(9_007_199_254_740_992_u64), false),
        ("42.0", json!(42.0), false),
    ];
    for (index, (case, number, refused)) in cases.into_iter().enumerate() {
        let at = first + i64::try_from(index).expect("small");
        let mut input = input_of(at, action, kind, user);
        input["n"] = number;
        let body = submission(at, action, kind, user, input);

        let (status, answered) = post(&http_router, body.clone()).await;
        let over_rest = if status == StatusCode::OK {
            "answered".to_owned()
        } else {
            answered["code"].as_str().unwrap_or_default().to_owned()
        };
        let proto = permguard_data_plane_server::v1::SubmitEventRequest {
            store: Some(permguard_data_plane_server::v1::EventStore {
                zone: ZONE.to_owned(),
                ledger: LEDGER.to_owned(),
                profile: PROFILE.to_owned(),
            }),
            event: Some(permguard_data_plane_server::v1::TypedEvent {
                r#type: permguard_languages::event::EVENT_TYPE.to_owned(),
                data: Some(
                    permguard_data_plane_server::authz::translate::struct_from_map(
                        body["event"]["data"].as_object().expect("an object"),
                    ),
                ),
            }),
        };
        let over_rpc = match api.submit_event(anonymous(proto)).await {
            Ok(_) => "answered".to_owned(),
            Err(status) => status
                .metadata()
                .get(permguard_core::GRPC_ERROR_CODE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
        };

        assert_eq!(over_rest, over_rpc, "`{case}`: {answered}");
        if refused {
            assert_eq!(
                over_rest,
                permguard_core::codes::notp::VALUE_UNREPRESENTABLE,
                "`{case}`"
            );
        } else {
            assert_ne!(
                over_rest,
                permguard_core::codes::notp::VALUE_UNREPRESENTABLE,
                "`{case}` is carried"
            );
        }
    }
}

/// The shipped example, run the way its README tells a reader to run it.
///
/// The files are read from `examples/dogwood-session-access` — the manifest, the policy, both
/// schemas and the five occurrences — and the expected outcomes are the ones its README states.
/// The other examples are covered by `permguard test`, which decides stateless requests offline;
/// this one cannot be, because its answers depend on a history that has to be submitted in order.
/// So it is covered here instead, and the README's table is something the build proves.
mod shipped_example {
    use super::*;

    fn example(path: &str) -> String {
        let held = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/dogwood-session-access")
            .join(path);

        std::fs::read_to_string(&held)
            .unwrap_or_else(|error| panic!("reading {}: {error}", held.display()))
    }

    /// The example's own ledger, built from its own files.
    fn provision_example(root: &Path) -> Mirror {
        // Through the same reader the CLI uses, so the example's own YAML is what is tested
        // rather than a manifest rebuilt here to match it.
        let manifest =
            permguard_languages::manifest_file::from_yaml(example("manifest.yml").as_bytes())
                .expect("the example's manifest parses");

        let path = root.join(MIRROR_AUTHORITY).join(ZONE_ID).join(LEDGER_ID);
        std::fs::create_dir_all(&path).expect("the mirror directory is created");
        let store = FsStore::new(&path);
        let put_blob = |media_type: &str, data: &[u8]| {
            let blob = Blob {
                media_type: media_type.to_owned(),
                data: data.to_vec(),
            };
            let bytes = blob.encode().expect("the blob encodes");

            objects::put(&store, "objects", &bytes).expect("the blob is stored")
        };
        let manifest_digest = put_blob(
            permguard_objects::manifest::MEDIA_TYPE,
            &manifest.encode().expect("it encodes"),
        );

        let mut entries = Vec::new();
        let digest = put_blob(
            permguard_languages::MEDIA_TYPE_POLICY_DOGWOOD,
            example("governance/read-after-login.dw").as_bytes(),
        );
        let mut annotations = BTreeMap::new();
        annotations.insert(
            ANNOTATION_POLICY_ID.to_owned(),
            "01a0-read-after-login".to_owned(),
        );
        annotations.insert(ANNOTATION_POLICY_KIND.to_owned(), "policy".to_owned());
        entries.push(TreeEntry {
            kind: Kind::Blob,
            digest,
            name: "read-after-login.dw".to_owned(),
            annotations,
        });
        for (type_name, file) in [
            (
                dogwood_artifacts::ACTION_SCHEMA,
                "governance/schema.cedarschema",
            ),
            (
                dogwood_artifacts::EVENT_SCHEMA,
                "governance/events.dwschema",
            ),
        ] {
            let artifact =
                permguard_languages::artifact::artifact_type(type_name).expect("registered");
            let digest = put_blob(artifact.media_type(), example(file).as_bytes());
            entries.push(TreeEntry {
                kind: Kind::Blob,
                digest,
                name: artifact.canonical_filename().expect("named").to_owned(),
                annotations: BTreeMap::new(),
            });
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        let tree = Tree { entries };
        let partition_digest =
            objects::put(&store, "objects", &tree.encode().expect("the tree encodes"))
                .expect("stored");

        let root_tree = Tree {
            entries: vec![TreeEntry {
                kind: Kind::Tree,
                digest: partition_digest,
                name: "governance".to_owned(),
                annotations: BTreeMap::new(),
            }],
        };
        let root_digest = objects::put(
            &store,
            "objects",
            &root_tree.encode().expect("the tree encodes"),
        )
        .expect("stored");

        let commit = Commit {
            tree: root_digest,
            manifest: manifest_digest,
            predecessors: Vec::new(),
            author: "tests".to_owned(),
            author_at: 1_700_000_000,
            message: "the shipped example".to_owned(),
        };
        let commit_digest = objects::put(
            &store,
            "objects",
            &commit.encode().expect("the commit encodes"),
        )
        .expect("stored");
        permguard_mirror::checkpoint::write(
            &store,
            "refs/main",
            &permguard_mirror::checkpoint::Checkpoint {
                head: commit_digest.to_string(),
                counter: 1,
                ref_digest: None,
                ..Default::default()
            },
        )
        .expect("the checkpoint is written");

        let identity = Identity {
            tenant: permguard_core::identifier::Tenant::Application,
            task: Some(MIRROR_TASK.to_owned()),
            authority: Some(MIRROR_AUTHORITY.to_owned()),
            zone_id: ZONE_ID.to_owned(),
            zone_name: ZONE.to_owned(),
            ledger_id: LEDGER_ID.to_owned(),
            ledger_name: LEDGER.to_owned(),
            server: "http://127.0.0.1:6443".to_owned(),
        };
        permguard_data_plane::authz::store::record(&path, &identity).expect("recorded");
        confirm_fences(&path, MIRROR_AUTHORITY);

        Mirror { path, identity }
    }

    /// The same volume, opened by a process that remembers nothing.
    ///
    /// Everything in memory — the open journal, its recovered instance, the retry index — is
    /// dropped, and only what is on disk is carried across. That is what a restart is.
    fn reopened(events: &Path) -> Plane {
        let mirrors = events
            .parent()
            .expect("the volume is above the journals")
            .join("mirrors");
        let decider = Arc::new(Decider::new(
            mirrors.clone(),
            Arc::new(Cache::new(64, 32 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        ));
        let bounds = Bounds {
            retention_minimum: std::time::Duration::MAX,
            allowed_lateness: std::time::Duration::from_secs(u32::MAX.into()),
            clock_skew: std::time::Duration::from_secs(u32::MAX.into()),
            ..Bounds::default()
        };

        let streams = Arc::new(
            Streams::new(
                events.to_path_buf(),
                events.join("planes"),
                permguard_data_plane::temporal::testing::host_side(events),
                bounds,
            )
            .expect("the floor is registered"),
        );

        Plane {
            submitter: Arc::new(Submitter::new(
                decider,
                Arc::clone(&streams),
                blocking(),
                Metrics::none(),
            )),
            events: events.to_path_buf(),
            streams,
            mirrors: mirrors.clone(),
            decisions: PathBuf::new(),
        }
    }

    /// The example's plane: its own ledger, and a journal beside it.
    fn example_plane() -> Plane {
        let root = scratch("shipped-example");
        let mirrors = root.join("mirrors");
        std::fs::create_dir_all(&mirrors).expect("the mirrors root is created");
        provision_example(&mirrors);

        let decider = Arc::new(Decider::new(
            mirrors.clone(),
            Arc::new(Cache::new(64, 32 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        ));
        let events = root.join("events");
        // The example's occurrences are dated in 2026; the bounds are widened so the test is about
        // the temporal semantics rather than about how long ago the README was written.
        let bounds = Bounds {
            retention_minimum: std::time::Duration::MAX,
            allowed_lateness: std::time::Duration::from_secs(u32::MAX.into()),
            clock_skew: std::time::Duration::from_secs(u32::MAX.into()),
            ..Bounds::default()
        };

        let streams = Arc::new(
            Streams::new(
                events.clone(),
                events.join("planes"),
                permguard_data_plane::temporal::testing::host_side(&events.clone()),
                bounds,
            )
            .expect("the floor is registered"),
        );

        Plane {
            submitter: Arc::new(Submitter::new(
                decider,
                Arc::clone(&streams),
                blocking(),
                Metrics::none(),
            )),
            events,
            streams,
            mirrors: mirrors.clone(),
            decisions: PathBuf::new(),
        }
    }

    /// The outcomes the example's README states, in the order its files are numbered.
    #[tokio::test]
    async fn the_shipped_example_produces_the_outcomes_its_readme_states() {
        let plane = example_plane();
        let router = surface(&plane);

        let expected: [(&str, &str, Option<bool>); 5] = [
            ("events/1-login-request.json", "decided", Some(false)),
            ("events/2-login-response.json", "accepted", None),
            ("requests/2-read-inside-window.json", "decided", Some(true)),
            (
                "requests/3-read-outside-window.json",
                "decided",
                Some(false),
            ),
            ("requests/4-read-other-user.json", "decided", Some(false)),
        ];

        for (fixture, outcome, decision) in expected {
            let body: Value = serde_json::from_str(&example(fixture))
                .unwrap_or_else(|error| panic!("{fixture}: {error}"));
            let (status, answered) = post(&router, body).await;

            assert_eq!(status, StatusCode::OK, "{fixture}: {answered}");
            assert_eq!(answered["outcome"], outcome, "{fixture}: {answered}");
            assert_eq!(
                answered["decision"].as_bool(),
                decision,
                "{fixture}: {answered}"
            );
            if decision.is_none() {
                assert!(
                    answered.get("decision").is_none(),
                    "a history-only kind returns no verdict at all, not `false`: {answered}"
                );
                assert!(
                    answered.get("evaluations").is_none(),
                    "a history-only occurrence has no partition verdicts: {answered}"
                );
            } else {
                assert_eq!(
                    answered["evaluations"][0]["partition"], "governance",
                    "the aggregate remains attributable to the profile's partition: {answered}"
                );
                assert_eq!(
                    answered["evaluations"][0]["decision"].as_bool(),
                    decision,
                    "the partition answer and aggregate agree in this one-partition profile: \
                     {answered}"
                );
            }
            // Every answer says which history it ranged over, so an auditor can reproduce it.
            assert_eq!(
                answered["history"]["mode"], "local",
                "{fixture}: {answered}"
            );
            // WP-6.4a: a local history cites its time interpretation and no frontier.
            assert_eq!(answered["history"]["time"], "occurred_at", "{answered}");
            assert!(answered["history"].get("frontier").is_none(), "{answered}");
        }
    }
    /// BUG-0203: a logout ends what the login permitted. The read inside the window is permitted,
    /// and a read inside the same window after alice's `Logout` response is denied: the policy's
    /// `since` holds the negation at every step after the login, not only at the read decided.
    #[tokio::test]
    async fn the_shipped_example_denies_a_read_after_logout() {
        let plane = example_plane();
        let router = surface(&plane);

        let expected: [(&str, &str, Option<bool>); 5] = [
            ("events/1-login-request.json", "decided", Some(false)),
            ("events/2-login-response.json", "accepted", None),
            ("requests/2-read-inside-window.json", "decided", Some(true)),
            ("events/3-logout-response.json", "accepted", None),
            ("requests/5-read-after-logout.json", "decided", Some(false)),
        ];
        for (fixture, outcome, decision) in expected {
            let body: Value = serde_json::from_str(&example(fixture))
                .unwrap_or_else(|error| panic!("{fixture}: {error}"));
            let (status, answered) = post(&router, body).await;

            assert_eq!(status, StatusCode::OK, "{fixture}: {answered}");
            assert_eq!(answered["outcome"], outcome, "{fixture}: {answered}");
            assert_eq!(
                answered["decision"].as_bool(),
                decision,
                "{fixture}: {answered}"
            );
        }
    }

    /// The example's refusals, which are as much of the contract as its permits.
    ///
    /// # What this is actually about
    ///
    /// An example that only shows what works teaches half a contract, and the half it leaves out is
    /// the half an integration meets first. Each file under `refusals/` is a submission somebody
    /// will send by accident, and each is refused for a reason the answer states — never accepted
    /// with the offending part quietly dropped, which is how an event ends up in a history meaning
    /// something other than what it said.
    #[tokio::test]
    async fn the_shipped_example_refuses_what_its_readme_says_it_refuses() {
        let plane = example_plane();
        let router = surface(&plane);

        // The history the conflict case collides with. Submitted first, because a conflict is only
        // a conflict against something already recorded.
        for fixture in [
            "events/1-login-request.json",
            "events/2-login-response.json",
            "requests/2-read-inside-window.json",
        ] {
            let body: Value = serde_json::from_str(&example(fixture))
                .unwrap_or_else(|error| panic!("{fixture}: {error}"));
            let (status, answered) = post(&router, body).await;
            assert_eq!(status, StatusCode::OK, "{fixture}: {answered}");
        }

        let expected: [(&str, StatusCode, &str); 4] = [
            // An action the schema does not derive. Not "an event with an unusual action" — the
            // schema is what says which occurrences this partition can hold, and one it cannot
            // describe is one no temporal predicate could ever match.
            (
                "unknown-action.json",
                StatusCode::BAD_REQUEST,
                "event_action_undeclared",
            ),
            // A logged field nobody declared. Accepting it would store a value the engine cannot
            // see, in a record that looks like it carries it.
            (
                "undeclared-field.json",
                StatusCode::BAD_REQUEST,
                "event_field_undeclared",
            ),
            // A pin the caller also sent, disagreeing with the request's own principal. One of the
            // two is a lie about the request, and choosing either would let a caller pick which
            // history its event lands in.
            (
                "pin-disagrees.json",
                StatusCode::BAD_REQUEST,
                "event_pin_contradicted",
            ),
            // One id, two occurrences. Never resolved by choosing one.
            (
                "conflicting-retry.json",
                StatusCode::CONFLICT,
                "event_id_conflict",
            ),
        ];

        for (file, status, code) in expected {
            let body: Value = serde_json::from_str(&example(&format!("refusals/{file}")))
                .unwrap_or_else(|error| panic!("{file}: {error}"));
            let (answered_status, answered) = post(&router, body).await;

            assert_eq!(answered_status, status, "{file}: {answered}");
            assert_eq!(answered["code"], code, "{file}: {answered}");
        }
    }

    /// The same occurrence submitted twice is recorded once, and answered as the retry it is.
    ///
    /// A retry is the ordinary case — a client that did not hear the answer sends it again — and
    /// the one thing it must not do is get counted twice, because a temporal engine counts
    /// occurrences. So the second submission is neither stored nor observed, and the caller is told
    /// which position holds the one that was.
    #[tokio::test]
    async fn a_retry_of_an_occurrence_is_recorded_once_and_observed_once() {
        let plane = example_plane();
        let router = surface(&plane);

        let body: Value = serde_json::from_str(&example("events/1-login-request.json"))
            .expect("the occurrence parses");
        let (status, first) = post(&router, body.clone()).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let at = first["watermark"]["sequence"].as_u64().expect("a position");

        let (status, again) = post(&router, body).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(
            again, first,
            "the retry is answered with the answer the original got"
        );
        assert_eq!(
            again["watermark"]["sequence"], at,
            "and it still names the position the recorded one occupies: {again}"
        );
    }

    /// A crash after the journal append but before the response commit is recoverable.
    #[tokio::test]
    async fn a_retry_finishes_an_occurrence_whose_answer_was_not_committed() {
        let plane = example_plane();
        let router = surface(&plane);
        let body: Value = serde_json::from_str(&example("events/2-login-response.json"))
            .expect("the occurrence parses");
        let event_id = body["event"]["data"]["event_id"]
            .as_str()
            .expect("the occurrence has an id");

        let (status, first) = post(&router, body.clone()).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        plane
            .streams
            .record_outcome(
                ZONE_ID,
                LEDGER_ID,
                "anonymous",
                event_id,
                permguard_data_plane::temporal::streams::Routed {
                    profile: "default",
                    kind: "occurrence",
                },
                &Value::Null,
            )
            .expect("the crash window is reproduced on disk");
        let volume = plane.events.clone();
        drop(router);
        drop(plane);

        let restarted = reopened(&volume);
        let router = surface(&restarted);
        let (status, recovered) = post(&router, body).await;
        assert_eq!(status, StatusCode::OK, "{recovered}");
        assert_eq!(
            recovered, first,
            "recovery commits the original receipt shape"
        );

        let read: Value = serde_json::from_str(&example("requests/2-read-inside-window.json"))
            .expect("the decision occurrence parses");
        let (status, decided) = post(&router, read).await;
        assert_eq!(status, StatusCode::OK, "{decided}");
        assert_eq!(
            decided["decision"], true,
            "the recovered login is present once in the history used by the next decision"
        );
    }

    /// A crash after auditing a decision does not mint a second identity for its retry.
    #[tokio::test]
    async fn a_recovered_decision_keeps_the_identity_reserved_before_its_audit() {
        let plane = example_plane();
        let router = surface(&plane);

        let login: Value = serde_json::from_str(&example("events/2-login-response.json"))
            .expect("the history occurrence parses");
        let (status, accepted) = post(&router, login).await;
        assert_eq!(status, StatusCode::OK, "{accepted}");

        let body: Value = serde_json::from_str(&example("requests/2-read-inside-window.json"))
            .expect("the decision occurrence parses");
        let event_id = body["event"]["data"]["event_id"]
            .as_str()
            .expect("the occurrence has an id");
        let (status, first) = post(&router, body.clone()).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let decision_id = first["decision_id"]
            .as_str()
            .expect("a decision has a stable identity")
            .to_owned();

        // Reproduce the boundary after the decision identity and audit were made durable but
        // before the idempotency response was committed.
        plane
            .streams
            .record_outcome(
                ZONE_ID,
                LEDGER_ID,
                "anonymous",
                event_id,
                permguard_data_plane::temporal::streams::Routed {
                    profile: "default",
                    kind: "occurrence",
                },
                &Value::Null,
            )
            .expect("the crash window is reproduced on disk");
        let volume = plane.events.clone();
        drop(router);
        drop(plane);

        let restarted = reopened(&volume);
        let router = surface(&restarted);
        let (status, recovered) = post(&router, body).await;
        assert_eq!(status, StatusCode::OK, "{recovered}");
        assert_eq!(
            recovered["decision_id"], decision_id,
            "one occurrence keeps one decision identity across audit recovery: {recovered}"
        );
        assert_eq!(
            recovered["watermark"], first["watermark"],
            "recovery answers for the original journal position: {recovered}"
        );
    }

    /// A plane restarted mid-session continues the history it had, rather than starting one.
    ///
    /// # What this is actually about
    ///
    /// A restart is the ordinary event a durable history has to survive, and everything about this
    /// interface depends on how it survives it. The sequence must continue, not restart; the chain
    /// must link to what was there, not to a new genesis; the retry index must be rebuilt from the
    /// journal's tail, or a client's retry across a restart becomes a duplicate; and a decision made
    /// after the restart must range over the history from before it, or the restart silently
    /// changed what the policies answer.
    ///
    /// So the example is submitted in two halves with a restart between them, and occurrence 3 —
    /// which is only permitted because occurrence 2 happened — is asked *after* the restart.
    #[tokio::test]
    async fn a_restart_continues_the_history_and_decides_against_what_was_there() {
        let plane = example_plane();
        let router = surface(&plane);

        for file in ["1-login-request.json", "2-login-response.json"] {
            let body: Value = serde_json::from_str(&example(&format!("events/{file}")))
                .unwrap_or_else(|error| panic!("{file}: {error}"));
            let (status, answered) = post(&router, body).await;
            assert_eq!(status, StatusCode::OK, "{file}: {answered}");
        }

        // The restart: everything this process held is dropped, and only the volume is carried
        // across. That the new plane can open the journal at all is part of the assertion — a
        // journal holds an exclusive lock on its directory for as long as it lives, so a "restart"
        // that had not really let go would be refused here rather than quietly writing a second
        // chain into one stream.
        let volume = plane.events.clone();
        drop(router);
        drop(plane);
        let restarted = reopened(&volume);
        let router = surface(&restarted);

        let body: Value = serde_json::from_str(&example("requests/2-read-inside-window.json"))
            .expect("the occurrence parses");
        let (status, answered) = post(&router, body).await;

        assert_eq!(status, StatusCode::OK, "{answered}");
        assert!(
            answered["decision"].as_bool().unwrap_or_default(),
            "the login from before the restart is still in the history: {answered}"
        );
        assert_eq!(
            answered["watermark"]["sequence"], 3,
            "and the sequence continued rather than starting again: {answered}"
        );

        // The retry index, rebuilt from the journal's tail: a client retrying across a restart is
        // still recognised, or a restart would turn every in-flight retry into a duplicate.
        let body: Value = serde_json::from_str(&example("events/2-login-response.json"))
            .expect("the occurrence parses");
        let (status, again) = post(&router, body).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(
            again["watermark"]["sequence"], 2,
            "the retry names the position the original took, from before the restart: {again}"
        );
        // The answer itself survived the restart too, which is when a client is most likely to be
        // retrying: it is read back from the volume rather than decided again.
        assert_eq!(again["outcome"], "accepted", "{again}");
    }
}

/// A settled answer survives the profile it was decided under being taken away.
///
/// # What this is actually about
///
/// A completed submission is a fact this plane already stated to a caller, and a retry is that
/// caller asking what it was told. Re-deriving the answer needs the profile, schema and commit it
/// was decided under, and none of those is guaranteed to still be here: a profile is updated, a
/// schema tightened, a partition removed.
///
/// If the retry loads them first, a settled answer starts failing for reasons that postdate it —
/// the caller is told the event is unknown, or invalid, when it is durable and was answered. So
/// the durable answer is read before any of that, and this asserts the order by removing the
/// profile entirely between the two calls: nothing that follows could compile it.
#[tokio::test]
async fn a_settled_answer_is_returned_after_its_profile_is_gone() {
    let plane = plane("settled-after-removal");
    let router = surface(&plane);
    let event = submission(
        0,
        "Drupe::Action::Login",
        "response",
        "alice",
        json!({"user": "alice", "server": "s1"}),
    );

    let (first, answered) = post(&router, event.clone()).await;
    assert_eq!(first, StatusCode::OK, "the first submission is answered");

    // The profile is gone. A re-derivation cannot happen from here.
    // The profile is taken away, not the mirror: the plane still serves this ledger — its
    // identity file is what resolves the canonical key — but nothing here can compile a profile
    // any more, so an answer that needed one could not be produced a second time.
    // A mirror lives at `<mirrors>/<authority>/<zone>/<ledger>`, and its identity file beside its
    // policy state. Everything but that file goes.
    for zone in std::fs::read_dir(plane.mirrors.join(MIRROR_AUTHORITY)).expect("the root reads") {
        for ledger in std::fs::read_dir(zone.expect("a zone").path()).expect("the zone reads") {
            for held in std::fs::read_dir(ledger.expect("a ledger").path()).expect("it reads") {
                let held = held.expect("an entry").path();
                if held.file_name().and_then(|name| name.to_str())
                    == Some(permguard_data_plane::authz::store::IDENTITY_FILE)
                {
                    continue;
                }
                match held.is_dir() {
                    true => std::fs::remove_dir_all(&held).expect("the policy state goes"),
                    false => std::fs::remove_file(&held).expect("the policy state goes"),
                }
            }
        }
    }

    let (second, replayed) = post(&router, event).await;
    assert_eq!(
        second,
        StatusCode::OK,
        "a retry of a settled answer is not refused because its profile went away: {replayed}"
    );
    assert_eq!(
        replayed["event_id"], answered["event_id"],
        "and it is the same answer, read from the journal rather than decided again"
    );
    assert_eq!(replayed["outcome"], answered["outcome"]);
    assert_eq!(replayed["decision"], answered["decision"]);
    assert_eq!(
        replayed["decision_id"], answered["decision_id"],
        "a settled decision keeps its identity: a second one would be a second audit record"
    );
}

/// Naming a ledger by its identifier and by its name addresses one history.
///
/// # What this is actually about
///
/// A PEP configured with identifiers and a PEP configured with names are both configured
/// correctly — `Mirror::answers_to` accepts either. Keying storage by whichever string arrived
/// therefore let one ledger own *two* journals: two sequence spaces, two histories, two
/// idempotency indexes, each blind to the other. A retry that reached the other one would not be
/// recognised as a retry, and would be observed a second time by a temporal engine that counts
/// order.
///
/// So the assertion is not that both calls answer, but that the second is recognised as the
/// *same* occurrence: one record, one sequence, one answer.
#[tokio::test]
async fn a_ledger_named_two_ways_keeps_one_history() {
    let plane = plane("two-names");
    let router = surface(&plane);

    let by_name = submission(
        0,
        "Drupe::Action::Login",
        "response",
        "alice",
        json!({"user": "alice", "server": "s1"}),
    );
    // The same submission, addressed the other way a caller may address it.
    let mut by_id = by_name.clone();
    by_id["store"]["zone"] = json!(ZONE_ID);
    by_id["store"]["ledger"] = json!(LEDGER_ID);

    let (first, answered) = post(&router, by_name).await;
    assert_eq!(first, StatusCode::OK, "{answered}");

    let (second, replayed) = post(&router, by_id).await;
    assert_eq!(
        second,
        StatusCode::OK,
        "the same occurrence addressed by identifier is served by the same ledger: {replayed}"
    );
    assert_eq!(
        replayed["watermark"]["sequence"], answered["watermark"]["sequence"],
        "and it occupies the one position it already occupied, rather than a second one"
    );
    assert_eq!(replayed["event_id"], answered["event_id"]);
    assert_eq!(
        replayed["history"], answered["history"],
        "one ledger, one history"
    );

    // The decisive one: a second journal would hold this occurrence a second time.
    assert_eq!(
        plane
            .streams
            .read_from(ZONE_ID, LEDGER_ID, 0, 100)
            .expect("the journal reads")
            .len(),
        1,
        "one occurrence, one record, whichever way the ledger was named"
    );
    assert!(
        !plane.events.join(ZONE).join(LEDGER).exists(),
        "and nothing was written under the display names"
    );
}

/// A submission is bounded by the shared blocking pool, and the ceiling refuses rather than queues.
///
/// # What this is really asserting
///
/// Everything a submission does synchronously — validating the occurrence, appending it, taking its
/// turn, rebuilding the history and evaluating it — used to run on the runtime worker that carried
/// the request. Only the append had been moved to the pool. That meant an evaluation which stopped
/// returning, and upstream's providers are synchronous and cannot be interrupted, blocked a thread
/// the whole process shares: outside the deployment's configured bound, invisible to
/// `permguard_blocking_*`, and with health checks and unrelated ledgers queued behind it.
///
/// The permit here is taken by something that is *not* a submission, which is the point: the budget
/// is one budget. If the submission path had its own, or none, this test would pass with the bug in
/// place.
///
/// It also shows the runtime is still turning while the permit is held — the refusal is served, not
/// stalled — and that the capacity comes back when the work ends.
#[tokio::test]
async fn a_submission_spends_a_permit_of_the_shared_pool_and_the_ceiling_refuses() {
    let pool = Blocking::new(1, Metrics::none());
    let plane = plane_with("temporal-pool-bound", pool.clone());
    let router = surface(&plane);

    // Hold the only permit from outside the submission path. `recv` returns when the test drops the
    // sender, so nothing here depends on a sleep being long enough.
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let occupying = {
        let pool = pool.clone();
        tokio::spawn(async move {
            pool.run(&[], move || {
                let _ = wait.recv();
            })
            .await
        })
    };
    while pool.in_flight() == 0 {
        tokio::task::yield_now().await;
    }

    let (status, refused) = post(
        &router,
        submission(
            1,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "the budget is spent, so the submission is refused: {refused}"
    );
    assert_eq!(
        refused["code"], "event_submission_at_capacity",
        "and refused for the budget, not for anything about the occurrence: {refused}"
    );

    drop(release);
    occupying
        .await
        .expect("the occupying task finishes")
        .expect("it held a permit rather than being refused");
    while pool.in_flight() > 0 {
        tokio::task::yield_now().await;
    }

    let (status, body) = post(
        &router,
        submission(
            1,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the capacity came back with the work that held it: {body}"
    );
}

/// An occurrence behind the history is refused, kept as evidence, and replayed into its place.
///
/// # What this is really asserting
///
/// `allowed_lateness` admits an event whose instant is behind the clock, and nothing used to
/// compare that instant with what the engine had already observed. So an occurrence at `t1`
/// submitted after one at `t2` was *observed* after it, and a temporal engine is fed in timestamp
/// order by contract — `Temporal::rebuild` says a late arrival is rebuilt, never inserted. Applied
/// out of order, `previous`, `since` and every window operator answer from a sequence that never
/// happened, and the ledger's own journal disagrees with the engine that decided from it.
///
/// The check runs under the ledger turn — after the append — so the refusal withholds only the
/// verdict: the record stays, the history is marked for replay, and the next decision is served
/// from a run rebuilt in order. The final permit is the proof of that last part: it is only
/// reachable if the refused login was actually fed to the engine, in its right place, by the
/// rebuild — a plane that merely refused and forgot would keep answering deny.
#[tokio::test]
async fn an_occurrence_behind_what_the_history_holds_is_applied_in_its_place() {
    let plane = plane("temporal-out-of-order");
    let router = surface(&plane);

    // A read first, with no login anywhere: denied, and now the history stands at t=4000.
    let (status, body) = post(
        &router,
        submission(
            4000,
            "Drupe::Action::Read",
            "request",
            "alice",
            json!({"user": "alice", "document": "doc1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["outcome"], "decided", "{body}");
    assert_eq!(body["decision"], false, "nothing has logged in yet: {body}");

    // The login that would have permitted it, arriving late: it happened at t=3900, before the
    // read the history already holds.
    let (status, refused) = post(
        &router,
        submission(
            3900,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        ),
    )
    .await;
    // BUG-0159: recorded and used, so answered as accepted, never as a refusal.
    assert_eq!(
        status,
        StatusCode::OK,
        "an occurrence behind the history is applied in its place: {refused}"
    );
    assert_eq!(refused["outcome"], "accepted", "{refused}");

    // The record is kept, once.
    assert_eq!(
        plane
            .streams
            .read_from(ZONE_ID, LEDGER_ID, 0, 100)
            .expect("the journal reads")
            .len(),
        2,
        "the occurrence is evidence and is recorded once"
    );

    // The same question the first read asked, a hundred seconds later. The only login this ledger
    // has ever seen is the refused one at t=3900 — inside the policy's one-hour window of t=4100 —
    // so a permit here is possible only if the rebuild replayed it into its right place.
    let (status, body) = post(
        &router,
        submission(
            4100,
            "Drupe::Action::Read",
            "request",
            "alice",
            json!({"user": "alice", "document": "doc1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["outcome"], "decided",
        "the history healed on the next occurrence, not at the next restart: {body}"
    );
    assert_eq!(
        body["decision"], true,
        "the verdict is the proof: only the refused login at t=3900, replayed in order, permits \
         this read — a plane that refused and forgot would deny it: {body}"
    );
    assert_eq!(
        plane
            .streams
            .read_from(ZONE_ID, LEDGER_ID, 0, 100)
            .expect("the journal reads")
            .len(),
        3
    );
}

/// Two occurrences in timestamp order are both accepted, so the guard is not a blanket refusal.
#[tokio::test]
async fn occurrences_in_order_are_still_accepted() {
    let plane = plane("temporal-in-order");
    let router = surface(&plane);

    for at in [100i64, 4000] {
        let (status, body) = post(
            &router,
            submission(
                at,
                "Drupe::Action::Login",
                "response",
                "alice",
                json!({"user": "alice", "server": "s1"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "@{at}: {body}");
    }

    assert_eq!(
        plane
            .streams
            .read_from(ZONE_ID, LEDGER_ID, 0, 100)
            .expect("the journal reads")
            .len(),
        2,
        "order is what is refused, not lateness itself"
    );
}

/// Concurrent submissions with rising instants are all answered, and none applied out of order.
///
/// # The property this pins
///
/// The journal assigns sequences in arrival order, and arrival order is the scheduler's. So a set
/// of occurrences whose instants rise cannot be guaranteed to arrive in that order, and one of them
/// will find the history already past it. That one is applied on the history rebuilt up to its own
/// place in the order, and the history is rebuilt whole before the next (BUG-0158, BUG-0159): every
/// submission is answered, none is applied out of order, and none is lost.
#[tokio::test]
async fn concurrent_rising_instants_are_never_applied_out_of_order() {
    const SUBMISSIONS: usize = 16;

    let plane = plane("temporal-concurrent-order");
    let router = surface(&plane);

    let mut inflight = Vec::with_capacity(SUBMISSIONS);
    for nth in 0..SUBMISSIONS {
        let router = router.clone();
        let body = submission(
            i64::try_from(nth).expect("the index is small") * 10,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": format!("s{nth}")}),
        );
        inflight.push(tokio::spawn(async move { post(&router, body).await }));
    }

    let mut decided = 0;
    for handle in inflight {
        let (status, body) = handle.await.expect("the submission finishes");
        assert_eq!(status, StatusCode::OK, "every one is answered: {body}");
        decided += 1;
    }

    assert_eq!(decided, SUBMISSIONS);
    assert_eq!(
        plane
            .streams
            .read_from(ZONE_ID, LEDGER_ID, 0, 100)
            .expect("the journal reads")
            .len(),
        SUBMISSIONS,
        "every occurrence is durable, once"
    );
}

/// A tie on event time is still an order, decided by the rest of the tuple.
///
/// # Why the tie break must be enforced and not just documented
///
/// The documented order is `(occurred_at, observed_at, producer, sequence)` — `order_of`, the one
/// every rebuilt run is sorted by. The guard used to scan from `occurred_at + 1`, which checks the
/// first component and leaves every tie undecided: two occurrences in the same second, journalled
/// opposite to the instants they were stamped with, were both applied — and the next rebuild would
/// sort them the other way round, so the engine's live view and its replayed view disagreed.
///
/// The record planted here has this occurrence's event time and an observed time far in its
/// future, so it sorts after anything submitted today: a submission tied on event time must be
/// refused, because the run it joins has already moved past it.
#[tokio::test]
async fn a_tie_on_event_time_is_still_an_order() {
    let plane = plane("temporal-tie-break");
    let router = surface(&plane);

    // An ordinary occurrence, to copy the shape of a durable record from.
    let (status, body) = post(
        &router,
        submission(
            1000,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The planted record: same event time, observed far in the future, so it outsorts on the
    // second component of the tuple exactly — the case a `occurred_at + 1` scan cannot see.
    let held = plane
        .streams
        .read_from(ZONE_ID, LEDGER_ID, 0, 100)
        .expect("the journal reads");
    let mut planted: permguard_events::record::Record =
        serde_json::from_value(held[0].clone()).expect("a durable record deserializes");
    planted.event_id = "tie-from-the-future".to_owned();
    planted.event["event_id"] = json!("tie-from-the-future");
    planted.occurrence_digest = permguard_events::record::occurrence_digest_of(&planted.event)
        .expect("the patched occurrence canonicalizes");
    planted.observed_at = "9999-01-01T00:00:00Z".to_owned();
    planted.seq = 0;
    planted.prev = String::new();
    let (written, _) = plane
        .streams
        .append(ZONE_ID, LEDGER_ID, planted)
        .expect("the planted record appends");
    // A direct append assigns a sequence nobody has taken a turn for, and the sequencer advances
    // only when a turn is dropped — the next submission would wait for it for ever. Take it and
    // give it back, the way an abandoned submission's drop does.
    let permguard_data_plane::temporal::streams::Written::Appended { seq, .. } = written else {
        panic!("the plant is a new record");
    };
    drop(
        plane
            .streams
            .sequencer(ZONE_ID, LEDGER_ID)
            .expect("the ledger is open")
            .turn(seq),
    );

    // Tied on event time, behind on observed time: refused, not applied behind the plant.
    let mut tied = submission(
        1000,
        "Drupe::Action::Login",
        "response",
        "alice",
        json!({"user": "alice", "server": "s2"}),
    );
    tied["event"]["data"]["event_id"] = json!("tie-submitted-today");
    let (status, answered) = post(&router, tied).await;
    // Equal event time is not equal order — the tuple decides — and an occurrence behind is
    // applied in its place, not refused (BUG-0159).
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["outcome"], "accepted", "{answered}");
}

/// A stale partition is rebuilt even after a sibling profile's rebuild came first.
///
/// # The leak this pins
///
/// The replay note used to be kept per history. An invalidation cleared it for everyone, but the
/// first profile to submit afterwards rebuilt only *its own* partitions and then wrote the note
/// back for the whole history — so the sibling profile's next request found its engine non-empty
/// and the note current, skipped the rebuild, and decided against a history still missing the
/// event. Two profiles over one history answered from two different pasts.
///
/// The final permit is the discriminating assertion: it is reachable only if the temporal
/// profile's partition was still considered stale after the audit profile's rebuild, and therefore
/// replayed the refused login into its place.
#[tokio::test]
async fn a_stale_partition_is_rebuilt_even_after_a_sibling_profile_was() {
    let plane = plane_of(
        "temporal-two-profiles",
        &manifest_two_profiles(),
        blocking(),
    );
    let router = surface(&plane);

    // The temporal profile's history moves to t=4000: a read, denied — no login anywhere.
    let (status, body) = post(
        &router,
        submission(
            4000,
            "Drupe::Action::Read",
            "request",
            "alice",
            json!({"user": "alice", "document": "doc1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["decision"], false, "{body}");

    // The login that would have permitted it arrives late, behind the read: accepted, applied on
    // the history up to its own place, and every partition of this history is marked for replay
    // (BUG-0159).
    let (status, refused) = post(
        &router,
        submission(
            3900,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{refused}");
    assert_eq!(refused["outcome"], "accepted", "{refused}");

    // The sibling profile submits first. Its partition is rebuilt and marked clean — and with a
    // per-history note this is the step that used to mark the *temporal* partition clean too,
    // without having rebuilt it. At t=4050: the history is shared across partitions, so an audit
    // event ahead of the final read would make that read out of order for a different reason and
    // this test would stop testing the note.
    let (status, body) = post(
        &router,
        submission_to(
            AUDIT_PROFILE,
            4050,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s9"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Now the temporal profile asks. Its only login is the refused one at t=3900 — the audit
    // profile's login at t=4050 is addressed to the other partition and is never its input — so
    // this permit exists only if the temporal partition was still stale and rebuilt here.
    let (status, body) = post(
        &router,
        submission(
            4100,
            "Drupe::Action::Read",
            "request",
            "alice",
            json!({"user": "alice", "document": "doc2"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["decision"], true,
        "the temporal partition stayed stale until it was itself rebuilt — a note kept per \
         history would have skipped this rebuild and denied: {body}"
    );
}

/// H-13 over the temporal interface: identifiers a caller controls — the zone and ledger names it
/// addresses, an occurrence id, a principal, an undeclared profile, a ledger nobody holds, its own
/// request id — never become a metric label and never reach a log line.
mod adversarial_ids {
    use super::*;

    use std::sync::Mutex;

    use permguard_core::metrics::Recorder as _;

    const ZONE_SPY: &str = "zone-spy-41d7c2";
    const LEDGER_SPY: &str = "ledger-spy-8e03fa";
    const EVENT_SPY: &str = "event-spy-6b19d0";
    const PRINCIPAL_SPY: &str = "principal-spy-f2a7c4";
    const PROFILE_SPY: &str = "profile-spy-unknown-93be";
    const UNKNOWN_LEDGER: &str = "ledger-spy-unknown-0c5d";
    const REQUEST_SPY: &str = "request-spy-d41c77";
    const SPIES: [&str; 7] = [
        ZONE_SPY,
        LEDGER_SPY,
        EVENT_SPY,
        PRINCIPAL_SPY,
        PROFILE_SPY,
        UNKNOWN_LEDGER,
        REQUEST_SPY,
    ];

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("not poisoned")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    async fn submit(router: &axum::Router, body: Value) -> StatusCode {
        let request = Request::builder()
            .method("POST")
            .uri(permguard_languages::temporal::SUBMISSION_PATH)
            .header("content-type", "application/json")
            .header("x-request-id", REQUEST_SPY)
            .body(Body::from(body.to_string()))
            .expect("the request builds");

        router
            .clone()
            .oneshot(request)
            .await
            .expect("the surface answers")
            .status()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_adversarial_ids_never_become_labels_or_log_lines() {
        let registry = Arc::new(permguard_std::metrics::Registry::new());
        let plane = plane_measured(
            "adversarial-ids",
            &manifest(),
            blocking(),
            Metrics::new(Arc::clone(&registry) as Arc<dyn permguard_core::metrics::Recorder>),
        );
        // The names a caller addresses the ledger by are the spies; the ids storage is keyed by
        // stay the plane's own.
        permguard_data_plane::authz::store::record(
            &plane
                .mirrors
                .join(MIRROR_AUTHORITY)
                .join(ZONE_ID)
                .join(LEDGER_ID),
            &Identity {
                tenant: permguard_core::identifier::Tenant::Application,
                task: Some(MIRROR_TASK.to_owned()),
                authority: Some(MIRROR_AUTHORITY.to_owned()),
                zone_id: ZONE_ID.to_owned(),
                zone_name: ZONE_SPY.to_owned(),
                ledger_id: LEDGER_ID.to_owned(),
                ledger_name: LEDGER_SPY.to_owned(),
                server: "http://127.0.0.1:6443".to_owned(),
            },
        )
        .expect("the identity is recorded");

        let logs = Captured::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        // Global, because submission runs on blocking threads a thread-local subscriber would not
        // see. No other test of this binary installs one.
        tracing::subscriber::set_global_default(subscriber).expect("one subscriber per process");

        let router = surface(&plane);
        let addressed = |profile: &str, ledger: &str| {
            let mut body = submission_to(
                profile,
                0,
                "Drupe::Action::Login",
                "request",
                PRINCIPAL_SPY,
                json!({"user": PRINCIPAL_SPY, "server": "s1"}),
            );
            body["store"]["zone"] = json!(ZONE_SPY);
            body["store"]["ledger"] = json!(ledger);
            body["event"]["data"]["event_id"] = json!(EVENT_SPY);
            body
        };

        let accepted = submit(&router, addressed(PROFILE, LEDGER_SPY)).await;
        assert!(accepted.is_success(), "the spy ledger answers: {accepted}");
        assert!(
            !submit(&router, addressed(PROFILE_SPY, LEDGER_SPY))
                .await
                .is_success(),
            "an undeclared profile is refused"
        );
        assert!(
            !submit(&router, addressed(PROFILE, UNKNOWN_LEDGER))
                .await
                .is_success(),
            "a ledger nobody holds is refused"
        );

        let series = registry.snapshot();
        assert!(!series.is_empty(), "the submissions were measured");
        for refused in [
            permguard_core::metrics::LABEL_VALUES_REFUSED.name(),
            permguard_core::metrics::AGGREGATED_RESOURCES_REFUSED.name(),
        ] {
            assert!(
                !series.iter().any(|sample| sample.metric.name() == refused),
                "{refused} was recorded: a label value or a resource was refused"
            );
        }
        for sample in &series {
            for (name, value) in &sample.labels {
                for spy in SPIES {
                    assert!(
                        !value.contains(spy) && !name.contains(spy),
                        "`{spy}` became a label of {}: {name}={value}",
                        sample.metric.name()
                    );
                }
            }
        }
        let logged =
            String::from_utf8(logs.0.lock().expect("not poisoned").clone()).expect("logs are text");
        assert!(!logged.is_empty(), "the submissions were logged");
        for spy in SPIES {
            assert!(
                !logged.contains(spy),
                "`{spy}` reached a log line:\n{logged}"
            );
        }
    }
}

/// TL-1 on the temporal interface: a partition that could not evaluate the occurrence answers
/// `outcome: indeterminate` — the occurrence is durable and receipted, no deny is fabricated — on
/// both transports, with the failed partition carrying the native contract's code of its cause.
mod indeterminate {
    use super::*;

    use permguard_data_plane_server::temporal::{grpc, submit};
    use permguard_data_plane_server::v1::temporal_policy_decision_point_server::TemporalPolicyDecisionPoint as _;

    /// A policy whose only condition calls a provider that throws: upstream reports the error in
    /// its diagnostics beside a fail-closed decision, which the adapter reports as `E`.
    const BOOM_POLICY: &str = r#"@id("boom")
permit (
    principal,
    action == Drupe::Action::"Read",
    resource
)
when { Boom::Fail(context.input.document).ok == true };
"#;
    const BOOM_PROVIDERS: &str = r#"{
  "availableProviders": {
    "Boom::Fail": {
      "argumentTypes": [{"paramType": "string"}],
      "outputType": {
        "paramType": "record",
        "fields": {"ok": {"paramType": "bool"}},
        "required": ["ok"]
      },
      "implementation": {"kind": "rhai", "script": "fn evaluate(text) { throw \"the provider exploded\" }"}
    }
  }
}"#;

    fn manifest_with_providers() -> Manifest {
        let mut manifest = manifest();
        manifest
            .partitions
            .get_mut("governance")
            .expect("the base manifest declares governance")
            .artifacts
            .push(ArtifactContract {
                r#type: dogwood_artifacts::PROVIDERS.to_owned(),
                required: false,
            });

        manifest
    }

    fn plane_failing(tag: &str) -> Plane {
        plane_built(tag, blocking(), Metrics::none(), true, |mirrors| {
            provision_with(
                mirrors,
                &manifest_with_providers(),
                ("01a0-boom", BOOM_POLICY),
                &[
                    (dogwood_artifacts::ACTION_SCHEMA, ACTION_SCHEMA),
                    (dogwood_artifacts::EVENT_SCHEMA, EVENT_SCHEMA),
                    (dogwood_artifacts::PROVIDERS, BOOM_PROVIDERS),
                ],
            );
        })
    }

    fn read(at: i64) -> Value {
        submission(
            at,
            "Drupe::Action::Read",
            "request",
            "alice",
            json!({"user": "alice", "document": format!("doc{at}")}),
        )
    }

    /// DOGWOOD-01, owner decision of 2026-10-21: upstream gives a provider no wall-clock
    /// cancellation, so from `production` upward a partition carrying providers is refused at
    /// load; the same partition without them serves there, and with them below it.
    #[tokio::test]
    async fn a_partition_carrying_providers_is_refused_from_production() {
        use permguard_core::assurance::AssuranceProfile;

        let explicit = |mut manifest: Manifest| {
            for partition in manifest.partitions.values_mut() {
                partition.interfaces =
                    vec![permguard_objects::manifest::PROFILE_PDP_TEMPORAL_V1ALPHA1.to_owned()];
            }
            manifest
        };
        for profile in [AssuranceProfile::Production, AssuranceProfile::Regulated] {
            let plane = plane_built_under(
                &format!("temporal-providers-{profile}"),
                profile,
                blocking(),
                Metrics::none(),
                false,
                |mirrors| {
                    provision_with(
                        mirrors,
                        &explicit(manifest_with_providers()),
                        ("01a0-boom", BOOM_POLICY),
                        &[
                            (dogwood_artifacts::ACTION_SCHEMA, ACTION_SCHEMA),
                            (dogwood_artifacts::EVENT_SCHEMA, EVENT_SCHEMA),
                            (dogwood_artifacts::PROVIDERS, BOOM_PROVIDERS),
                        ],
                    );
                },
            );
            let (status, answered) = post(&surface(&plane), read(100)).await;
            assert_ne!(status, StatusCode::OK, "{profile}: {answered}");
            assert_eq!(
                answered["code"],
                json!("ledger_incompatible"),
                "{profile}: {answered}"
            );
        }

        let plain = plane_built_under(
            "temporal-providers-none",
            AssuranceProfile::Production,
            blocking(),
            Metrics::none(),
            false,
            |mirrors| {
                provision(mirrors, &explicit(manifest()));
            },
        );
        let (status, answered) = post(&surface(&plain), read(100)).await;
        assert_eq!(status, StatusCode::OK, "{answered}");

        let below = plane_failing("temporal-providers-development");
        let (status, answered) = post(&surface(&below), read(100)).await;
        assert_eq!(status, StatusCode::OK, "{answered}");
    }

    #[tokio::test]
    async fn an_evaluation_failure_is_answered_indeterminate_not_denied() {
        let plane = plane_failing("temporal-indeterminate");
        let router = surface(&plane);

        let (status, answered) = post(&router, read(100)).await;

        assert_eq!(status, StatusCode::OK, "{answered}");
        assert_eq!(answered["outcome"], json!("indeterminate"), "{answered}");
        assert!(
            answered.get("decision").is_none(),
            "no verdict is fabricated: {answered}"
        );
        assert!(
            answered["decision_id"]
                .as_str()
                .is_some_and(|id| !id.is_empty()),
            "recorded, so it names its record: {answered}"
        );
        assert!(
            answered["watermark"]["sequence"].as_u64().is_some(),
            "the occurrence is durable and receipted: {answered}"
        );
        assert_eq!(
            answered["reason"]["code"],
            json!(permguard_core::codes::pdp_native::EVALUATION_INDETERMINATE),
            "{answered}"
        );
        // Empty, and so omitted from the body: nothing decided it.
        assert!(
            answered
                .get("policies")
                .is_none_or(|policies| policies.as_array().is_some_and(Vec::is_empty)),
            "nothing decided it: {answered}"
        );
        let partitions = answered["evaluations"]
            .as_array()
            .expect("one per partition");
        assert_eq!(partitions.len(), 1, "{answered}");
        assert_eq!(
            partitions[0]["reason"]["code"],
            json!(permguard_core::codes::pdp_native::EVALUATION_FAILED),
            "the failed partition carries the code of its cause: {answered}"
        );
        assert!(
            partitions[0]["reason"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("exploded")),
            "{answered}"
        );
    }

    /// Recorded as what it is: `indeterminate`, its cause by code, linked to its occurrence.
    #[tokio::test]
    async fn an_evaluation_failure_is_recorded_indeterminate_with_its_causes() {
        let plane = plane_failing("temporal-indeterminate-record");
        let router = surface(&plane);

        let (status, answered) = post(&router, read(100)).await;
        assert_eq!(status, StatusCode::OK, "{answered}");

        let mut segments: Vec<PathBuf> = std::fs::read_dir(&plane.decisions)
            .expect("the decision spool can be listed")
            .map(|entry| entry.expect("a spool entry").path())
            .filter(|path| path.extension().and_then(std::ffi::OsStr::to_str) == Some("jsonl"))
            .collect();
        segments.sort();
        let records: Vec<Value> = segments
            .into_iter()
            .flat_map(|path| {
                std::fs::read_to_string(path)
                    .expect("the segment can be read")
                    .lines()
                    .map(|line| serde_json::from_str::<Value>(line).expect("the record is JSON"))
                    .collect::<Vec<_>>()
            })
            .filter(|record| record["kind"] == json!("decision"))
            .collect();

        assert_eq!(records.len(), 1, "{records:?}");
        let record = &records[0];
        assert_eq!(record["id"], answered["decision_id"], "{record}");
        assert_eq!(record["outcome"], json!("indeterminate"), "{record}");
        assert_eq!(record["decision"], json!(false), "{record}");
        assert_eq!(
            record["causes"],
            json!([permguard_core::codes::pdp_native::EVALUATION_FAILED]),
            "{record}"
        );
        assert!(
            record["event"]["event_id"].is_string(),
            "linked to the occurrence it was made about: {record}"
        );
        // The evidence binding (WP-7.5c, IFACE-04, IFACE-05): the temporal interface, the source
        // the submission authenticated as, pseudonymised, a keyed commitment to the question, and
        // the runtime each partition of the profile was evaluated by.
        assert_eq!(
            record["interface"],
            json!(permguard_core::domains::interface::PDP_TEMPORAL_V1ALPHA1),
            "{record}"
        );
        // Submitted with no credential: the source is the reserved anonymous principal, which is
        // nobody, so the record names no actor (BUG-0174).
        assert!(record.get("actor").is_none(), "{record}");
        assert!(
            record["question"]
                .as_str()
                .is_some_and(|question| question.starts_with("hmac-sha256:")
                    && !question.ends_with(":unavailable")),
            "{record}"
        );
        assert!(
            record["descriptors"]
                .as_object()
                .is_some_and(|descriptors| !descriptors.is_empty()
                    && descriptors.values().all(|digest| digest
                        .as_str()
                        .is_some_and(|digest| digest.starts_with("sha256:")))),
            "{record}"
        );
    }

    /// Under minimal disclosure the engines' own words stay inside: every reason keeps its code
    /// and gets a fixed sentence, over both transports.
    #[tokio::test]
    async fn under_minimal_disclosure_an_engines_words_never_reach_the_caller() {
        let plane = plane_failing("temporal-indeterminate-minimal");
        let router = http::routes(http::Surface {
            submitter: Arc::clone(&plane.submitter),
            disclosure: Disclosure::Minimal,
            base_url: "http://plane.test".to_owned(),
            describer: permguard_core::stages::Describer::detached("data-plane"),
            pdp: "test-plane".to_owned(),
            authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
        });

        let (status, answered) = post(&router, read(100)).await;
        assert_eq!(status, StatusCode::OK, "{answered}");
        assert_eq!(answered["outcome"], json!("indeterminate"), "{answered}");
        assert!(
            !answered.to_string().contains("exploded"),
            "the provider's error stays inside: {answered}"
        );
        assert_eq!(
            answered["reason"]["code"],
            json!(permguard_core::codes::pdp_native::EVALUATION_INDETERMINATE)
        );
        assert_eq!(
            answered["evaluations"][0]["reason"]["code"],
            json!(permguard_core::codes::pdp_native::EVALUATION_FAILED),
            "the code still says which cause: {answered}"
        );

        let api = grpc::TemporalPdpApi {
            submitter: Arc::clone(&plane.submitter),
            disclosure: Disclosure::Minimal,
            base_url: "http://plane.test".to_owned(),
            describer: permguard_core::stages::Describer::detached("data-plane"),
            pdp: "test-plane".to_owned(),
            authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
        };
        let body = read(200);
        let proto = permguard_data_plane_server::v1::SubmitEventRequest {
            store: Some(permguard_data_plane_server::v1::EventStore {
                zone: ZONE.to_owned(),
                ledger: LEDGER.to_owned(),
                profile: PROFILE.to_owned(),
            }),
            event: Some(permguard_data_plane_server::v1::TypedEvent {
                r#type: permguard_languages::event::EVENT_TYPE.to_owned(),
                data: Some(
                    permguard_data_plane_server::authz::translate::struct_from_map(
                        body["event"]["data"].as_object().expect("an object"),
                    ),
                ),
            }),
        };
        let answered = api
            .submit_event(anonymous(proto))
            .await
            .expect("the gRPC surface answers")
            .into_inner();
        let reasons: Vec<String> = answered
            .reason
            .iter()
            .chain(
                answered
                    .evaluations
                    .iter()
                    .filter_map(|held| held.reason.as_ref()),
            )
            .map(|reason| reason.message.clone())
            .collect();
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        assert!(
            reasons.iter().all(|message| !message.contains("exploded")),
            "{reasons:?}"
        );
    }

    /// A replayed answer an earlier release stored, under its own codes, is held to the same rule:
    /// a failure's words stay inside under minimal disclosure, a decided outcome's fixed sentence
    /// is kept, and full disclosure changes nothing.
    #[test]
    fn a_replayed_answer_of_an_earlier_release_is_held_to_the_same_disclosure() {
        let stored: permguard_languages::temporal::SubmitResponse = serde_json::from_value(json!({
            "outcome": "decided",
            "event_id": "e-1",
            "watermark": {"instance": "i-1", "sequence": 1},
            "decision": false,
            "decision_id": "d-1",
            "evaluations": [
                {"partition": "app", "decision": false,
                 "reason": {"code": "partition_evaluation_failed", "message": "provider `Secret::Leak` exploded"}},
                {"partition": "other", "decision": false}
            ],
            "reason": {"code": "partition_failed", "message": "provider `Secret::Leak` exploded"},
            "history": {"mode": "local"}
        }))
        .expect("an earlier release's answer reads");

        let full = submit::disclosed(stored.clone(), Disclosure::Full);
        assert_eq!(full, stored, "full disclosure shows it as written");

        let minimal = serde_json::to_value(submit::disclosed(stored, Disclosure::Minimal))
            .expect("it serializes");
        assert!(!minimal.to_string().contains("exploded"), "{minimal}");
        assert_eq!(
            minimal["reason"]["code"],
            json!("partition_failed"),
            "{minimal}"
        );
        assert_eq!(
            minimal["evaluations"][0]["reason"]["code"],
            json!("partition_evaluation_failed"),
            "{minimal}"
        );

        let decided: permguard_languages::temporal::SubmitResponse = serde_json::from_value(json!({
            "outcome": "decided",
            "event_id": "e-2",
            "watermark": {"instance": "i-1", "sequence": 2},
            "decision": false,
            "decision_id": "d-2",
            "reason": {"code": "denied", "message": "a policy refused it against this partition's history"},
            "history": {"mode": "local"}
        }))
        .expect("a decided answer reads");
        assert_eq!(
            submit::disclosed(decided.clone(), Disclosure::Minimal),
            decided,
            "a decided outcome's sentence is already caller-safe"
        );
    }

    #[tokio::test]
    async fn an_evaluation_failure_is_indeterminate_over_grpc_too() {
        let plane = plane_failing("temporal-indeterminate-grpc");
        let api = grpc::TemporalPdpApi {
            submitter: Arc::clone(&plane.submitter),
            disclosure: Disclosure::Full,
            base_url: "http://plane.test".to_owned(),
            describer: permguard_core::stages::Describer::detached("data-plane"),
            pdp: "test-plane".to_owned(),
            authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
        };
        let body = read(200);
        let proto = permguard_data_plane_server::v1::SubmitEventRequest {
            store: Some(permguard_data_plane_server::v1::EventStore {
                zone: ZONE.to_owned(),
                ledger: LEDGER.to_owned(),
                profile: PROFILE.to_owned(),
            }),
            event: Some(permguard_data_plane_server::v1::TypedEvent {
                r#type: permguard_languages::event::EVENT_TYPE.to_owned(),
                data: Some(
                    permguard_data_plane_server::authz::translate::struct_from_map(
                        body["event"]["data"].as_object().expect("an object"),
                    ),
                ),
            }),
        };

        let answered = api
            .submit_event(anonymous(proto))
            .await
            .expect("the gRPC surface answers: the occurrence is durable")
            .into_inner();

        assert_eq!(
            answered.outcome,
            permguard_data_plane_server::v1::SubmitOutcome::Indeterminate as i32
        );
        assert_eq!(answered.decision, None, "no verdict is fabricated");
        assert!(
            !answered.decision_id.is_empty(),
            "recorded, so it names its record"
        );
        assert_eq!(
            answered.evaluations[0]
                .reason
                .as_ref()
                .map(|reason| reason.code.as_str()),
            Some(permguard_core::codes::pdp_native::EVALUATION_FAILED)
        );
    }
}

/// The temporal routes behind the authentication boundary every served surface has (WP-6.2a):
/// nobody presents a credential here, so every request is anonymous and the permissive
/// authorization admits it.
mod http {
    pub use permguard_data_plane_server::temporal::http::Surface;

    pub fn routes(surface: Surface) -> axum::Router {
        permguard_data_plane_server::temporal::http::routes(surface).layer(
            permguard_transport::ActorLayer::new(std::sync::Arc::new(permguard_core::NoRules)),
        )
    }
}

/// A gRPC request as the boundary would hand it on: anonymous.
fn anonymous<T>(inner: T) -> tonic::Request<T> {
    let mut request = tonic::Request::new(inner);
    request
        .extensions_mut()
        .insert(Arc::new(permguard_core::authz::Actor::Anonymous));
    request
}

/// WP-6.2a (owner decision of 2026-10-18): a submission takes `event.submit` on the exact ledger,
/// over both transports, before anything is recorded; one admitted is recorded under the
/// principal the gate authorized.
#[tokio::test]
async fn a_submission_without_event_submit_is_refused_before_anything_is_recorded() {
    use permguard_data_plane_server::temporal::grpc;
    use permguard_data_plane_server::v1::temporal_policy_decision_point_server::TemporalPolicyDecisionPoint as _;

    let plane = plane("ungranted");
    let closed = Arc::new(permguard_host::composition::Authorization::closed());
    let router = http::routes(http::Surface {
        submitter: Arc::clone(&plane.submitter),
        disclosure: Disclosure::Full,
        base_url: "http://plane.test".to_owned(),
        describer: permguard_core::stages::Describer::detached("data-plane"),
        pdp: "test-plane".to_owned(),
        authorization: Arc::clone(&closed),
    });
    let body = submission(
        0,
        "Drupe::Action::Login",
        "response",
        "alice",
        json!({"user": "alice", "server": "s1"}),
    );
    let (status, answered) = post(&router, body.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answered}");

    let api = grpc::TemporalPdpApi {
        submitter: Arc::clone(&plane.submitter),
        disclosure: Disclosure::Full,
        base_url: "http://plane.test".to_owned(),
        describer: permguard_core::stages::Describer::detached("data-plane"),
        pdp: "test-plane".to_owned(),
        authorization: closed,
    };
    let proto = permguard_data_plane_server::v1::SubmitEventRequest {
        store: Some(permguard_data_plane_server::v1::EventStore {
            zone: ZONE.to_owned(),
            ledger: LEDGER.to_owned(),
            profile: PROFILE.to_owned(),
        }),
        event: Some(permguard_data_plane_server::v1::TypedEvent {
            r#type: permguard_languages::event::EVENT_TYPE.to_owned(),
            data: Some(
                permguard_data_plane_server::authz::translate::struct_from_map(
                    body["event"]["data"].as_object().expect("an object"),
                ),
            ),
        }),
    };
    let refused = api
        .submit_event(anonymous(proto))
        .await
        .expect_err("no grant");
    assert_eq!(refused.code(), tonic::Code::Unauthenticated, "{refused:?}");
    assert!(
        plane
            .submitter
            .streams()
            .read_from(ZONE_ID, LEDGER_ID, 0, 100)
            .map(|records| records.is_empty())
            .unwrap_or(true),
        "nothing recorded"
    );

    // Admitted, the record names its source: the anonymous principal here.
    let (status, answered) = post(&surface(&plane), body).await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    let records = plane
        .submitter
        .streams()
        .read_from(ZONE_ID, LEDGER_ID, 0, 100)
        .expect("the journal reads");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["source"], "anonymous");
}

/// BUG-0407: after the stream engine carries a ledger's run into a fenced one, the next
/// submissions are answered at once: no turn waits for the carried copies, which no submission was
/// handed.
#[tokio::test]
async fn a_submission_after_a_carried_run_is_answered() {
    let plane = plane("carried-run");
    let router = surface(&plane);
    for (at, server) in [(0, "s1"), (1, "s2")] {
        let (status, answered) = post(
            &router,
            submission(
                at,
                "Drupe::Action::Login",
                "response",
                "alice",
                json!({"user": "alice", "server": server}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answered}");
    }
    permguard_data_plane::temporal::testing::producer_at(&plane.events).carry(
        &permguard_core::authz::Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Application,
            ZONE_ID,
            LEDGER_ID,
        ),
        2,
    );
    for (at, server) in [(2, "s3"), (3, "s4")] {
        let (status, answered) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            post(
                &router,
                submission(
                    at,
                    "Drupe::Action::Login",
                    "response",
                    "alice",
                    json!({"user": "alice", "server": server}),
                ),
            ),
        )
        .await
        .expect("answered, not held behind the carried copies");
        assert_eq!(status, StatusCode::OK, "{answered}");
    }
    assert_eq!(
        plane
            .streams
            .sequencer(ZONE_ID, LEDGER_ID)
            .expect("the ledger is open")
            .applied_through(),
        6,
        "the mark covers the two carried copies"
    );
}

/// BUG-0407: a submission whose turn does not come within its wait is refused, durable and not
/// applied, rather than holding its blocking permit for good; once the sequence ahead of it is
/// applied, its retry is answered.
#[tokio::test(flavor = "multi_thread")]
async fn a_turn_that_does_not_come_is_refused_within_the_wait() {
    let built = plane("turn-wait");
    let decider = Arc::new(Decider::new(
        built.mirrors.clone(),
        Arc::new(Cache::new(64, 32 * 1024 * 1024)),
        Metrics::none(),
        None,
        256,
    ));
    let plane = Plane {
        submitter: Arc::new(
            Submitter::new(
                decider,
                Arc::clone(&built.streams),
                blocking(),
                Metrics::none(),
            )
            .with_turn_wait(std::time::Duration::from_millis(200)),
        ),
        ..built
    };
    let router = surface(&plane);
    let login = |at: i64, server: &str| {
        submission(
            at,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": server}),
        )
    };
    let (status, body) = post(&router, login(0, "s1")).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A sequence appended and its turn not yet given up: the next submission waits behind it.
    let held = plane
        .streams
        .read_from(ZONE_ID, LEDGER_ID, 0, 10)
        .expect("the journal reads");
    let mut planted: permguard_events::record::Record =
        serde_json::from_value(held[0].clone()).expect("a durable record deserializes");
    planted.event_id = "planted".to_owned();
    planted.event["event_id"] = json!("planted");
    planted.occurrence_digest = permguard_events::record::occurrence_digest_of(&planted.event)
        .expect("the planted occurrence canonicalizes");
    planted.seq = 0;
    planted.prev = String::new();
    let (written, _) = plane
        .streams
        .append(ZONE_ID, LEDGER_ID, planted)
        .expect("the planted record appends");
    let permguard_data_plane::temporal::streams::Written::Appended { seq, .. } = written else {
        panic!("the plant is a new record");
    };
    let sequencer = plane
        .streams
        .sequencer(ZONE_ID, LEDGER_ID)
        .expect("the ledger is open");
    let pending = sequencer.turn(seq);

    let started = std::time::Instant::now();
    let (status, refused) = post(&router, login(1, "s2")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert_eq!(refused["code"], "history_unorderable", "{refused}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "refused within its wait"
    );

    drop(pending);
    let (status, retried) = post(&router, login(1, "s2")).await;
    assert_eq!(status, StatusCode::OK, "{retried}");
    let (status, next) = post(&router, login(2, "s3")).await;
    assert_eq!(status, StatusCode::OK, "{next}");
}

/// WP-6.2a, after the review: the receipt names the record's own place on the stream it names,
/// its run and its sequence there, past the first run too.
#[tokio::test]
async fn the_receipt_names_the_records_place_on_its_run_after_a_rollover() {
    let plane = plane("receipt-run");
    let router = surface(&plane);
    let (status, first) = post(
        &router,
        submission(
            0,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    permguard_data_plane::temporal::testing::producer_at(&plane.events).rollover(
        &permguard_core::authz::Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Application,
            ZONE_ID,
            LEDGER_ID,
        ),
    );
    let (status, second) = post(
        &router,
        submission(
            1,
            "Drupe::Action::Login",
            "response",
            "alice",
            json!({"user": "alice", "server": "s2"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    let held = plane
        .streams
        .read_from(ZONE_ID, LEDGER_ID, 0, 10)
        .expect("the stream reads back");
    assert_eq!(held.len(), 2);
    assert_eq!(second["watermark"]["sequence"], held[1]["seq"], "{second}");
    assert_eq!(
        second["watermark"]["sequence"], 1,
        "the new run starts at one: {second}"
    );
    assert_eq!(
        second["watermark"]["instance"], held[1]["stream"]["producer"]["instance"],
        "{second}"
    );
    assert_ne!(
        second["watermark"]["instance"], first["watermark"]["instance"],
        "another run"
    );
}

/// WP-12.5: an occurrence whose submitter acted by an access token is recorded with the status
/// list version the token was checked against, beside its source, and so is its decision; a retry
/// under a refreshed list is the same occurrence, which keeps the first list.
#[tokio::test]
async fn an_occurrence_names_its_submitters_token_status() {
    let plane = plane_built(
        "token-status",
        blocking(),
        Metrics::none(),
        true,
        |mirrors| {
            provision(mirrors, &manifest());
        },
    );
    let request: permguard_languages::temporal::SubmitRequest = serde_json::from_value(submission(
        0,
        "Drupe::Action::Login",
        "request",
        "alice",
        json!({"user": "alice", "server": "s1"}),
    ))
    .expect("a submission");
    let status = permguard_core::authz::TokenStatusRef {
        uri: "https://iam.example/iam/v1/status-lists/l".to_owned(),
        iat: 1_800_000_000,
        digest: format!("sha256:{}", "cd".repeat(32)),
    };
    plane
        .submitter
        .submit(
            &request,
            "sa:billing",
            Some(&status),
            Some(&(ZONE_ID.to_owned(), LEDGER_ID.to_owned())),
        )
        .await
        .expect("recorded");
    let held = plane
        .streams
        .read_from(ZONE_ID, LEDGER_ID, 0, 10)
        .expect("the stream reads back");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["source"], json!("sa:billing"));
    assert_eq!(
        held[0]["token_status"],
        json!({
            "uri": "https://iam.example/iam/v1/status-lists/l",
            "iat": 1_800_000_000_u64,
            "digest": format!("sha256:{}", "cd".repeat(32)),
        }),
        "{}",
        held[0]
    );
    // Its decision names the same list version.
    let decided = decision_records(&plane.decisions);
    let decision = decided
        .iter()
        .find(|record| record["kind"] == json!("decision"))
        .expect("the decision is recorded");
    assert_eq!(
        decision["token_status"], held[0]["token_status"],
        "{decision}"
    );

    // The same occurrence again, the token checked against a fresher list: answered as the one
    // it is, the record keeping the list it was first checked against.
    let fresher = permguard_core::authz::TokenStatusRef {
        iat: 1_800_000_060,
        ..status.clone()
    };
    plane
        .submitter
        .submit(
            &request,
            "sa:billing",
            Some(&fresher),
            Some(&(ZONE_ID.to_owned(), LEDGER_ID.to_owned())),
        )
        .await
        .expect("a retry is answered, never a conflict");
    let held = plane
        .streams
        .read_from(ZONE_ID, LEDGER_ID, 0, 10)
        .expect("the stream reads back");
    assert_eq!(held.len(), 1, "one occurrence");
    assert_eq!(held[0]["token_status"]["iat"], json!(1_800_000_000_u64));
}

/// WP-6.2a: a store the names resolve to that is not the one the gate authorized is refused,
/// and nothing is recorded.
#[tokio::test]
async fn a_store_changed_since_it_was_authorized_is_refused() {
    let plane = plane("store-changed");
    let request: permguard_languages::temporal::SubmitRequest = serde_json::from_value(submission(
        0,
        "Drupe::Action::Login",
        "response",
        "alice",
        json!({"user": "alice", "server": "s1"}),
    ))
    .expect("a submission");
    let refused = plane
        .submitter
        .submit(
            &request,
            "anonymous",
            None,
            Some(&("another-zone".to_owned(), "another-ledger".to_owned())),
        )
        .await
        .expect_err("not the store authorized");
    assert_eq!(
        refused.class(),
        permguard_core::ErrorClass::Unavailable,
        "{refused:?}"
    );
    assert!(
        plane
            .streams
            .read_from(ZONE_ID, LEDGER_ID, 0, 10)
            .map(|records| records.is_empty())
            .unwrap_or(true),
        "nothing recorded"
    );
    // The ids authorized, it is recorded.
    plane
        .submitter
        .submit(
            &request,
            "anonymous",
            None,
            Some(&(ZONE_ID.to_owned(), LEDGER_ID.to_owned())),
        )
        .await
        .expect("the store authorized");
}

/// The Host's consumer of `data/events` as the plane reads the imported origins: one origin's run
/// holding `held` records, and the import state the Host keeps.
#[derive(Default)]
struct Imported {
    held: std::sync::Mutex<u64>,
    state: std::sync::Mutex<Option<permguard_host::membership::import::State>>,
    /// Whether the consumer also lists a run of the importing Host's own, `[9; 16]`.
    own: std::sync::Mutex<bool>,
    /// Runs holding real records, by origin and run: what a conflict or a duplicate needs.
    #[allow(clippy::type_complexity)]
    extra: std::sync::Mutex<Vec<([u8; 16], [u8; 16], Vec<Value>)>>,
}

const ORIGIN: [u8; 16] = [1; 16];
const ORIGIN_RUN: [u8; 16] = [7; 16];

impl permguard_host::composition::StreamConsumerReads for Imported {
    fn runs(
        &self,
        _: &permguard_core::authz::Resource,
    ) -> Result<Vec<permguard_host::composition::ConsumedRun>, String> {
        let held = *self.held.lock().expect("lock");
        let mut runs: Vec<permguard_host::composition::ConsumedRun> = (held > 0)
            .then_some(permguard_host::composition::ConsumedRun {
                producer: ORIGIN,
                run: ORIGIN_RUN,
                acked: held,
                oldest_retained: held + 1,
            })
            .into_iter()
            .collect();
        for (producer, run, records) in self.extra.lock().expect("lock").iter() {
            runs.push(permguard_host::composition::ConsumedRun {
                producer: *producer,
                run: *run,
                acked: records.len() as u64,
                oldest_retained: 1,
            });
        }
        if *self.own.lock().expect("lock") {
            runs.push(permguard_host::composition::ConsumedRun {
                producer: [9; 16],
                run: [8; 16],
                acked: 5,
                oldest_retained: 6,
            });
        }
        Ok(runs)
    }

    fn locate(
        &self,
        _: &[u8; 16],
        _: &[u8; 16],
    ) -> Result<Option<permguard_core::authz::Resource>, String> {
        Ok(None)
    }

    // The origin's own run holds no records any more: what is read is its frontier alone. An
    // extra run serves its records.
    fn records(
        &self,
        _: &permguard_core::authz::Resource,
        producer: &[u8; 16],
        run: &[u8; 16],
        from: u64,
        limit: usize,
    ) -> Result<permguard_host::composition::ConsumedPage, String> {
        let extra = self.extra.lock().expect("lock");
        let records = extra
            .iter()
            .find(|(held, named, _)| held == producer && named == run)
            .map(|(_, _, records)| {
                records
                    .iter()
                    .enumerate()
                    .map(|(at, record)| (at as u64 + 1, record))
                    .filter(|(seq, _)| *seq >= from)
                    .take(limit)
                    .map(|(seq, record)| (seq, serde_json::to_vec(record).expect("renders")))
                    .collect()
            })
            .unwrap_or_default();
        Ok(permguard_host::composition::ConsumedPage {
            records,
            low_watermark: None,
        })
    }

    fn batch(
        &self,
        _: &permguard_core::authz::Resource,
        _: &[u8; 16],
        _: &[u8; 16],
        _: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }

    fn import_state(
        &self,
        _: &permguard_core::authz::Resource,
    ) -> Result<Option<permguard_host::membership::import::State>, String> {
        Ok(self.state.lock().expect("lock").clone())
    }

    fn retain_above(
        &self,
        _: Arc<dyn permguard_host::composition::StreamFloor>,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// The Host's state after verifying a checkpoint `age` seconds ago that names the origin's run
/// through `through`, with `gaps` gaps.
fn verified_import(
    age: u64,
    through: u64,
    gaps: usize,
) -> permguard_host::membership::import::State {
    use permguard_host::membership::import::{Checkpoint, CheckpointOrigin, CheckpointRun, Gap};

    let checkpoint = Checkpoint {
        coordinator: [2; 16],
        resource: permguard_core::authz::Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Application,
            ZONE_ID,
            LEDGER_ID,
        )
        .to_string(),
        revision: [3; 32],
        origins: vec![CheckpointOrigin {
            host_id: ORIGIN,
            runs: vec![CheckpointRun {
                run: ORIGIN_RUN,
                acked: through,
                oldest_retained: through + 1,
                admitted_at: None,
                anchor: None,
            }],
            pins: Vec::new(),
        }],
        issued_at: 1,
        channel_binding: [4; 32],
        ring_epoch: 1,
        key_set_digest: [5; 32],
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    permguard_host::membership::import::State {
        membership_id: [6; 16],
        revision: [3; 32],
        checkpoint: permguard_objects::cose::Sign1::sign_with(
            permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
            permguard_core::domains::protected::EVENT_IMPORT_CHECKPOINT,
            b"k",
            checkpoint.encode().expect("encodes"),
            |_| Ok(vec![0; 64]),
        )
        .expect("an envelope")
        .encode()
        .expect("encodes"),
        verified_at: now - age,
        gaps: (0..gaps as u64)
            .map(|at| Gap {
                origin: ORIGIN,
                run: ORIGIN_RUN,
                from: at + 1,
                through: Some(at + 1),
                reason: permguard_host::membership::import::RETENTION.to_owned(),
                detected_at: 1,
                revision: [3; 32],
                accepted_at: None,
                accepted_by: None,
            })
            .collect(),
    }
}

/// WP-6.4a, after the review: under `shared-eventual` a required origin is degraded when its run is
/// behind the checkpoint, when the checkpoint is older than the bound, or when it has a gap — each
/// alone — and never otherwise; this Host's own run is never in the frontier.
#[tokio::test]
async fn an_eventual_decision_names_each_degraded_origin_for_its_own_cause() {
    for (case, age, held, gaps, degraded) in [
        ("behind", 1, 2, 0, true),
        ("stale", 600, 3, 0, true),
        ("gapped", 1, 3, 1, true),
        ("whole", 1, 3, 0, false),
        ("absent", 1, 0, 0, true),
    ] {
        let plane = plane(&format!("eventual-degraded-{case}"));
        let root = plane
            .events
            .parent()
            .expect("the scratch root")
            .to_path_buf();
        let consumer = Arc::new(Imported::default());
        *consumer.state.lock().expect("lock") = Some(verified_import(age, 3, gaps));
        *consumer.held.lock().expect("lock") = held;
        *consumer.own.lock().expect("lock") = true;
        let imported = Arc::new(
            permguard_data_plane::temporal::imported::Imported::new(
                permguard_host::composition::StreamConsumer::over(Arc::clone(&consumer)
                    as Arc<dyn permguard_host::composition::StreamConsumerReads>),
                [9; 16],
                root.join("planes"),
            )
            .expect("the floor is registered"),
        );
        let submitter = Arc::try_unwrap(plane.submitter)
            .unwrap_or_else(|_| panic!("the only holder"))
            .with_shared_mode(
                permguard_core::config::Consistency::SharedEventual,
                std::time::Duration::from_secs(60),
            )
            .with_imported(imported);
        let plane = Plane {
            submitter: Arc::new(submitter),
            ..plane
        };
        let (status, answered) = post(
            &surface(&plane),
            submission(
                1,
                "Drupe::Action::Login",
                "request",
                "alice",
                json!({"user": "alice", "server": "s1"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{case}: {answered}");
        let history = &answered["history"];
        if degraded {
            assert_eq!(
                history["degraded"],
                json!(["01".repeat(16)]),
                "{case}: {answered}"
            );
        } else {
            assert!(history.get("degraded").is_none(), "{case}: {answered}");
        }
        let runs = history["frontier"].as_array().expect("a frontier");
        assert!(
            runs.iter().all(|run| run["origin"] != "09".repeat(16)),
            "{case}: this Host's own run is not imported history: {answered}"
        );
        assert_eq!(runs.len(), 1, "{case}: {answered}");
        assert_eq!(
            runs[0]["covered_through"], held,
            "{case}: what is held, and a required run held of nothing at zero: {answered}"
        );
        // The same answer over gRPC carries the same frontier and degraded origins.
        let proto = permguard_data_plane_server::temporal::grpc::to_proto(
            serde_json::from_value(answered.clone()).expect("an answer"),
        );
        let carried = proto.history.expect("a history");
        assert_eq!(carried.frontier.len(), 1, "{case}");
        assert_eq!(carried.degraded.len(), usize::from(degraded), "{case}");
        assert_eq!(carried.time, "occurred_at");
        assert_eq!(carried.max_staleness_seconds, Some(60));
    }
}

/// One record another origin's stream holds, made from one this plane stored: the same
/// occurrence `event_id` from one authenticated source, at its own position, its payload changed by
/// `variant` (WP-6.4b).
fn imported_record(
    template: &Value,
    origin: [u8; 16],
    run: [u8; 16],
    event_id: &str,
    variant: Option<&str>,
) -> Value {
    let mut record: permguard_events::record::Record =
        serde_json::from_value(template.clone()).expect("a durable record deserializes");
    record.stream.producer.id = permguard_core::encoding::hex(&origin);
    record.stream.producer.instance = permguard_core::encoding::hex(&run);
    record.seq = 1;
    record.prev = permguard_events::record::GENESIS.to_owned();
    record.event_id = event_id.to_owned();
    record.source = Some("spiffe://acme/gateway".to_owned());
    record.event["event_id"] = json!(event_id);
    if let Some(variant) = variant {
        record.event["context"]["variant"] = json!(variant);
    }
    record.occurrence_digest = permguard_events::record::occurrence_digest_of(&record.event)
        .expect("the patched occurrence canonicalizes");
    record.to_value().expect("a record value")
}

/// Every decision record the plane's journal holds.
fn decision_records(spool: &Path) -> Vec<Value> {
    let mut segments: Vec<PathBuf> = std::fs::read_dir(spool)
        .expect("the decision spool can be listed")
        .map(|entry| entry.expect("a spool entry").path())
        .filter(|path| path.extension().and_then(std::ffi::OsStr::to_str) == Some("jsonl"))
        .collect();
    segments.sort();
    segments
        .into_iter()
        .flat_map(|path| {
            std::fs::read_to_string(path)
                .expect("the segment can be read")
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).expect("the record is JSON"))
                .collect::<Vec<_>>()
        })
        .filter(|record| record["kind"] == json!("decision"))
        .collect()
}

/// This plane's Host id, as its own records carry it.
fn own_id(plane: &Plane) -> [u8; 16] {
    let hex = plane.streams.producer().id;
    let mut id = [0; 16];
    for (at, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[at * 2..at * 2 + 2], 16).expect("a hex id");
    }
    id
}

/// The plane's import of `consumer`, its logical index reading the plane's own journal too.
fn imported_over(
    plane: &Plane,
    consumer: &Arc<Imported>,
) -> Arc<permguard_data_plane::temporal::imported::Imported> {
    Arc::new(
        permguard_data_plane::temporal::imported::Imported::new(
            permguard_host::composition::StreamConsumer::over(
                Arc::clone(consumer) as Arc<dyn permguard_host::composition::StreamConsumerReads>
            ),
            own_id(plane),
            plane
                .events
                .parent()
                .expect("the scratch root")
                .join("planes"),
        )
        .expect("the floor is registered")
        .with_local(
            Arc::clone(&plane.streams) as Arc<dyn permguard_data_plane::temporal::imported::Local>
        ),
    )
}

/// The ledger's logical index, as written.
fn logical_index(plane: &Plane) -> Value {
    serde_json::from_slice(
        &std::fs::read(
            plane
                .events
                .parent()
                .expect("the scratch root")
                .join("planes")
                .join(ZONE_ID)
                .join(LEDGER_ID)
                .join("indexes")
                .join("logical.json"),
        )
        .expect("the logical index is written"),
    )
    .expect("JSON")
}

/// The origins the logical index holds a position of `event_id` for.
fn indexed_origins(index: &Value, event_id: &str) -> Vec<String> {
    index["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry[0][1] == event_id)
        .map(|entry| {
            entry[1]["positions"]
                .as_array()
                .expect("positions")
                .iter()
                .map(|at| at[0].as_str().expect("an origin").to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// WP-6.4b, H-07 and F-30 (owner decision of 2026-10-21): the logical index records every
/// position of one occurrence across origins. Equal bytes from two origins are one occurrence,
/// both positions kept and nothing quarantined, in either mode; different bytes quarantine it — a
/// `shared-bounded` decision whose window holds it refuses `history_conflicted`, a
/// `shared-eventual` one decides without it, reports it and names both origins degraded.
#[tokio::test]
async fn a_conflicting_occurrence_refuses_a_bounded_decision_and_degrades_an_eventual_one() {
    for (mode, conflict) in [
        (permguard_core::config::Consistency::SharedEventual, false),
        (permguard_core::config::Consistency::SharedEventual, true),
        (permguard_core::config::Consistency::SharedBounded, false),
        (permguard_core::config::Consistency::SharedBounded, true),
    ] {
        let tag = format!("logical-{}-{conflict}", mode.as_str());
        let plane = plane_built(&tag, blocking(), Metrics::none(), true, |mirrors| {
            provision(mirrors, &manifest());
        });
        let consumer = Arc::new(Imported::default());
        *consumer.state.lock().expect("lock") = Some(verified_import(1, 3, 0));
        *consumer.held.lock().expect("lock") = 3;
        let imported = imported_over(&plane, &consumer);
        let submitter = Arc::try_unwrap(plane.submitter)
            .unwrap_or_else(|_| panic!("the only holder"))
            .with_shared_mode(mode, std::time::Duration::from_secs(60))
            .with_imported(imported);
        let plane = Plane {
            submitter: Arc::new(submitter),
            ..plane
        };
        let router = surface(&plane);
        let login = |at: i64| {
            submission(
                at,
                "Drupe::Action::Login",
                "request",
                "alice",
                json!({"user": "alice", "server": "s1"}),
            )
        };
        let (status, first) = post(&router, login(1)).await;
        assert_eq!(status, StatusCode::OK, "{tag}: {first}");

        // The same occurrence, recorded by the origin and by another plane.
        let template = plane
            .streams
            .read_from(ZONE_ID, LEDGER_ID, 0, 10)
            .expect("the stream reads back")
            .remove(0);
        *consumer.extra.lock().expect("lock") = vec![
            (
                ORIGIN,
                [8; 16],
                vec![imported_record(&template, ORIGIN, [8; 16], "dup", None)],
            ),
            (
                [2; 16],
                [5; 16],
                vec![imported_record(
                    &template,
                    [2; 16],
                    [5; 16],
                    "dup",
                    conflict.then_some("other"),
                )],
            ),
        ];
        let (status, answered) = post(&router, login(2)).await;
        let index = logical_index(&plane);
        let dup = index["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .find(|entry| entry[0][1] == "dup")
            .expect("the occurrence is indexed")
            .clone();
        assert_eq!(
            dup[1]["positions"].as_array().map(Vec::len),
            Some(2),
            "{tag}: every position kept: {dup}"
        );
        match (mode, conflict) {
            (permguard_core::config::Consistency::SharedBounded, true) => {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{tag}: {answered}");
                assert_eq!(answered["code"], "history_conflicted", "{tag}: {answered}");
            }
            (_, true) => {
                assert_eq!(status, StatusCode::OK, "{tag}: {answered}");
                assert_eq!(answered["history"]["quarantined"], 1, "{tag}: {answered}");
                // The decision record says so as well.
                let recorded = decision_records(&plane.decisions)
                    .into_iter()
                    .find(|record| record["id"] == answered["decision_id"])
                    .expect("the decision is recorded");
                assert_eq!(recorded["event"]["quarantined"], 1, "{tag}: {recorded}");
                let proto = permguard_data_plane_server::temporal::grpc::to_proto(
                    serde_json::from_value(answered.clone()).expect("an answer"),
                );
                assert_eq!(
                    proto.history.expect("a history").quarantined,
                    1,
                    "{tag}: gRPC carries the count"
                );
                // Both origins that recorded it, the required one and the other.
                assert_eq!(
                    answered["history"]["degraded"],
                    json!(["01".repeat(16), "02".repeat(16)]),
                    "{tag}: {answered}"
                );
            }
            (_, false) => {
                assert_eq!(status, StatusCode::OK, "{tag}: {answered}");
                assert!(
                    answered["history"].get("quarantined").is_none(),
                    "{tag}: equal bytes are one occurrence: {answered}"
                );
                assert!(dup[1].get("conflicts").is_none(), "{tag}: {dup}");
                assert!(
                    decision_records(&plane.decisions)
                        .iter()
                        .all(|record| record["event"].get("quarantined").is_none()),
                    "{tag}: nothing quarantined is recorded as nothing"
                );
            }
        }
    }
}

/// The temporal submission of a login by `alice` at `at`, as the submitter reads it.
fn login_request(at: i64) -> permguard_languages::temporal::SubmitRequest {
    serde_json::from_value(submission(
        at,
        "Drupe::Action::Login",
        "request",
        "alice",
        json!({"user": "alice", "server": "s1"}),
    ))
    .expect("a submission")
}

/// WP-6.4b: an occurrence another origin already recorded with other bytes is quarantined the
/// moment this plane records it, so no decision is made about it in either mode. Its position here
/// joins the logical index, and an index lost with the process is rebuilt from the consumer and
/// this plane's own journal both: the conflict outlives the restart.
#[tokio::test]
async fn an_occurrence_another_origin_recorded_otherwise_is_not_decided_and_survives_a_rebuild() {
    const SOURCE: &str = "spiffe://acme/gateway";
    for mode in [
        permguard_core::config::Consistency::SharedEventual,
        permguard_core::config::Consistency::SharedBounded,
    ] {
        let tag = format!("logical-current-{}", mode.as_str());
        let plane = plane(&tag);
        let consumer = Arc::new(Imported::default());
        *consumer.state.lock().expect("lock") = Some(verified_import(1, 3, 0));
        *consumer.held.lock().expect("lock") = 3;
        let imported = imported_over(&plane, &consumer);
        let submitter = Arc::new(
            Arc::try_unwrap(plane.submitter)
                .unwrap_or_else(|_| panic!("the only holder"))
                .with_shared_mode(mode, std::time::Duration::from_secs(60))
                .with_imported(imported),
        );
        let plane = Plane { submitter, ..plane };
        plane
            .submitter
            .submit(&login_request(1), SOURCE, None, None)
            .await
            .expect("decided");

        // Another origin holds the next login, with other bytes, before this plane records it.
        let template = plane
            .streams
            .read_from(ZONE_ID, LEDGER_ID, 0, 10)
            .expect("the stream reads back")
            .remove(0);
        assert_eq!(template["source"], SOURCE, "{template}");
        let next = "Drupe::Action::Login-request-2";
        *consumer.extra.lock().expect("lock") = vec![(
            [2; 16],
            [5; 16],
            vec![imported_record(
                &template,
                [2; 16],
                [5; 16],
                next,
                Some("other"),
            )],
        )];
        let refused = plane
            .submitter
            .submit(&login_request(2), SOURCE, None, None)
            .await
            .expect_err("a quarantined occurrence is not decided");
        assert_eq!(refused.code(), "history_conflicted", "{tag}: {refused:?}");
        let own = plane.streams.producer().id;
        assert_eq!(
            indexed_origins(&logical_index(&plane), next),
            ["02".repeat(16), own.clone()],
            "{tag}: this plane's position joins the index"
        );

        // The process restarts with its logical index lost.
        std::fs::remove_file(
            plane
                .events
                .parent()
                .expect("the scratch root")
                .join("planes")
                .join(ZONE_ID)
                .join(LEDGER_ID)
                .join("indexes")
                .join("logical.json"),
        )
        .expect("the index is lost");
        let imported = imported_over(&plane, &consumer);
        let submitter = Arc::new(
            Arc::try_unwrap(plane.submitter)
                .unwrap_or_else(|_| panic!("the only holder"))
                .with_imported(imported),
        );
        let plane = Plane { submitter, ..plane };
        let answered = plane
            .submitter
            .submit(&login_request(3), SOURCE, None, None)
            .await;
        match mode {
            permguard_core::config::Consistency::SharedBounded => {
                let refused = answered.expect_err("the window holds the conflict");
                assert_eq!(refused.code(), "history_conflicted", "{tag}: {refused:?}");
            }
            _ => {
                let answered =
                    serde_json::to_value(answered.expect("decided without it")).expect("JSON");
                assert_eq!(answered["history"]["quarantined"], 1, "{tag}: {answered}");
                let degraded = answered["history"]["degraded"].clone();
                assert!(
                    degraded
                        .as_array()
                        .expect("degraded")
                        .contains(&json!("02".repeat(16)))
                        && !degraded.as_array().expect("degraded").contains(&json!(own)),
                    "{tag}: the other origin, never this one: {answered}"
                );
            }
        }
        assert_eq!(
            indexed_origins(&logical_index(&plane), next),
            ["02".repeat(16), own],
            "{tag}: rebuilt from the consumer and the journal"
        );
    }
}

/// WP-6.4b: a conflict with the retired pull's store is one the logical index never holds, so only
/// the replayed window shows it. `shared-bounded` refuses on that too.
#[tokio::test]
async fn a_conflict_only_the_window_shows_still_refuses_a_bounded_decision() {
    const SOURCE: &str = "spiffe://acme/gateway";
    let plane = plane("logical-window");
    let root = plane
        .events
        .parent()
        .expect("the scratch root")
        .to_path_buf();
    let consumer = Arc::new(Imported::default());
    *consumer.state.lock().expect("lock") = Some(verified_import(1, 3, 0));
    *consumer.held.lock().expect("lock") = 3;
    let imports = Arc::new(permguard_data_plane::temporal::imports::Imports::new(
        root.join("pull"),
    ));
    let imported = imported_over(&plane, &consumer);
    let submitter = Arc::new(
        Arc::try_unwrap(plane.submitter)
            .unwrap_or_else(|_| panic!("the only holder"))
            .with_shared_history(
                permguard_core::config::Consistency::SharedBounded,
                Arc::clone(&imports),
                std::time::Duration::from_secs(60),
            )
            .with_imported(imported),
    );
    let plane = Plane { submitter, ..plane };
    plane
        .submitter
        .submit(&login_request(1), SOURCE, None, None)
        .await
        .expect("decided");

    // The retired pull brings another origin's copy of that login, with other bytes.
    let template = plane
        .streams
        .read_from(ZONE_ID, LEDGER_ID, 0, 10)
        .expect("the stream reads back")
        .remove(0);
    let event_id = template["event_id"].as_str().expect("an id").to_owned();
    assert!(
        imports
            .absorb(
                ZONE_ID,
                LEDGER_ID,
                &imported_record(&template, [2; 16], [5; 16], &event_id, Some("other")),
            )
            .expect("absorbed")
    );
    imports
        .advance(ZONE_ID, LEDGER_ID, "1")
        .expect("the pull advanced");

    let refused = plane
        .submitter
        .submit(&login_request(2), SOURCE, None, None)
        .await
        .expect_err("a conflicted window is not decided");
    assert_eq!(refused.code(), "history_conflicted", "{refused:?}");
}

/// WP-6.2c2b1 (owner decision of 2026-10-18): a bounded plane over the origins the member Host
/// imports measures its freshness from the coordinator's checkpoint the Host verified, never from
/// an event's time; it decides only when that verification is recent, the origins' runs are held
/// through what the checkpoint names, and no gap is open.
#[tokio::test]
async fn a_bounded_plane_decides_on_imports_only_when_the_verified_checkpoint_vouches_for_them() {
    use permguard_core::metrics::Recorder as _;

    let registry = Arc::new(permguard_std::metrics::Registry::new());
    let plane = plane_measured(
        "bounded-imports",
        &manifest(),
        blocking(),
        Metrics::new(Arc::clone(&registry) as Arc<dyn permguard_core::metrics::Recorder>),
    );
    let staleness = || {
        registry
            .snapshot()
            .into_iter()
            .find(|sample| sample.metric.name() == "permguard_temporal_import_staleness_seconds")
            .map(|sample| sample.reading)
    };
    let root = plane
        .events
        .parent()
        .expect("the scratch root")
        .to_path_buf();
    let consumer = Arc::new(Imported::default());
    let imported = Arc::new(
        permguard_data_plane::temporal::imported::Imported::new(
            permguard_host::composition::StreamConsumer::over(
                Arc::clone(&consumer) as Arc<dyn permguard_host::composition::StreamConsumerReads>
            ),
            [9; 16],
            root.join("planes"),
        )
        .expect("the floor is registered"),
    );
    let submitter = Arc::try_unwrap(plane.submitter)
        .unwrap_or_else(|_| panic!("the only holder"))
        .with_shared_history(
            permguard_core::config::Consistency::SharedBounded,
            Arc::new(permguard_data_plane::temporal::imports::Imports::new(
                root.join("pull"),
            )),
            std::time::Duration::from_secs(60),
        )
        .with_imported(imported);
    let plane = Plane {
        submitter: Arc::new(submitter),
        ..plane
    };
    let router = surface(&plane);
    let mut at = 0;
    let mut submit = || {
        at += 1;
        submission(
            at,
            "Drupe::Action::Login",
            "request",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        )
    };

    // Never verified: withheld, recorded, and the gauge says stale, never `0` (BUG-0196): at
    // least past the 60 s bound it refuses on.
    let (status, refused) = post(&router, submit()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert_eq!(refused["code"], "history_stale", "{refused}");
    let reading = staleness();
    assert!(
        matches!(reading, Some(permguard_core::metrics::Reading::Value(held)) if held > 60.0),
        "{reading:?}"
    );

    // Verified long ago: withheld.
    *consumer.state.lock().expect("lock") = Some(verified_import(600, 3, 0));
    *consumer.held.lock().expect("lock") = 3;
    let (status, refused) = post(&router, submit()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert_eq!(refused["code"], "history_stale", "{refused}");

    // Verified now, but the origin's run is held through less than the checkpoint names.
    *consumer.state.lock().expect("lock") = Some(verified_import(1, 3, 0));
    *consumer.held.lock().expect("lock") = 2;
    let (status, refused) = post(&router, submit()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert_eq!(refused["code"], "history_stale", "{refused}");
    assert!(
        refused["message"]
            .as_str()
            .is_some_and(|held| held.contains("through 3") && held.contains("through 2")),
        "{refused}"
    );

    // Behind because of a gap the Host keeps: incomplete, not stale, since waiting does not bring
    // it (BUG-0128).
    *consumer.state.lock().expect("lock") = Some(verified_import(1, 3, 1));
    *consumer.held.lock().expect("lock") = 0;
    let (status, refused) = post(&router, submit()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert_eq!(refused["code"], "history_incomplete", "{refused}");
    assert!(
        refused["message"]
            .as_str()
            .is_some_and(|said| !said.contains("snapshot")),
        "no resolution that does not exist: {refused}"
    );

    // A gap the Host keeps: incomplete.
    *consumer.state.lock().expect("lock") = Some(verified_import(1, 3, 1));
    *consumer.held.lock().expect("lock") = 3;
    let (status, refused) = post(&router, submit()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert_eq!(refused["code"], "history_incomplete", "{refused}");

    // The same gap, accepted by an operator: it decides again without it (BUG-0128).
    let mut accepted = verified_import(1, 3, 1);
    for gap in &mut accepted.gaps {
        gap.accepted_at = Some(1);
        gap.accepted_by = Some("sa:operator".to_owned());
    }
    *consumer.state.lock().expect("lock") = Some(accepted);
    let (status, answered) = post(&router, submit()).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an accepted gap withholds nothing: {answered}"
    );

    // Fresh, whole and caught up: it decides, and says how fresh.
    *consumer.state.lock().expect("lock") = Some(verified_import(1, 3, 0));
    let (status, answered) = post(&router, submit()).await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["history"]["mode"], "shared-bounded", "{answered}");
    assert!(
        answered["history"]["staleness_seconds"]
            .as_u64()
            .is_some_and(|held| held <= 60),
        "{answered}"
    );
    assert!(
        answered["history"].get("gaps").is_none(),
        "none open: {answered}"
    );
    // WP-6.4a: the exact vector frontier, the origin set and the bound it decided under.
    assert_eq!(
        answered["history"]["frontier"],
        json!([{
            "origin": "01".repeat(16),
            "run": "07".repeat(16),
            "covered_through": 3,
            "low_watermark": 4,
        }]),
        "{answered}"
    );
    assert_eq!(answered["history"]["origin_set_revision"], "03".repeat(32));
    assert_eq!(answered["history"]["max_staleness_seconds"], 60);
    assert_eq!(answered["history"]["time"], "occurred_at");
    assert!(
        answered["history"].get("degraded").is_none(),
        "a bounded decision is never degraded: {answered}"
    );
}

/// WP-6.2c2b1, after the review: `shared-eventual` decides through staleness and gaps and reports
/// them; under `shared-bounded` an unresolved gap the HTTP pull recorded refuses as well.
#[tokio::test]
async fn an_eventual_plane_decides_and_reports_and_a_legacy_gap_still_bounds() {
    for (mode, legacy_gap) in [
        (permguard_core::config::Consistency::SharedEventual, false),
        (permguard_core::config::Consistency::SharedBounded, true),
    ] {
        let plane = plane(&format!("imports-{}", mode.as_str()));
        let root = plane
            .events
            .parent()
            .expect("the scratch root")
            .to_path_buf();
        let consumer = Arc::new(Imported::default());
        *consumer.held.lock().expect("lock") = 3;
        // Stale and gapped for the eventual plane; fresh and whole on the Host's side for the
        // bounded one, whose hole is the pull's.
        *consumer.state.lock().expect("lock") = Some(if legacy_gap {
            verified_import(1, 3, 0)
        } else {
            verified_import(600, 3, 2)
        });
        let imports = Arc::new(permguard_data_plane::temporal::imports::Imports::new(
            root.join("pull"),
        ));
        if legacy_gap {
            imports
                .record_gap(
                    ZONE_ID,
                    LEDGER_ID,
                    "offset-oldest",
                    permguard_data_plane::temporal::imports::Gap {
                        zone: ZONE_ID.to_owned(),
                        ledger: LEDGER_ID.to_owned(),
                        from_sequence: 4,
                        to_sequence: 9,
                        at: "2026-08-29T00:00:00Z".to_owned(),
                        consistency: "shared-bounded".to_owned(),
                        resolved: false,
                    },
                )
                .expect("the hole is recorded");
        }
        let imported = Arc::new(
            permguard_data_plane::temporal::imported::Imported::new(
                permguard_host::composition::StreamConsumer::over(Arc::clone(&consumer)
                    as Arc<dyn permguard_host::composition::StreamConsumerReads>),
                [9; 16],
                root.join("planes"),
            )
            .expect("the floor is registered"),
        );
        let submitter = Arc::try_unwrap(plane.submitter)
            .unwrap_or_else(|_| panic!("the only holder"))
            .with_shared_history(mode, imports, std::time::Duration::from_secs(60))
            .with_imported(imported);
        let plane = Plane {
            submitter: Arc::new(submitter),
            ..plane
        };
        let (status, answered) = post(
            &surface(&plane),
            submission(
                1,
                "Drupe::Action::Login",
                "request",
                "alice",
                json!({"user": "alice", "server": "s1"}),
            ),
        )
        .await;
        if legacy_gap {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answered}");
            assert_eq!(answered["code"], "history_incomplete", "{answered}");
        } else {
            assert_eq!(status, StatusCode::OK, "{answered}");
            assert_eq!(answered["history"]["mode"], "shared-eventual", "{answered}");
            assert_eq!(answered["history"]["gaps"], 2, "{answered}");
            // WP-6.4a: stale and gapped, the required origin is named degraded, and its run's
            // hole is in the frontier.
            assert_eq!(
                answered["history"]["degraded"],
                json!(["01".repeat(16)]),
                "{answered}"
            );
            assert!(
                answered["history"]["frontier"][0]["gaps"]
                    .as_array()
                    .is_some_and(|gaps| !gaps.is_empty()),
                "{answered}"
            );
            assert!(
                answered["history"]["staleness_seconds"]
                    .as_u64()
                    .is_some_and(|held| held >= 600),
                "{answered}"
            );
        }
    }
}

/// WP-6.2d: once the volume archived the retired pull's store the plane reads none. Without the
/// Host's import `shared-bounded` still refuses, as over a store that never read anything, and
/// `shared-eventual` decides on the plane's own history; with a fresh import from the Host a legacy
/// gap no longer bounds; and nothing recreates the store's directory.
#[tokio::test]
async fn an_archived_pull_store_is_not_read_and_bounded_still_refuses_without_an_import() {
    let login = || {
        submission(
            1,
            "Drupe::Action::Login",
            "request",
            "alice",
            json!({"user": "alice", "server": "s1"}),
        )
    };
    for mode in [
        permguard_core::config::Consistency::SharedBounded,
        permguard_core::config::Consistency::SharedEventual,
    ] {
        let plane = plane(&format!("archived-{}", mode.as_str()));
        let root = plane
            .events
            .parent()
            .expect("the scratch root")
            .to_path_buf();
        let submitter = Arc::try_unwrap(plane.submitter)
            .unwrap_or_else(|_| panic!("the only holder"))
            .with_shared_mode(mode, std::time::Duration::from_secs(60));
        let plane = Plane {
            submitter: Arc::new(submitter),
            ..plane
        };
        let (status, answered) = post(&surface(&plane), login()).await;
        match mode {
            permguard_core::config::Consistency::SharedBounded => {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answered}");
                assert_eq!(answered["code"], "history_stale", "{answered}");
            }
            _ => {
                assert_eq!(status, StatusCode::OK, "{answered}");
                assert_eq!(answered["history"]["mode"], "shared-eventual", "{answered}");
            }
        }
        assert!(!root.join("pull").exists(), "no store was created");
    }

    // With the Host's import fresh and whole, the legacy gap the archived store kept bounds no more.
    let plane = plane("archived-imported");
    let root = plane
        .events
        .parent()
        .expect("the scratch root")
        .to_path_buf();
    let consumer = Arc::new(Imported::default());
    *consumer.held.lock().expect("lock") = 3;
    *consumer.state.lock().expect("lock") = Some(verified_import(1, 3, 0));
    let imported = Arc::new(
        permguard_data_plane::temporal::imported::Imported::new(
            permguard_host::composition::StreamConsumer::over(
                Arc::clone(&consumer) as Arc<dyn permguard_host::composition::StreamConsumerReads>
            ),
            [9; 16],
            root.join("planes"),
        )
        .expect("the floor is registered"),
    );
    let submitter = Arc::try_unwrap(plane.submitter)
        .unwrap_or_else(|_| panic!("the only holder"))
        .with_shared_mode(
            permguard_core::config::Consistency::SharedBounded,
            std::time::Duration::from_secs(60),
        )
        .with_imported(imported);
    let plane = Plane {
        submitter: Arc::new(submitter),
        ..plane
    };
    let (status, answered) = post(&surface(&plane), login()).await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["history"]["mode"], "shared-bounded", "{answered}");
    assert!(!root.join("pull").exists(), "no store was created");
}

/// TL-5a: the replay plan of a cold history, and prewarm (DOGWOOD-03, owner decisions of
/// 2026-10-21).
mod replay_plan {
    use super::*;

    use permguard_data_plane::temporal::submit::ReplayPlan;

    /// Alice logs in on a plane that is then dropped: on the next process her history is cold,
    /// and her read at 100 needs a replay of two records to be permitted.
    async fn cold(tag: &str, plan: ReplayPlan) -> Plane {
        let plane = plane(tag);
        let events = plane.events.clone();
        let router = surface(&plane);
        for (at, action, kind, user) in &TRACE[..2] {
            let (status, body) = post(
                &router,
                submission(*at, action, kind, user, input_of(*at, action, kind, user)),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        drop(router);
        drop(plane);

        restarted(&events, plan)
    }

    /// The same volume in a process that remembers nothing, under `plan`.
    pub(super) fn restarted(events: &Path, plan: ReplayPlan) -> Plane {
        let root = events.parent().expect("the volume is above the journals");
        let mirrors = root.join("mirrors");
        let decider = Arc::new(Decider::new(
            mirrors.clone(),
            Arc::new(Cache::new(64, 32 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        ));
        let bounds = Bounds {
            retention_minimum: std::time::Duration::MAX,
            allowed_lateness: std::time::Duration::from_secs(u32::MAX.into()),
            clock_skew: std::time::Duration::from_secs(u32::MAX.into()),
            ..Bounds::default()
        };
        let streams = Arc::new(
            Streams::new(
                events.to_path_buf(),
                root.join("planes"),
                permguard_data_plane::temporal::testing::host_side(events),
                bounds,
            )
            .expect("the floor is registered"),
        );

        Plane {
            submitter: Arc::new(
                Submitter::new(decider, Arc::clone(&streams), blocking(), Metrics::none())
                    .with_replay(plan),
            ),
            events: events.to_path_buf(),
            streams,
            mirrors,
            decisions: root.join("decisions"),
        }
    }

    fn read() -> Value {
        let (at, action, kind, user) = TRACE[2];
        submission(at, action, kind, user, input_of(at, action, kind, user))
    }

    /// Every limit of the plan answers `E` `evaluation_deadline_exceeded`: the occurrence is
    /// durable and receipted, no verdict is fabricated, and the operator's message names the
    /// limit. Under the default plan the same cold history replays and the read is permitted.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_replay_past_its_plan_answers_e_and_within_it_decides() {
        let tight = [
            (
                "records",
                ReplayPlan {
                    max_records: 1,
                    ..ReplayPlan::default()
                },
                "events.replay.max_records",
            ),
            (
                "bytes",
                ReplayPlan {
                    max_bytes: 1,
                    ..ReplayPlan::default()
                },
                "events.replay.max_bytes",
            ),
            (
                "timeout",
                ReplayPlan {
                    timeout: std::time::Duration::ZERO,
                    ..ReplayPlan::default()
                },
                "events.replay.timeout",
            ),
            (
                "concurrency",
                ReplayPlan {
                    concurrency: 0,
                    ..ReplayPlan::default()
                },
                "events.replay.concurrency",
            ),
        ];
        for (limit, plan, setting) in tight {
            let plane = cold(&format!("replay-{limit}"), plan).await;
            let (status, answered) = post(&surface(&plane), read()).await;
            assert_eq!(status, StatusCode::OK, "{limit}: {answered}");
            assert_eq!(answered["outcome"], "indeterminate", "{limit}: {answered}");
            assert!(answered.get("decision").is_none(), "{limit}: {answered}");
            assert!(
                answered["watermark"]["sequence"].as_u64().is_some(),
                "{limit}: durable and receipted: {answered}"
            );
            let partition = &answered["evaluations"][0];
            assert_eq!(
                partition["reason"]["code"],
                json!(permguard_core::codes::pdp_native::EVALUATION_DEADLINE_EXCEEDED),
                "{limit}: {answered}"
            );
            assert!(
                partition["reason"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains(setting)),
                "{limit}: the message names the limit: {answered}"
            );
        }

        // At the boundary: two records under a bound of two replay and decide.
        let plane = cold(
            "replay-boundary",
            ReplayPlan {
                max_records: 2,
                ..ReplayPlan::default()
            },
        )
        .await;
        let (status, answered) = post(&surface(&plane), read()).await;
        assert_eq!(status, StatusCode::OK, "{answered}");
        assert_eq!(answered["decision"], true, "{answered}");
    }

    /// After the review: a history-only kind whose replay is abandoned is accepted, its record
    /// durable, rather than answered `event_application_incomplete`; nothing is decided for it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_history_only_occurrence_is_accepted_when_its_replay_is_abandoned() {
        let plane = cold(
            "replay-history-only",
            ReplayPlan {
                concurrency: 0,
                ..ReplayPlan::default()
            },
        )
        .await;
        let (status, answered) = post(
            &surface(&plane),
            submission(
                50,
                "Drupe::Action::Login",
                "response",
                "alice",
                input_of(50, "Drupe::Action::Login", "response", "alice"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answered}");
        assert_eq!(answered["outcome"], "accepted", "{answered}");
        assert!(answered.get("decision").is_none(), "{answered}");
        assert!(
            answered["watermark"]["sequence"].as_u64().is_some(),
            "durable and receipted: {answered}"
        );
    }

    /// Prewarm replays the recently used history in the background before any submission, into
    /// the warm budget; a history already warm is not replayed again; the read that follows is
    /// decided against the whole history.
    #[tokio::test(flavor = "multi_thread")]
    async fn prewarm_replays_recent_histories_before_a_submission_needs_them() {
        let plane = cold("replay-prewarm", ReplayPlan::default()).await;
        assert_eq!(plane.submitter.prewarm(0).await, 0, "off");
        assert_eq!(plane.submitter.warm().held("", 0).0, 0, "nothing warm yet");

        assert_eq!(plane.submitter.prewarm(8).await, 1, "alice's history");
        assert!(
            plane.submitter.warm().held("", 0).0 > 0,
            "the replayed engine is charged to the budget"
        );
        assert_eq!(
            plane.submitter.prewarm(8).await,
            0,
            "a warm history is not replayed again"
        );

        let (status, answered) = post(&surface(&plane), read()).await;
        assert_eq!(status, StatusCode::OK, "{answered}");
        assert_eq!(answered["decision"], true, "{answered}");
    }
}

/// TL-5c: the event's version 2, one canonical field map the partition projects (DOGWOOD-05,
/// owner decisions of 2026-10-21).
mod event_v2 {
    use super::*;

    use permguard_data_plane::temporal::submit::ReplayPlan;

    /// The one-sided fields of the pinned schema against the action schema.
    const PROJECTIONS: &str =
        r#"{"history_only": ["requestId", "sessionId"], "request_only": ["system"]}"#;

    fn manifest_v2(projections: bool) -> Manifest {
        let mut manifest = manifest();
        let partition = manifest
            .partitions
            .get_mut("governance")
            .expect("the base manifest declares governance");
        if projections {
            partition.artifacts.push(ArtifactContract {
                r#type: dogwood_artifacts::PROJECTIONS.to_owned(),
                required: false,
            });
        }
        partition.input = Some(permguard_objects::manifest::InputContract {
            r#type: permguard_languages::event::EVENT_TYPE_V2.to_owned(),
            required: true,
        });
        manifest
    }

    fn provision_v2(mirrors: &Path, projections: bool) {
        let mut artifacts = vec![
            (dogwood_artifacts::ACTION_SCHEMA, ACTION_SCHEMA),
            (dogwood_artifacts::EVENT_SCHEMA, EVENT_SCHEMA),
        ];
        if projections {
            artifacts.push((dogwood_artifacts::PROJECTIONS, PROJECTIONS));
        }
        provision_with(
            mirrors,
            &manifest_v2(projections),
            ("01a0-read", POLICY),
            &artifacts,
        );
    }

    fn plane_v2(tag: &str, projections: bool) -> Plane {
        plane_built(tag, blocking(), Metrics::none(), false, |mirrors| {
            provision_v2(mirrors, projections);
        })
    }

    /// One occurrence of the trace as version 2.
    fn v2(at: i64, action: &str, kind: &str, user: &str, fields: Value) -> Value {
        let occurred_at =
            permguard_events::index::render_epoch_seconds(at).expect("the timepoint is an instant");
        json!({
            "store": {"zone": ZONE, "ledger": LEDGER, "profile": PROFILE},
            "event": {
                "type": permguard_languages::event::EVENT_TYPE_V2,
                "data": {
                    "event_id": format!("{action}-{kind}-{at}"),
                    "kind": kind,
                    "action": action,
                    "principal": format!("Drupe::OAuthUser::\"{user}\""),
                    "resource": "Drupe::Gateway::\"gw1\"",
                    "fields": fields,
                    "occurred_at": occurred_at,
                }
            }
        })
    }

    fn trace_v2(at: i64, action: &str, kind: &str, user: &str) -> Value {
        v2(
            at,
            action,
            kind,
            user,
            json!({"input": input_of(at, action, kind, user)}),
        )
    }

    /// Upstream's trace sent as version 2 decides as it does as version 1.
    #[tokio::test]
    async fn the_trace_sent_as_version_2_decides_as_version_1_does() {
        let plane = plane_v2("v2-trace", true);
        let router = surface(&plane);
        let mut verdicts = Vec::new();
        for (at, action, kind, user) in TRACE {
            let (status, body) = post(&router, trace_v2(at, action, kind, user)).await;
            assert_eq!(status, StatusCode::OK, "@{at}: {body}");
            if body["outcome"] == "decided" {
                verdicts.push((at, body["decision"].as_bool().expect("a decision")));
            }
        }
        assert_eq!(
            verdicts,
            vec![(0, false), (100, true), (4000, false), (4100, false)]
        );
    }

    /// A partition accepts the version its manifest declares, and a field neither side declares is
    /// refused before anything is recorded.
    #[tokio::test]
    async fn each_partition_accepts_its_version_and_only_declared_fields() {
        let v2_plane = plane_v2("v2-versions", true);
        let (at, action, kind, user) = TRACE[0];
        let (status, body) = post(
            &surface(&v2_plane),
            submission(at, action, kind, user, input_of(at, action, kind, user)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            body["code"],
            permguard_core::codes::pdp_temporal::EVENT_TYPE_UNSUPPORTED
        );

        let v1_plane = plane("v2-versions-v1");
        let (status, body) = post(&surface(&v1_plane), trace_v2(at, action, kind, user)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            body["code"],
            permguard_core::codes::pdp_temporal::EVENT_TYPE_UNSUPPORTED
        );

        let (status, body) = post(
            &surface(&v2_plane),
            v2(
                at,
                action,
                kind,
                user,
                json!({"input": input_of(at, action, kind, user), "bogus": 1}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            body["code"],
            permguard_core::codes::pdp_temporal::EVENT_FIELD_UNDECLARED
        );
    }

    /// After the review: a partition declaring no input accepts version 1 only; a refused version
    /// is recorded nowhere, so the same id sent in the right version is a first submission.
    #[tokio::test]
    async fn an_undeclared_input_is_version_1_and_a_refusal_records_nothing() {
        let mut undeclared = manifest();
        undeclared
            .partitions
            .get_mut("governance")
            .expect("governance")
            .input = None;
        let plane = plane_of("v2-undeclared-input", &undeclared, blocking());
        let router = surface(&plane);
        let (at, action, kind, user) = TRACE[0];
        let (status, body) = post(&router, trace_v2(at, action, kind, user)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            body["code"],
            permguard_core::codes::pdp_temporal::EVENT_TYPE_UNSUPPORTED
        );
        let (status, body) = post(
            &router,
            submission(at, action, kind, user, input_of(at, action, kind, user)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "nothing was recorded under that id: {body}"
        );
        assert_eq!(body["watermark"]["sequence"], 1, "{body}");
    }

    /// After the review: a version 2 retry is answered as one, and an occurrence behind its
    /// history is applied in its place across a history the version 2 scan reads (BUG-0159).
    #[tokio::test]
    async fn a_version_2_retry_is_one_and_one_behind_its_history_is_applied() {
        let plane = plane_v2("v2-retry", true);
        let router = surface(&plane);
        let (at, action, kind, user) = TRACE[2];
        let (status, first) = post(&router, trace_v2(at, action, kind, user)).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let (status, again) = post(&router, trace_v2(at, action, kind, user)).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(first, again, "one occurrence, one answer");

        let (at, action, kind, user) = TRACE[0];
        let (status, behind) = post(&router, trace_v2(at, action, kind, user)).await;
        assert_eq!(status, StatusCode::OK, "applied in its place: {behind}");
    }

    /// A version 2 partition that does not declare its one-sided fields is refused at load.
    #[tokio::test]
    async fn a_version_2_partition_without_its_declarations_does_not_load() {
        let plane = plane_v2("v2-undeclared", false);
        let (at, action, kind, user) = TRACE[0];
        let (status, body) = post(&surface(&plane), trace_v2(at, action, kind, user)).await;
        assert_ne!(status, StatusCode::OK, "{body}");
        assert_eq!(body["code"], "ledger_incompatible", "{body}");
    }

    /// The migration fixture: a ledger written in version 1 and moved to a version 2 partition
    /// replays its version 1 records as written, and decides the next version 2 occurrence as the
    /// same history sent in version 2 would.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_version_1_history_is_replayed_by_the_version_2_partition_that_follows_it() {
        let plane = plane("v2-migration");
        let events = plane.events.clone();
        let mirrors = plane.mirrors.clone();
        let router = surface(&plane);
        for (at, action, kind, user) in &TRACE[..2] {
            let (status, body) = post(
                &router,
                submission(*at, action, kind, user, input_of(*at, action, kind, user)),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        drop(router);
        drop(plane);

        // The ledger moves to version 2, and the plane restarts.
        provision_v2(&mirrors, true);
        let restarted = super::replay_plan::restarted(&events, ReplayPlan::default());
        let (at, action, kind, user) = TRACE[2];
        let (status, body) = post(&surface(&restarted), trace_v2(at, action, kind, user)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["decision"], true,
            "the version 1 login is in the history: {body}"
        );
    }
}

/// The required conformance case "one Host's history cannot authorise another tenant": a login
/// recorded in one ledger is not history another ledger's policies range over (TL-5c).
mod tenant_isolation {
    use super::*;

    const OTHER_LEDGER_ID: &str = "01a3185c-5000-7000-8000-000000000b02";
    const OTHER_LEDGER: &str = "other-governance";

    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).expect("the copy's directory");
        for entry in std::fs::read_dir(from).expect("readable") {
            let entry = entry.expect("an entry");
            let target = to.join(entry.file_name());
            if entry.file_type().expect("a type").is_dir() {
                copy(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), &target).expect("copied");
            }
        }
    }

    #[tokio::test]
    async fn a_login_in_one_ledger_permits_nothing_in_another() {
        let plane = plane("tenant-isolation");
        let other = plane
            .mirrors
            .join(MIRROR_AUTHORITY)
            .join(ZONE_ID)
            .join(OTHER_LEDGER_ID);
        copy(
            &plane
                .mirrors
                .join(MIRROR_AUTHORITY)
                .join(ZONE_ID)
                .join(LEDGER_ID),
            &other,
        );
        permguard_data_plane::authz::store::record(
            &other,
            &Identity {
                tenant: permguard_core::identifier::Tenant::Application,
                task: Some(MIRROR_TASK.to_owned()),
                authority: Some(MIRROR_AUTHORITY.to_owned()),
                zone_id: ZONE_ID.to_owned(),
                zone_name: ZONE.to_owned(),
                ledger_id: OTHER_LEDGER_ID.to_owned(),
                ledger_name: OTHER_LEDGER.to_owned(),
                server: "http://127.0.0.1:6443".to_owned(),
            },
        )
        .expect("recorded");
        confirm_fences(&other, MIRROR_AUTHORITY);
        let router = surface(&plane);
        for (at, action, kind, user) in &TRACE[..2] {
            let (status, body) = post(
                &router,
                submission(*at, action, kind, user, input_of(*at, action, kind, user)),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }

        let (at, action, kind, user) = TRACE[2];
        let mut elsewhere = submission(at, action, kind, user, input_of(at, action, kind, user));
        elsewhere["store"]["ledger"] = json!(OTHER_LEDGER);
        let (status, body) = post(&router, elsewhere).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["decision"], false, "another ledger's login: {body}");

        let (status, body) = post(
            &router,
            submission(at, action, kind, user, input_of(at, action, kind, user)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["decision"], true, "its own ledger's login: {body}");
    }
}

/// The Host's consumer as a member holds it for the ledgers it was configured to import: it
/// answers for that ledger alone, as the import keyed by the configured ids does, and for any
/// other ledger it holds nothing.
struct ConfiguredImport {
    ledger: String,
    held: Arc<Imported>,
}

impl ConfiguredImport {
    fn imports(&self, ledger: &permguard_core::authz::Resource) -> bool {
        ledger.to_string() == self.ledger
    }
}

impl permguard_host::composition::StreamConsumerReads for ConfiguredImport {
    fn runs(
        &self,
        ledger: &permguard_core::authz::Resource,
    ) -> Result<Vec<permguard_host::composition::ConsumedRun>, String> {
        if self.imports(ledger) {
            self.held.runs(ledger)
        } else {
            Ok(Vec::new())
        }
    }

    fn locate(
        &self,
        producer: &[u8; 16],
        run: &[u8; 16],
    ) -> Result<Option<permguard_core::authz::Resource>, String> {
        self.held.locate(producer, run)
    }

    fn records(
        &self,
        ledger: &permguard_core::authz::Resource,
        producer: &[u8; 16],
        run: &[u8; 16],
        from: u64,
        limit: usize,
    ) -> Result<permguard_host::composition::ConsumedPage, String> {
        if self.imports(ledger) {
            self.held.records(ledger, producer, run, from, limit)
        } else {
            Ok(permguard_host::composition::ConsumedPage {
                records: Vec::new(),
                low_watermark: None,
            })
        }
    }

    fn batch(
        &self,
        ledger: &permguard_core::authz::Resource,
        producer: &[u8; 16],
        run: &[u8; 16],
        seq: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        self.held.batch(ledger, producer, run, seq)
    }

    fn import_state(
        &self,
        ledger: &permguard_core::authz::Resource,
    ) -> Result<Option<permguard_host::membership::import::State>, String> {
        if self.imports(ledger) {
            self.held.import_state(ledger)
        } else {
            Ok(None)
        }
    }

    fn retain_above(
        &self,
        floor: Arc<dyn permguard_host::composition::StreamFloor>,
    ) -> Result<(), String> {
        self.held.retain_above(floor)
    }
}

/// BUG-0129: a ledger configured the way the template shows, `dataPlane.events.pull.ledgers[]` by
/// zone id and ledger id, is accepted at start and is the ledger a shared decision reads the
/// imported history of: a login another plane recorded permits this plane's read. A ledger the
/// configuration does not name gives the same decision nothing to read, and an id written in
/// capitals, which the import would never match, is refused at start naming the entry.
#[tokio::test]
async fn a_ledger_configured_as_the_template_shows_is_the_history_a_shared_decision_reads() {
    use permguard_core::config::{
        SETTING_EVENTS_ENABLED, SETTING_EVENTS_PULL_MODE, SETTING_EXPERIMENTAL_DOGWOOD,
    };

    // The template's `pull` block, its placeholders written as the ids `permguard ledgers get`
    // shows, read by the function the server reads `dataPlane` with.
    let configured = |zone: &str, ledger: &str| {
        let file = permguard_core::ConfigFile::parse(&format!(
            "dataPlane:\n  events:\n    pull:\n      mode: shared-eventual\n      \
             max_staleness: \"10s\"\n      ledgers:\n        - zone: {zone}\n          \
             ledger: {ledger}\n"
        ))
        .expect("the file parses");
        let section = file.section("dataPlane").expect("the plane's section");
        let ledgers =
            permguard_core::planes::settings::pull_ledgers(section).expect("the ledgers read");
        permguard_core::Config::from_layers(
            permguard_core::config::BuildSettings::new(
                "0.0.0-test",
                "2022",
                "Nitro Agility S.r.l.",
            ),
            Vec::<String>::new(),
            permguard_core::config::Layers::new().with_file(vec![
                (SETTING_EVENTS_ENABLED.to_owned(), "true".to_owned()),
                (SETTING_EXPERIMENTAL_DOGWOOD.to_owned(), "true".to_owned()),
                (
                    SETTING_EVENTS_PULL_MODE.to_owned(),
                    "shared-eventual".to_owned(),
                ),
            ]),
        )
        .expect("the configuration builds")
        .with_pull_ledgers(ledgers)
    };
    let config = configured(ZONE_ID, LEDGER_ID);
    permguard_data_plane::temporal::startup_check(&config).expect("ids start");
    let subscription = &config.events_pull_ledgers()[0];
    let imported_ledger = format!(
        "plane/data/tenant/application/profile/native/zone/{}/ledger/{}",
        subscription.zone, subscription.ledger
    );
    // Capitals name no ledger the import keys: refused at start, naming the entry.
    let shouting = configured(&ZONE_ID.to_uppercase(), LEDGER_ID);
    let refused = permguard_data_plane::temporal::startup_check(&shouting)
        .expect_err("an id in capitals imports nothing");
    assert!(refused.to_string().contains("ledgers[0].zone"), "{refused}");

    // Another plane, the origin, records alice's login.
    let origin = plane("bug129-origin");
    let origin_router = surface(&origin);
    for (at, kind) in [(0, "request"), (5, "response")] {
        let (status, body) = post(
            &origin_router,
            submission(
                at,
                "Drupe::Action::Login",
                kind,
                "alice",
                json!({"user": "alice", "server": "s1"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let recorded = origin
        .streams
        .read_from(ZONE_ID, LEDGER_ID, 0, 10)
        .expect("the origin's stream reads back");
    assert_eq!(recorded.len(), 2, "{recorded:?}");
    let origin_id = [0x29; 16];

    // This plane reads alice's read, in a shared mode, over what its Host imported for `ledger`.
    let read_after_login = |tag: &'static str, ledger: String| {
        let recorded = recorded.clone();
        async move {
            let plane = plane(tag);
            let held = Arc::new(Imported::default());
            *held.extra.lock().expect("lock") = recorded
                .iter()
                .enumerate()
                .map(|(at, record)| {
                    let run = [0x30 + at as u8; 16];
                    let event_id = record["event_id"].as_str().expect("an event id").to_owned();
                    (
                        origin_id,
                        run,
                        vec![imported_record(record, origin_id, run, &event_id, None)],
                    )
                })
                .collect();
            let reads = Arc::new(ConfiguredImport { ledger, held });
            let imported = Arc::new(
                permguard_data_plane::temporal::imported::Imported::new(
                    permguard_host::composition::StreamConsumer::over(
                        reads as Arc<dyn permguard_host::composition::StreamConsumerReads>,
                    ),
                    own_id(&plane),
                    plane
                        .events
                        .parent()
                        .expect("the scratch root")
                        .join("planes"),
                )
                .expect("the floor is registered")
                .with_local(Arc::clone(&plane.streams)
                    as Arc<dyn permguard_data_plane::temporal::imported::Local>),
            );
            let submitter = Arc::try_unwrap(plane.submitter)
                .unwrap_or_else(|_| panic!("the only holder"))
                .with_shared_mode(
                    permguard_core::config::Consistency::SharedEventual,
                    std::time::Duration::from_secs(60),
                )
                .with_imported(imported);
            let plane = Plane {
                submitter: Arc::new(submitter),
                ..plane
            };
            let (status, body) = post(
                &surface(&plane),
                submission(
                    100,
                    "Drupe::Action::Read",
                    "request",
                    "alice",
                    json!({"user": "alice", "document": "doc100"}),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{tag}: {body}");
            body["decision"].as_bool()
        }
    };
    assert_eq!(
        read_after_login("bug129-configured", imported_ledger).await,
        Some(true),
        "the imported login permits the read"
    );
    assert_eq!(
        read_after_login(
            "bug129-other",
            format!("plane/data/tenant/application/profile/native/zone/{ZONE_ID}/ledger/01a3185c-5000-7000-8000-000000000b99"),
        )
        .await,
        Some(false),
        "a ledger the configuration does not name imports nothing to read"
    );
}

/// An origin a checkpoint names, with each of its runs and the sequence it is acknowledged through.
type Vouched = ([u8; 16], Vec<([u8; 16], u64)>);

/// The Host's import state after verifying a checkpoint, at `revision`, that names `origins`.
fn vouching(revision: u8, origins: &[Vouched]) -> permguard_host::membership::import::State {
    use permguard_host::membership::import::{Checkpoint, CheckpointOrigin, CheckpointRun};

    let checkpoint = Checkpoint {
        coordinator: [2; 16],
        resource: permguard_core::authz::Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Application,
            ZONE_ID,
            LEDGER_ID,
        )
        .to_string(),
        revision: [revision; 32],
        origins: origins
            .iter()
            .map(|(host_id, runs)| CheckpointOrigin {
                host_id: *host_id,
                runs: runs
                    .iter()
                    .map(|(run, acked)| CheckpointRun {
                        run: *run,
                        acked: *acked,
                        oldest_retained: 1,
                        admitted_at: None,
                        anchor: None,
                    })
                    .collect(),
                pins: Vec::new(),
            })
            .collect(),
        issued_at: 1,
        channel_binding: [4; 32],
        ring_epoch: 1,
        key_set_digest: [5; 32],
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    permguard_host::membership::import::State {
        membership_id: [6; 16],
        revision: [revision; 32],
        checkpoint: permguard_objects::cose::Sign1::sign_with(
            permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
            permguard_core::domains::protected::EVENT_IMPORT_CHECKPOINT,
            b"k",
            checkpoint.encode().expect("encodes"),
            |_| Ok(vec![0; 64]),
        )
        .expect("an envelope")
        .encode()
        .expect("encodes"),
        verified_at: now,
        gaps: Vec::new(),
    }
}

/// BUG-0137: once the coordinator's verified checkpoint stops naming an origin, suspended,
/// revoked or forked, the running plane's shared decisions stop reading its history at once: the
/// read the origin's login permitted is denied at the next submission, without a restart, its warm
/// engines rebuilt without it.
#[tokio::test]
async fn an_origin_the_checkpoint_leaves_out_leaves_the_running_planes_decisions() {
    // Another plane, the origin, records alice's login.
    let origin = plane("bug137-origin");
    let origin_router = surface(&origin);
    for (at, kind) in [(0, "request"), (5, "response")] {
        let (status, body) = post(
            &origin_router,
            submission(
                at,
                "Drupe::Action::Login",
                kind,
                "alice",
                json!({"user": "alice", "server": "s1"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let recorded = origin
        .streams
        .read_from(ZONE_ID, LEDGER_ID, 0, 10)
        .expect("the origin's stream reads back");
    let origin_id = [0x37; 16];
    let runs: Vec<([u8; 16], u64)> = (0..recorded.len())
        .map(|at| ([0x40 + at as u8; 16], 1))
        .collect();

    let plane = plane("bug137-member");
    let held = Arc::new(Imported::default());
    *held.extra.lock().expect("lock") = recorded
        .iter()
        .zip(&runs)
        .map(|(record, (run, _))| {
            let event_id = record["event_id"].as_str().expect("an event id").to_owned();
            (
                origin_id,
                *run,
                vec![imported_record(record, origin_id, *run, &event_id, None)],
            )
        })
        .collect();
    *held.state.lock().expect("lock") = Some(vouching(1, &[(origin_id, runs.clone())]));
    let imported = imported_over(&plane, &held);
    let submitter = Arc::try_unwrap(plane.submitter)
        .unwrap_or_else(|_| panic!("the only holder"))
        .with_shared_mode(
            permguard_core::config::Consistency::SharedEventual,
            std::time::Duration::from_secs(60),
        )
        .with_imported(imported);
    let plane = Plane {
        submitter: Arc::new(submitter),
        ..plane
    };
    let router = surface(&plane);
    let read = |at: i64| {
        submission(
            at,
            "Drupe::Action::Read",
            "request",
            "alice",
            json!({"user": "alice", "document": format!("doc{at}")}),
        )
    };
    let (status, vouched) = post(&router, read(100)).await;
    assert_eq!(status, StatusCode::OK, "{vouched}");
    assert_eq!(
        vouched["decision"], true,
        "the vouched origin's login permits: {vouched}"
    );

    // The coordinator suspends the origin: its next checkpoint names it no more.
    *held.state.lock().expect("lock") = Some(vouching(2, &[]));
    let (status, left_out) = post(&router, read(110)).await;
    assert_eq!(status, StatusCode::OK, "{left_out}");
    assert_eq!(
        left_out["decision"], false,
        "the running plane no longer decides on its history: {left_out}"
    );
    assert!(
        !left_out.to_string().contains(&hex_of(&origin_id)),
        "and cites none of it: {left_out}"
    );
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What the mirror at `path`'s coordinator `authority` confirmed of its fences in a round of this
/// boot just now, as a synchronization round keeps it: this test feeds the volume itself.
fn confirm_fences(path: &std::path::Path, authority: &str) {
    let root = path
        .ancestors()
        .nth(3)
        .expect("a mirror lives at <root>/<authority>/<zone>/<ledger>");
    permguard_mirror::fences::write(
        root,
        authority,
        &permguard_mirror::fences::Held {
            boot: permguard_mirror::fences::boot().to_owned(),
            confirmed_at: permguard_core::time::unix_now(),
            fences: Vec::new(),
        },
    )
    .expect("the fences are kept");
}
