// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Decisions, end to end: a real mirror on a real volume, read by the real
//! decision path, over the real HTTP surface.
//!
//! Nothing here is a stand-in. The ledger is built out of the same objects a
//! `permguard apply` pushes — blobs, trees, a manifest, a commit, a
//! checkpoint — because the thing worth testing is precisely that a PDP can
//! turn *that* into an answer. A fake snapshot would test the test.
//!
//! What is asserted is the contract a PEP depends on:
//!
//! | | |
//! | --- | --- |
//! | a permit is a permit, and cites the policy that decided it | |
//! | a deny is a `200`, never an error | |
//! | a payload with no `zone`/`ledger` is a `400` | |
//! | a ledger this plane does not mirror is a `404` | |
//! | a ledger this engine may not serve is a `503`, and is blocked afterwards | |
//! | boxcarring, and its three semantics | |
//! | both languages answer the same contract | |

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use permguard_core::identifier::{HostId, LedgerId, Uuid, ZoneId};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use permguard_core::{Disclosure, Metrics, Recorder};
use permguard_data_plane::authz::cache::Cache;
use permguard_data_plane::authz::decide::{Decider, Warmed};
use permguard_data_plane::authz::store::{Identity, Mirror};
use permguard_data_plane::authz::{block, wire};
use permguard_mirror::objects;
use permguard_mirror::store::FsStore;

/// The decision routes behind the authentication boundary every served surface has (WP-2.4):
/// nobody presents a credential here, so every request is anonymous and the permissive
/// authorization admits it. These tests are about deciding, not about who may ask.
mod http {
    pub use permguard_data_plane_server::authz::http::Surface;

    pub fn routes(surface: Surface) -> axum::Router {
        permguard_data_plane_server::authz::http::routes(surface)
            .into_router()
            .layer(permguard_transport::ActorLayer::new(std::sync::Arc::new(
                permguard_core::NoRules,
            )))
    }
}

/// A gRPC request as the boundary would hand it on: anonymous.
fn anonymous_request<T>(inner: T) -> tonic::Request<T> {
    let mut request = tonic::Request::new(inner);
    request
        .extensions_mut()
        .insert(std::sync::Arc::new(permguard_core::authz::Actor::Anonymous));
    request
}

fn anonymous_interceptor(
    mut request: tonic::Request<()>,
) -> Result<tonic::Request<()>, tonic::Status> {
    request
        .extensions_mut()
        .insert(std::sync::Arc::new(permguard_core::authz::Actor::Anonymous));
    Ok(request)
}

/// The interceptor a served surface's boundary stands in for.
type Anonymising = fn(tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status>;

/// The decision service behind its boundary.
type ServedPdp = tonic::service::interceptor::InterceptedService<
    permguard_data_plane_server::v1::policy_decision_point_server::PolicyDecisionPointServer<
        permguard_data_plane_server::authz::grpc::PdpApi,
    >,
    Anonymising,
>;

/// The decision service as a surface serves it: behind the boundary, every request anonymous.
fn served(api: permguard_data_plane_server::authz::grpc::PdpApi) -> ServedPdp {
    permguard_data_plane_server::v1::policy_decision_point_server::PolicyDecisionPointServer::with_interceptor(
        api,
        anonymous_interceptor as Anonymising,
    )
}

/// Everything allowed: these tests are about deciding, not about who may ask.
fn permissive() -> Arc<permguard_host::composition::Authorization> {
    Arc::new(permguard_host::composition::Authorization::permissive())
}
mod recorder;
use permguard_data_plane::decisions::host::Bounds;
use permguard_languages::registry;
use permguard_objects::manifest::{
    InputContract, Manifest, Partition, Profile, Requirement, Runtime,
};
use permguard_objects::object::{Blob, Commit, Kind, Tree, TreeEntry};
use permguard_objects::policy_id::{ANNOTATION_POLICY_ID, ANNOTATION_POLICY_KIND};
use permguard_objects::semver::Constraint;
use recorder::{TestRecorder, WhenFull};

/// The authority every mirror of these tests lives under (WP-7.2a): a mirror in a configured URL's
/// shape is never served since WP-7.7.
const MIRROR_AUTHORITY: HostId = HostId::from_bytes([0x11; 16]);
/// The task the mirrors of these tests were listed by: the local task.
const MIRROR_TASK: &str = "00000000-0000-0000-0000-000000000000/local";

/// One policy, as an author wrote it and the store keeps it.
struct Policy {
    id: &'static str,
    media_type: &'static str,
    source: &'static str,
}

const CEDAR_READ: Policy = Policy {
    id: "01a0-cedar-read",
    media_type: registry::MEDIA_TYPE_POLICY_CEDAR,
    source: r#"permit (principal, action == Action::"read", resource);"#,
};

/// Errors for every `audit`: no principal carries a `clearance`, so Cedar reports an evaluation
/// error for this policy whenever its scope matches. Beside `CEDAR_READ` it is the allow-plus-error
/// case of the languages model, scoped to one action so the rest of the ledger still decides.
const CEDAR_CLEARANCE: Policy = Policy {
    id: "01a0-cedar-clearance",
    media_type: registry::MEDIA_TYPE_POLICY_CEDAR,
    source: r#"permit (principal, action == Action::"audit", resource) when { principal.clearance == "top" };"#,
};

/// Permits only through the group the request's entity store carries — so having that store or
/// not is the difference between permit and deny.
const CEDAR_GROUP: Policy = Policy {
    id: "01a0-cedar-group",
    media_type: registry::MEDIA_TYPE_POLICY_CEDAR,
    source: r#"permit (principal in Group::"finance", action == Action::"read", resource);"#,
};

const CEDAR_NOT_BOB: Policy = Policy {
    id: "01a0-cedar-not-bob",
    media_type: registry::MEDIA_TYPE_POLICY_CEDAR,
    source: r#"forbid (principal == user::"bob", action, resource);"#,
};

const REGO_READ: Policy = Policy {
    id: "01a0-rego-read",
    media_type: registry::MEDIA_TYPE_POLICY_REGO,
    source: "package gateway\n\nimport rego.v1\n\ndefault allow := false\n\nallow if {\n    input.action.name == \"list\"\n}\n",
};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pg-authz-e2e-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");

    dir
}

/// The manifest of a ledger that declares these partitions, in these
/// languages, under the given engine range.
fn manifest(partitions: &[(&str, &str, bool)], engine_range: &str) -> Manifest {
    let mut runtimes = BTreeMap::new();
    let mut declared = BTreeMap::new();
    for (name, language, schema) in partitions {
        runtimes.insert(
            (*language).to_owned(),
            Runtime {
                language: Requirement {
                    name: (*language).to_owned(),
                    constraint: Constraint::parse(">=1.0.0").expect("a constraint"),
                },
                engine: Requirement {
                    name: registry::ENGINE_NAME.to_owned(),
                    constraint: Constraint::parse(engine_range).expect("a constraint"),
                },
            },
        );
        let media_types = match *language {
            "cedar" => vec![
                registry::MEDIA_TYPE_POLICY_CEDAR.to_owned(),
                registry::MEDIA_TYPE_SCHEMA_CEDAR.to_owned(),
            ],
            _ => vec![registry::MEDIA_TYPE_POLICY_REGO.to_owned()],
        };
        declared.insert(
            (*name).to_owned(),
            Partition {
                interfaces: Vec::new(),
                runtime: (*language).to_owned(),
                media_types,
                schema: *schema,
                artifacts: Vec::new(),
                history: None,
                // Every test partition accepts its runtime's own input, optionally: the tests
                // that address one need it declared, and the tests that do not are unaffected —
                // an optional input nobody sends is an empty one.
                input: Some(InputContract {
                    r#type: match *language {
                        "cedar" => permguard_languages::input::CEDAR_ENTITIES_V1,
                        _ => permguard_languages::input::REGO_DATA_V1,
                    }
                    .to_owned(),
                    required: false,
                }),
            },
        );
    }
    let mut profiles = BTreeMap::new();
    profiles.insert(
        "default".to_owned(),
        Profile {
            r#type: permguard_objects::manifest::PROFILE_PDP_NATIVE_V1.to_owned(),
            partitions: declared.keys().cloned().collect(),
        },
    );

    Manifest {
        kind: "policy".to_owned(),
        name: "e2e".to_owned(),
        description: "a ledger built by the decision tests".to_owned(),
        author: "Nitro Agility S.r.l.".to_owned(),
        license: "Apache-2.0".to_owned(),
        runtimes,
        partitions: declared,
        profiles,
    }
}

/// Writes a mirror the way a synchronization round leaves one: the objects,
/// the verified checkpoint, and the identity file that says what it is called.
fn provision(
    root: &Path,
    zone: &str,
    ledger: &str,
    manifest: &Manifest,
    contents: &[(&str, Vec<&Policy>, Option<&str>)],
) -> Mirror {
    let path = mirror_at(root, zone_id_of(zone), ledger_id_of(ledger));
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

    let mut root_entries = Vec::new();
    for (partition, policies, schema) in contents {
        let mut entries = Vec::new();
        for policy in policies {
            let digest = put_blob(policy.media_type, policy.source.as_bytes());
            let mut annotations = BTreeMap::new();
            annotations.insert(ANNOTATION_POLICY_ID.to_owned(), policy.id.to_owned());
            annotations.insert(ANNOTATION_POLICY_KIND.to_owned(), "policy".to_owned());
            entries.push(TreeEntry {
                kind: Kind::Blob,
                digest,
                name: format!("{}.policy", policy.id),
                annotations,
            });
        }
        if let Some(schema) = schema {
            let digest = put_blob(registry::MEDIA_TYPE_SCHEMA_CEDAR, schema.as_bytes());
            entries.push(TreeEntry {
                kind: Kind::Blob,
                digest,
                name: "schema.cedarschema".to_owned(),
                annotations: BTreeMap::new(),
            });
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        let tree = Tree { entries };
        let bytes = tree.encode().expect("the tree encodes");
        let digest = objects::put(&store, "objects", &bytes).expect("the tree is stored");
        root_entries.push(TreeEntry {
            kind: Kind::Tree,
            digest,
            name: (*partition).to_owned(),
            annotations: BTreeMap::new(),
        });
    }
    root_entries.sort_by(|left, right| left.name.cmp(&right.name));
    let root_tree = Tree {
        entries: root_entries,
    };
    let root_bytes = root_tree.encode().expect("the root tree encodes");
    let root_digest = objects::put(&store, "objects", &root_bytes).expect("the tree is stored");

    let commit = Commit {
        tree: root_digest,
        manifest: manifest_digest,
        predecessors: Vec::new(),
        author: "tests".to_owned(),
        author_at: 1_700_000_000,
        message: "the ledger these tests decide against".to_owned(),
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
            // The Host and ref the head statement vouched for (WP-6.6b).
            authority_host_id: Some(AUTHORITY),
            reference: Some("main".to_owned()),
            ring_epoch: None,
            key_set_digest: None,
        },
    )
    .expect("the checkpoint is written");

    let identity = Identity {
        tenant: permguard_core::identifier::Tenant::Platform,
        task: Some(MIRROR_TASK.to_owned()),
        authority: Some(MIRROR_AUTHORITY),
        zone_id: zone_id_of(zone),
        zone_name: zone.to_owned(),
        ledger_id: ledger_id_of(ledger),
        ledger_name: ledger.to_owned(),
        server: "http://127.0.0.1:6443".to_owned(),
    };
    permguard_data_plane::authz::store::record(&path, &identity).expect("the identity is recorded");
    confirm_fences(&path, MIRROR_AUTHORITY);

    Mirror { path, identity }
}

/// The Host whose head statement every provisioned ledger carries.
const AUTHORITY: HostId = HostId::from_bytes([
    0x01, 0x93, 0x70, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0xa0, 0xa0,
]);

/// Where the mirror of `zone_id`/`ledger_id` of the tenant `platform` lives under `root`, the
/// Data Plane's data in its space.
fn mirror_at(root: &Path, zone_id: ZoneId, ledger_id: LedgerId) -> std::path::PathBuf {
    permguard_mirror::layout::Mirror {
        tenant: permguard_core::identifier::Tenant::Platform,
        zone_id,
        ledger_id,
    }
    .path(root)
}

/// A zone or ledger id as the catalog mints it, a UUIDv7, derived from `name` so a test can name
/// it again: zone keys are keyed by ids of 16 bytes (WP-3.3).
fn uuid_of(name: &str) -> Uuid {
    use std::hash::{Hash as _, Hasher as _};
    let mut bytes = [0u8; 16];
    for (half, salt) in [(0usize, 0u8), (8, 1)] {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (salt, name).hash(&mut hasher);
        bytes[half..half + 8].copy_from_slice(&hasher.finish().to_be_bytes());
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// The id of the zone a test calls `name`.
fn zone_id_of(name: &str) -> ZoneId {
    ZoneId::from_uuid(uuid_of(name))
}

/// The id of the ledger a test calls `name`.
fn ledger_id_of(name: &str) -> LedgerId {
    LedgerId::from_uuid(uuid_of(name))
}

/// The zone's shared pseudonyms, as the Host's coordinator holds them (WP-3.3).
fn subjects() -> Option<Arc<permguard_host::secrets::ZoneHandle>> {
    let coordinator = permguard_host::secrets::Coordinator::of_root(
        permguard_host::secrets::Root::from_material(
            &[0x5a; 32],
            permguard_host::secrets::KeyVersion::new(1).expect("v1"),
        )
        .expect("a root"),
        HostId::from_bytes([1; 16]),
    );
    Some(Arc::new(permguard_host::secrets::ZoneHandle::coordinated(
        permguard_host::secrets::ZonePurpose::AuditPseudonym,
        coordinator,
    )))
}

fn decider(root: &Path) -> Arc<Decider> {
    Arc::new(Decider::new(
        root.to_path_buf(),
        Arc::new(Cache::new(64, 8 * 1024 * 1024)),
        Metrics::none(),
        None,
        256,
    ))
}

fn decider_with_journal(root: &Path, journal: TestRecorder) -> Arc<Decider> {
    Arc::new(
        Decider::new(
            root.to_path_buf(),
            Arc::new(Cache::new(64, 8 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        )
        .with_journal(
            Some(Arc::new(journal)),
            subjects(),
            permguard_core::decisions::IncludeSection::default(),
        ),
    )
}

fn journal_with_blocked_next_segment(tag: &str, when_full: WhenFull) -> TestRecorder {
    TestRecorder::failing(scratch(tag), when_full).expect("the recorder opens")
}

fn ask(zone: &str, ledger: &str, subject: &str, action: &str) -> wire::CheckRequest {
    serde_json::from_value(json!({
        "zone": zone,
        "ledger": ledger,
        "subject": {"type": "user", "id": subject},
        "resource": {"type": "document", "id": "budget"},
        "action": {"name": action},
    }))
    .expect("the payload parses")
}

/// A partition that declares an optional input and is asked without it decides against the
/// empty one, legally — and the answer says so, so a reader can tell "the guardrail did not
/// object" from "the guardrail was given nothing to object with". Send the input and the field
/// is gone.
#[tokio::test]
async fn an_answer_names_the_declared_inputs_the_request_left_out() {
    let root = scratch("absent-inputs").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = decider(&root);

    let answer = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("an optional input may be omitted");
    assert_eq!(
        answer.context.as_ref().expect("a context").absent_inputs,
        vec!["app".to_owned()]
    );

    let mut with_store = ask("acme", "main-ledger", "alice", "read");
    with_store.partition_inputs = serde_json::from_value(json!({
        "app": {"type": "permguard.cedar.entities.v1", "data": []}
    }))
    .expect("the inputs parse");
    let answer = decider
        .decide(&with_store, None)
        .await
        .expect("the store is legal");
    assert!(
        answer
            .context
            .as_ref()
            .expect("a context")
            .absent_inputs
            .is_empty()
    );
}

#[tokio::test]
async fn a_permit_is_a_permit_and_cites_the_policy_that_decided_it() {
    let root = scratch("permit").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ, &CEDAR_NOT_BOB], None)],
    );
    let decider = decider(&root);

    let answer = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("the ledger is served");

    assert!(answer.decision, "the policy permits reading");
    let context = answer.context.expect("a decision carries its context");
    assert_eq!(context.policies, vec![CEDAR_READ.id.to_owned()]);
    assert!(context.id.is_some(), "and its own identifier");
    assert!(
        context
            .reason_admin
            .expect("an operator reason")
            .message
            .contains(CEDAR_READ.id),
        "the reason names what decided it"
    );
}

#[tokio::test]
async fn a_forbid_denies_and_the_deny_is_an_answer() {
    let root = scratch("forbid").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ, &CEDAR_NOT_BOB], None)],
    );
    let decider = decider(&root);

    let answer = decider
        .decide(&ask("acme", "main-ledger", "bob", "read"), None)
        .await
        .expect("a deny is an answer, not a refusal");

    assert!(!answer.decision);
    let context = answer.context.expect("a context");
    assert_eq!(context.policies, vec![CEDAR_NOT_BOB.id.to_owned()]);
    assert_eq!(
        context.reason_user.expect("a caller reason").code,
        "403",
        "the safe half says only what a caller may know"
    );
}

#[tokio::test]
async fn nothing_permitted_is_a_deny_with_no_policy_to_cite() {
    let root = scratch("silence").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = decider(&root);

    let answer = decider
        .decide(&ask("acme", "main-ledger", "alice", "delete"), None)
        .await
        .expect("answered");

    assert!(!answer.decision);
    let context = answer.context.expect("a context");
    assert!(context.policies.is_empty());
    assert!(
        context
            .reason_admin
            .expect("a reason")
            .message
            .contains("no policy permits"),
        "absent means no, and the reason says so"
    );
}

#[tokio::test]
async fn two_languages_answer_one_contract() {
    let root = scratch("both").join("mirrors");
    let manifest = manifest(
        &[("app", "cedar", false), ("gateway", "rego", false)],
        ">=0.0.0",
    );
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[
            ("app", vec![&CEDAR_READ], None),
            ("gateway", vec![&REGO_READ], None),
        ],
    );
    let decider = decider(&root);

    // Cedar's partition permits `read`; Rego's permits `list`. A caller cannot
    // tell which answered — the profile is the same either way.
    assert!(
        decider
            .decide(&ask("acme", "main-ledger", "alice", "read"), None)
            .await
            .expect("answered")
            .decision
    );
    assert!(
        decider
            .decide(&ask("acme", "main-ledger", "alice", "list"), None)
            .await
            .expect("answered")
            .decision
    );
    assert!(
        !decider
            .decide(&ask("acme", "main-ledger", "alice", "delete"), None)
            .await
            .expect("answered")
            .decision
    );
}

#[tokio::test]
async fn boxcarring_resolves_by_the_semantic_the_caller_asked_for() {
    let root = scratch("boxcar").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = decider(&root);

    let batch = |semantic: &str| -> wire::CheckRequest {
        serde_json::from_value(json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "document", "id": "budget"},
            "options": {"evaluations_semantic": semantic},
            "evaluations": [
                {"action": {"name": "read"}, "request_id": "one"},
                {"action": {"name": "delete"}, "request_id": "two"},
                {"action": {"name": "read"}, "request_id": "three"}
            ]
        }))
        .expect("the payload parses")
    };

    let all = decider
        .decide(&batch("execute_all"), None)
        .await
        .expect("answered");
    let evaluations = all.evaluations.expect("a batch answers a batch");
    assert_eq!(evaluations.len(), 3, "every one is answered, in order");
    assert!(evaluations[0].decision);
    assert!(!evaluations[1].decision);
    assert!(evaluations[2].decision);
    assert!(!all.decision, "the batch as a whole is the conjunction");
    assert_eq!(evaluations[0].request_id.as_deref(), Some("one"));

    let stop_on_deny = decider
        .decide(&batch("deny_on_first_deny"), None)
        .await
        .expect("answered");
    assert!(
        !stop_on_deny.decision,
        "`&&` of a batch that reached a deny is a deny"
    );
    assert_eq!(
        stop_on_deny
            .evaluations
            .as_ref()
            .expect("evaluations")
            .len(),
        2,
        "it stops at the first deny"
    );

    let stop_on_permit = decider
        .decide(&batch("permit_on_first_permit"), None)
        .await
        .expect("answered");
    assert!(
        stop_on_permit.decision,
        "`||` of a batch that reached a permit is a permit"
    );
    assert_eq!(
        stop_on_permit
            .evaluations
            .as_ref()
            .expect("evaluations")
            .len(),
        1,
        "and at the first permit"
    );
}

/// The batch's verdict is the operator its semantic names, and `||` is not `&&`.
///
/// This is the case the test above cannot reach: its batch opens with a permit, so
/// `permit_on_first_permit` stops immediately and the conjunction of one permit is a permit by
/// accident. Open with a **deny** and the two operators disagree — which is the whole difference
/// between them, and was answered as a conjunction for both.
#[tokio::test]
async fn a_batch_that_opens_with_a_deny_resolves_by_its_own_operator() {
    let root = scratch("boxcar-or").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = decider(&root);

    // `delete` is permitted by nothing, `read` by the policy: a deny and then a permit.
    let batch = |semantic: &str| -> wire::CheckRequest {
        serde_json::from_value(json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "document", "id": "budget"},
            "options": {"evaluations_semantic": semantic},
            "evaluations": [
                {"action": {"name": "delete"}, "request_id": "first"},
                {"action": {"name": "read"}, "request_id": "second"}
            ]
        }))
        .expect("the payload parses")
    };

    let disjunction = decider
        .decide(&batch("permit_on_first_permit"), None)
        .await
        .expect("answered");
    let evaluations = disjunction
        .evaluations
        .as_ref()
        .expect("a batch answers a batch");
    assert_eq!(evaluations.len(), 2, "it runs on until a permit");
    assert!(!evaluations[0].decision && evaluations[1].decision);
    assert!(
        disjunction.decision,
        "`[deny, permit]` under `||` is a permit — this answered `deny` before"
    );

    let conjunction = decider
        .decide(&batch("deny_on_first_deny"), None)
        .await
        .expect("answered");
    assert_eq!(
        conjunction.evaluations.as_ref().expect("evaluations").len(),
        1,
        "`&&` stops on the deny it opened with"
    );
    assert!(!conjunction.decision, "and answers deny");

    let all = decider
        .decide(&batch("execute_all"), None)
        .await
        .expect("answered");
    assert_eq!(all.evaluations.as_ref().expect("evaluations").len(), 2);
    assert!(
        !all.decision,
        "`execute_all` is the conjunction, as documented"
    );
}

#[tokio::test]
async fn a_schema_is_enforced_at_load_and_a_request_outside_it_is_refused() {
    let root = scratch("schema").join("mirrors");
    let manifest = manifest(&[("app", "cedar", true)], ">=0.0.0");
    let schema = "entity user;\nentity document;\naction read appliesTo { principal: [user], resource: [document] };\n";
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ], Some(schema))],
    );
    let decider = decider(&root);

    assert!(
        decider
            .decide(&ask("acme", "main-ledger", "alice", "read"), None)
            .await
            .expect("the policies satisfy the schema")
            .decision
    );

    // An action the schema never declared cannot be represented by the engine: `E`
    // `evaluation_input_rejected`, which the profile resolves to indeterminate and the native
    // contract answers as a validation refusal — sending it again cannot help, and it is never a
    // deny a policy did not express.
    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "teleport"), None)
        .await
        .expect_err("an evaluation nothing could perform is refused, not decided");
    assert_eq!(refused.class(), permguard_core::ErrorClass::Validation);
    assert_eq!(
        refused.code(),
        permguard_core::codes::pdp_native::EVALUATION_INPUT_REJECTED
    );
    assert_eq!(refused.http_status(), 400);
    assert!(
        refused
            .internal_detail()
            .is_some_and(|detail| detail.contains("teleport")),
        "the operator's detail names what could not be evaluated: {refused}"
    );
}

/// CEDAR-05: from `production` upward a Cedar partition carries a schema. The same schema-less
/// ledger serves under `development`, is refused as `ledger_incompatible` under `production` and
/// `regulated` and leaves no block behind, so lowering the floor takes effect at once; a Cedar
/// partition that carries its schema serves under `production`.
#[tokio::test]
async fn a_schema_less_cedar_partition_serves_only_below_production() {
    use permguard_core::assurance::AssuranceProfile;

    let root = scratch("floor").join("mirrors");
    let schemaless = manifest(&[("app", "cedar", false)], ">=0.0.0");
    let mirror = provision(
        &root,
        "acme",
        "main-ledger",
        &schemaless,
        &[("app", vec![&CEDAR_READ], None)],
    );
    let under = |profile| {
        Arc::new(
            Decider::new(
                root.clone(),
                Arc::new(Cache::new(64, 8 * 1024 * 1024)),
                Metrics::none(),
                None,
                256,
            )
            .with_profile(profile),
        )
    };

    for profile in [AssuranceProfile::Production, AssuranceProfile::Regulated] {
        let refused = under(profile)
            .decide(&ask("acme", "main-ledger", "alice", "read"), None)
            .await
            .expect_err("a schema-less Cedar partition is below the floor");
        assert_eq!(refused.code(), "ledger_incompatible", "{profile}");
        assert!(
            block::read(&mirror.path).is_none(),
            "a floor refusal is never written down"
        );
    }
    assert!(
        under(AssuranceProfile::Development)
            .decide(&ask("acme", "main-ledger", "alice", "read"), None)
            .await
            .expect("development serves it")
            .decision
    );

    let typed_root = scratch("floor-typed").join("mirrors");
    let schema = "entity user;\nentity document;\naction read appliesTo { principal: [user], resource: [document] };\n";

    // A typed partition that names no interfaces relies on the inference, refused from
    // `production` (`interfaces.explicit`, WP-7.1) and served below it.
    let implicit_root = scratch("floor-implicit").join("mirrors");
    provision(
        &implicit_root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", true)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], Some(schema))],
    );
    let implicit = |profile| {
        Decider::new(
            implicit_root.clone(),
            Arc::new(Cache::new(64, 8 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        )
        .with_profile(profile)
    };
    let refused = implicit(AssuranceProfile::Production)
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("the inference is refused under production");
    assert!(
        refused.to_string().contains("interfaces.explicit"),
        "{refused:?}"
    );
    assert!(
        implicit(AssuranceProfile::Development)
            .decide(&ask("acme", "main-ledger", "alice", "read"), None)
            .await
            .expect("development infers them")
            .decision
    );

    let mut typed = manifest(&[("app", "cedar", true)], ">=0.0.0");
    // From `production` a partition names its interfaces (`interfaces.explicit`, WP-7.1).
    for partition in typed.partitions.values_mut() {
        partition.interfaces = vec![permguard_objects::manifest::PROFILE_PDP_NATIVE_V1.to_owned()];
    }
    provision(
        &typed_root,
        "acme",
        "main-ledger",
        &typed,
        &[("app", vec![&CEDAR_READ], Some(schema))],
    );
    let production = Decider::new(
        typed_root,
        Arc::new(Cache::new(64, 8 * 1024 * 1024)),
        Metrics::none(),
        None,
        256,
    )
    .with_profile(AssuranceProfile::Production);
    assert!(
        production
            .decide(&ask("acme", "main-ledger", "alice", "read"), None)
            .await
            .expect("a typed Cedar partition serves under production")
            .decision
    );
}

/// BUG-0257, the Cedar compile gate: a partition the strict validator only warns about is valid.
/// It serves under `production` and is refused under `regulated` as `ledger_incompatible`, the
/// refusal naming the warning by its stable code; no block is left behind, so the
/// profile decides it at every load.
#[tokio::test]
async fn a_cedar_partition_with_validator_warnings_serves_only_below_regulated() {
    use permguard_core::assurance::AssuranceProfile;

    const NEVER: Policy = Policy {
        id: "01a0-cedar-never",
        media_type: registry::MEDIA_TYPE_POLICY_CEDAR,
        source: r#"permit (principal, action == Action::"read", resource) when { false };"#,
    };
    let root = scratch("warnings").join("mirrors");
    let schema = "entity user;\nentity document;\naction read appliesTo { principal: [user], resource: [document] };\n";
    let mut typed = manifest(&[("app", "cedar", true)], ">=0.0.0");
    for partition in typed.partitions.values_mut() {
        partition.interfaces = vec![permguard_objects::manifest::PROFILE_PDP_NATIVE_V1.to_owned()];
    }
    let mirror = provision(
        &root,
        "acme",
        "main-ledger",
        &typed,
        &[("app", vec![&CEDAR_READ, &NEVER], Some(schema))],
    );
    let under = |profile| {
        Decider::new(
            root.clone(),
            Arc::new(Cache::new(64, 8 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        )
        .with_profile(profile)
    };

    let refused = under(AssuranceProfile::Regulated)
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("a warning is an error under regulated");
    assert_eq!(refused.code(), "ledger_incompatible");
    assert!(
        refused.to_string().contains("cedar.impossible_policy"),
        "the refusal names the warning by its code: {refused:?}"
    );
    assert!(
        block::read(&mirror.path).is_none(),
        "a floor refusal is never written down"
    );
    assert!(
        under(AssuranceProfile::Production)
            .decide(&ask("acme", "main-ledger", "alice", "read"), None)
            .await
            .expect("production serves it, warning said")
            .decision
    );
}

/// REGO-03: from `production` a Rego partition runs only in its supervised worker. With no
/// worker able to start, the partition is refused — never compiled in-process instead — and the
/// refusal is not written down against the ledger; under `development` it is served in-process.
#[cfg(unix)]
#[tokio::test]
async fn a_rego_partition_runs_isolated_from_production_or_not_at_all() {
    use permguard_core::assurance::AssuranceProfile;
    use permguard_languages::worker::{Limits, Supervisors};

    let root = scratch("isolated").join("mirrors");
    let manifest = manifest(&[("app", "rego", false)], ">=0.0.0");
    let mirror = provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&REGO_READ], None)],
    );
    let nowhere = Arc::new(Supervisors::with_executable(
        PathBuf::from("/nonexistent/permguard-worker"),
        Vec::new(),
        Limits::default(),
        1,
    ));
    let under = |profile| {
        Arc::new(
            Decider::new(
                root.clone(),
                Arc::new(Cache::new(64, 8 * 1024 * 1024)),
                Metrics::none(),
                None,
                256,
            )
            .with_profile(profile)
            .with_supervisors(Arc::clone(&nowhere)),
        )
    };

    let refused = under(AssuranceProfile::Production)
        .decide(&ask("acme", "main-ledger", "alice", "list"), None)
        .await
        .expect_err("no worker, no in-process fallback");
    assert_eq!(refused.code(), "ledger_incompatible");
    assert!(
        block::read(&mirror.path).is_none(),
        "a worker that could not start is not the ledger's fault"
    );
    assert!(
        under(AssuranceProfile::Development)
            .decide(&ask("acme", "main-ledger", "alice", "list"), None)
            .await
            .expect("development evaluates in process")
            .decision
    );
}

#[tokio::test]
async fn an_engine_outside_the_manifests_range_refuses_and_stays_refused() {
    let root = scratch("gate").join("mirrors");
    // A range no build of this engine can satisfy.
    let manifest = manifest(&[("app", "cedar", false)], ">=99.0.0");
    let mirror = provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = decider(&root);

    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("the load gate refuses");
    assert_eq!(refused.code(), "ledger_incompatible");

    // And it is written down, so the next round does not rediscover it.
    let block = block::read(&mirror.path).expect("the refusal is remembered");
    assert!(block.reason.contains("engine"), "{}", block.reason);

    // Warming the same commit is a file read, not a compile.
    assert!(matches!(decider.warm(&mirror), Warmed::Blocked(_)));
}

#[tokio::test]
async fn a_head_this_engine_cannot_serve_refuses_instead_of_answering_from_the_old_commit() {
    let root = scratch("no-fallback").join("mirrors");
    let mirror = provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = decider(&root);

    // Serving, and compiled: the old commit is in memory from here on.
    let answer = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("the ledger serves");
    assert!(answer.decision, "the policy permits at this commit");

    // The operator applies a newer commit this engine may not serve.
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=99.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );

    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("a head that cannot be served is refused");
    assert_eq!(
        refused.code(),
        "ledger_incompatible",
        "the superseded commit is still compiled in memory, and is deliberately not answered from"
    );
    assert!(matches!(decider.warm(&mirror), Warmed::Blocked(_)));
}

#[tokio::test]
async fn a_plane_that_may_not_decide_unrecorded_refuses_instead_of_answering() {
    let root = scratch("unrecordable").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    // A spool with no room at all, and a plane told to refuse rather than
    // decide unrecorded.
    let journal = TestRecorder::open(
        scratch("unrecordable-spool"),
        WhenFull::Closed,
        Bounds {
            max_bytes: 1,
            max_age_secs: 3600,
        },
    )
    .expect("the journal opens");

    let decider = decider_with_journal(&root, journal);

    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("a decision it cannot record is not answered");

    assert_eq!(refused.code(), "decision_unrecordable");
    assert!(
        refused.to_string().contains("refuse rather than decide"),
        "{refused}"
    );
}

/// Mirror identities are an internal routing key; the existing decision-log API is scoped by the
/// public names. Changing the two record fields to IDs without changing the read contract makes a
/// successfully written decision disappear from every REST, gRPC and CLI tenant query.
#[tokio::test]
async fn a_decision_addressed_by_identity_is_recorded_under_the_public_names() {
    let root = scratch("decision-public-scope").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let spool = scratch("decision-public-scope-spool");
    let journal = TestRecorder::open(
        &spool,
        WhenFull::Closed,
        Bounds {
            max_bytes: 64 * 1024 * 1024,
            max_age_secs: 3600,
        },
    )
    .expect("the journal opens");
    let decider = decider_with_journal(&root, journal);

    decider
        .decide(
            &ask(
                &uuid_of("acme").to_string(),
                &uuid_of("main-ledger").to_string(),
                "alice",
                "read",
            ),
            None,
        )
        .await
        .expect("the mirror is also addressable by identity");
    drop(decider);

    let mut decisions = Vec::new();
    for entry in std::fs::read_dir(&spool).expect("the spool can be listed") {
        let path = entry.expect("the spool entry is readable").path();
        if path.extension().and_then(std::ffi::OsStr::to_str) != Some("jsonl") {
            continue;
        }
        for line in std::fs::read_to_string(path)
            .expect("the segment can be read")
            .lines()
        {
            let record: Value = serde_json::from_str(line).expect("the record is JSON");
            if record["kind"] == json!("decision") {
                decisions.push(record);
            }
        }
    }

    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0]["store"]["zone"], json!("acme"));
    assert_eq!(decisions[0]["store"]["ledger"], json!("main-ledger"));
    // WP-3.3: the subject is the zone's shared pseudonym, the same on every replica holding the
    // zone's key, and never the identifier.
    let zone = zone_id_of("acme");
    let expected = subjects()
        .expect("a handle")
        .pseudonym(
            permguard_core::identifier::Tenant::Platform,
            &zone,
            "subject",
            "alice",
        )
        .expect("a pseudonym");
    assert_eq!(decisions[0]["subject"]["id"], json!(expected));
    assert!(expected.starts_with("v1:"), "{expected}");
}

/// WP-3.3: a decision whose subject cannot be pseudonymised under its zone's key is never
/// recorded raw: a closed journal refuses to answer it.
#[tokio::test]
async fn a_subject_without_its_zone_key_is_never_recorded_raw() {
    let root = scratch("decision-no-zone-key").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let spool = scratch("decision-no-zone-key-spool");
    let journal = TestRecorder::open(
        &spool,
        WhenFull::Closed,
        Bounds {
            max_bytes: 64 * 1024 * 1024,
            max_age_secs: 3600,
        },
    )
    .expect("the journal opens");
    let decider = Arc::new(
        Decider::new(
            root.to_path_buf(),
            Arc::new(Cache::new(64, 8 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        )
        .with_journal(
            Some(Arc::new(journal)),
            None,
            permguard_core::decisions::IncludeSection::default(),
        ),
    );
    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("unrecordable");
    assert!(refused.to_string().contains("pseudonym key"), "{refused}");
    drop(decider);
    for entry in std::fs::read_dir(&spool).expect("the spool can be listed") {
        let path = entry.expect("an entry").path();
        if path.extension().and_then(std::ffi::OsStr::to_str) == Some("jsonl") {
            let text = std::fs::read_to_string(path).expect("read");
            assert!(!text.contains("alice"), "{text}");
        }
    }
}

#[tokio::test]
async fn a_closed_journal_refuses_runtime_write_errors() {
    let root = scratch("closed-runtime-journal-error").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = decider_with_journal(
        &root,
        journal_with_blocked_next_segment("closed-runtime-journal-spool", WhenFull::Closed),
    );

    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("a decision it cannot record is not answered");

    assert_eq!(refused.code(), "decision_unrecordable");
    assert!(
        refused.to_string().contains("refuse rather than decide"),
        "{refused}"
    );
}

#[tokio::test]
async fn an_open_journal_keeps_answering_runtime_write_errors() {
    let root = scratch("open-runtime-journal-error").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = decider_with_journal(
        &root,
        journal_with_blocked_next_segment("open-runtime-journal-spool", WhenFull::Open),
    );

    let answer = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("open mode reports the journal incident and still answers");

    assert!(answer.decision, "the policy still permits reading");
}

#[tokio::test]
async fn a_ledger_this_plane_does_not_mirror_is_not_found() {
    let root = scratch("absent").join("mirrors");
    std::fs::create_dir_all(&root).expect("the root exists");
    let decider = decider(&root);

    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("nothing is mirrored");

    assert_eq!(refused.code(), "ledger_not_served");
}

/// BUG-0435: a followed ledger no round has mirrored is refused `ledger_not_mirrored`, never
/// `ledger_empty`; once a round confirmed with its coordinator that it has no history, it is
/// `ledger_empty`. Both are unavailable, never a deny.
#[tokio::test]
async fn a_ledger_with_no_history_is_unavailable_not_a_deny() {
    let root = scratch("empty").join("mirrors");
    let path = mirror_at(&root, zone_id_of("acme"), ledger_id_of("main-ledger"));
    std::fs::create_dir_all(&path).expect("the directory exists");
    permguard_data_plane::authz::store::record(
        &path,
        &Identity {
            tenant: permguard_core::identifier::Tenant::Platform,
            task: Some(MIRROR_TASK.to_owned()),
            authority: Some(MIRROR_AUTHORITY),
            zone_id: zone_id_of("acme"),
            zone_name: "acme".to_owned(),
            ledger_id: ledger_id_of("main-ledger"),
            ledger_name: "main-ledger".to_owned(),
            server: "http://127.0.0.1:6443".to_owned(),
        },
    )
    .expect("the identity is recorded");
    confirm_fences(&path, MIRROR_AUTHORITY);
    let decider = decider(&root);

    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("nothing was mirrored yet");
    assert_eq!(refused.code(), "ledger_not_mirrored");
    assert_eq!(refused.class(), permguard_core::ErrorClass::Unavailable);

    // A round's coordinator answered that the ledger has no history.
    permguard_data_plane::authz::store::touch_synced(&path, std::time::SystemTime::now());
    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("there is nothing to decide with");
    assert_eq!(refused.code(), "ledger_empty");
    assert_eq!(refused.class(), permguard_core::ErrorClass::Unavailable);
}

#[tokio::test]
async fn warming_compiles_every_partition_and_a_second_pass_compiles_nothing() {
    let root = scratch("warm").join("mirrors");
    let manifest = manifest(
        &[("app", "cedar", false), ("gateway", "rego", false)],
        ">=0.0.0",
    );
    let mirror = provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[
            ("app", vec![&CEDAR_READ], None),
            ("gateway", vec![&REGO_READ], None),
        ],
    );
    let decider = decider(&root);

    assert_eq!(decider.warm(&mirror), Warmed::Ready { compiled: 2 });
    assert_eq!(
        decider.warm(&mirror),
        Warmed::Ready { compiled: 0 },
        "the second pass finds both in memory"
    );
    let (entries, bytes) = decider.cache().holdings();
    assert_eq!(entries, 2);
    assert!(bytes > 0, "and the accounting knows what they weigh");
}

/// BUG-0431: a mirror whose checkpoint does not parse — garbage, truncated, empty — is damaged,
/// never empty: the warm says so, which is what a round reports and readiness names, and a
/// decision is refused `ledger_damaged`.
#[tokio::test]
async fn a_checkpoint_that_does_not_parse_is_damaged_not_empty() {
    let root = scratch("warm-unparseable").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    let mirror = provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ], None)],
    );
    let whole = std::fs::read(mirror.path.join("refs/main")).expect("the checkpoint");
    let decider = decider(&root);
    for (case, bytes) in [
        ("garbage", b"garbage".to_vec()),
        ("truncated", whole[..whole.len() / 2].to_vec()),
        ("empty", Vec::new()),
    ] {
        std::fs::write(mirror.path.join("refs/main"), &bytes).expect("damaged");

        assert!(
            matches!(decider.warm(&mirror), Warmed::Damaged(_)),
            "{case}: damaged, not empty"
        );
        let refused = decider
            .decide(&ask("acme", "main-ledger", "alice", "read"), None)
            .await
            .expect_err("a damaged ledger is never decided on");
        assert_eq!(refused.code(), "ledger_damaged", "{case}");
    }
}

/// WP-7.5a, IFACE-03: what a warm compiled is what the first request finds. The warm keys each
/// partition by the interfaces it promises, or its runtime's for a legacy partition promising
/// none, and a decide by its profile's interface, the legacy spelling read as the native one:
/// both sides name the same entry, so no request compiles again.
#[tokio::test]
async fn a_warmed_partition_is_what_the_first_request_finds() {
    let root = scratch("warm-then-decide").join("mirrors");
    let mut manifest = manifest(
        &[("app", "cedar", false), ("gateway", "rego", false)],
        ">=0.0.0",
    );
    // One partition promises its interface, the other is the legacy inference.
    manifest
        .partitions
        .get_mut("gateway")
        .expect("declared")
        .interfaces = vec![permguard_objects::manifest::PROFILE_PDP_NATIVE_V1.to_owned()];
    // And a profile spelled the legacy way, asking the same interface.
    manifest.profiles.insert(
        "legacy".to_owned(),
        Profile {
            r#type: permguard_objects::manifest::PROFILE_PDP_V1.to_owned(),
            partitions: vec!["app".to_owned(), "gateway".to_owned()],
        },
    );
    let mirror = provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[
            ("app", vec![&CEDAR_READ], None),
            ("gateway", vec![&REGO_READ], None),
        ],
    );
    let registry = Arc::new(permguard_std::metrics::Registry::new());
    let decider = Decider::new(
        root.clone(),
        Arc::new(Cache::new(64, 8 * 1024 * 1024)),
        Metrics::new(Arc::clone(&registry) as Arc<dyn Recorder>),
        None,
        256,
    );
    // The compilations the decision path made: a request that finds the warm's entry makes none.
    let compiled = || -> f64 {
        registry
            .snapshot()
            .into_iter()
            .filter(|sample| sample.metric.name() == "permguard_authz_compilations_total")
            .map(|sample| match sample.reading {
                permguard_core::metrics::Reading::Value(value) => value,
                permguard_core::metrics::Reading::Distribution { sum, .. } => sum,
            })
            .sum()
    };
    assert_eq!(decider.warm(&mirror), Warmed::Ready { compiled: 2 });
    let warmed = compiled();

    for profile in ["default", "legacy"] {
        let mut request = ask("acme", "main-ledger", "alice", "read");
        request.profile = Some(profile.to_owned());
        decider.decide(&request, None).await.expect("decided");
        assert_eq!(
            compiled(),
            warmed,
            "`{profile}` found what the warm compiled, and compiled nothing of its own"
        );
    }
    // Two partitions and the head the requests loaded: no partition kept twice.
    assert_eq!(decider.cache().holdings().0, 3);
}

/// The HTTP surface, over the real router.
mod surface {
    use super::*;

    fn router(root: &Path) -> axum::Router {
        http::routes(http::Surface {
            authorization: permissive(),
            decider: decider(root),
            disclosure: Disclosure::Full,
            base_url: "http://127.0.0.1:7443".to_owned(),
            describer: permguard_core::stages::Describer::detached("data-plane"),
        })
    }

    pub(crate) async fn post(
        root: &Path,
        path: &str,
        body: Value,
    ) -> (StatusCode, Value, Option<String>) {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("x-request-id", "correlate-me")
            .body(Body::from(body.to_string()))
            .expect("the request builds");
        let response = router(root)
            .oneshot(request)
            .await
            .expect("the router answers");
        let status = response.status();
        let request_id = response
            .headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned);
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("the body reads")
            .to_bytes();

        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            request_id,
        )
    }

    #[tokio::test]
    async fn a_decision_is_a_200_and_echoes_the_request_id() {
        let root = scratch("http-ok").join("mirrors");
        let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest,
            &[("app", vec![&CEDAR_READ, &CEDAR_NOT_BOB], None)],
        );

        let (status, body, request_id) = post(
            &root,
            "/access/v1/evaluation",
            json!({
                "zone": "acme", "ledger": "main-ledger",
                "subject": {"type": "user", "id": "alice"},
                "resource": {"type": "document", "id": "budget"},
                "action": {"name": "read"}
            }),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], json!(true));
        assert_eq!(request_id.as_deref(), Some("correlate-me"));

        // A deny is the same 200 with a different answer.
        let (status, body, _) = post(
            &root,
            "/access/v1/evaluation",
            json!({
                "zone": "acme", "ledger": "main-ledger",
                "subject": {"type": "user", "id": "bob"},
                "resource": {"type": "document", "id": "budget"},
                "action": {"name": "read"}
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "a deny is not an error");
        assert_eq!(body["decision"], json!(false));
    }

    #[tokio::test]
    async fn a_payload_that_names_no_store_is_a_400_naming_what_is_missing() {
        let root = scratch("http-400").join("mirrors");
        std::fs::create_dir_all(&root).expect("the root exists");

        let (status, body, _) = post(
            &root,
            "/access/v1/evaluation",
            json!({"subject": {"type": "user", "id": "alice"}}),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], json!("zone_required"));
    }

    #[tokio::test]
    async fn a_ledger_this_plane_does_not_serve_is_a_404() {
        let root = scratch("http-404").join("mirrors");
        std::fs::create_dir_all(&root).expect("the root exists");

        let (status, body, _) = post(
            &root,
            "/access/v1/evaluation",
            json!({
                "zone": "acme", "ledger": "nope",
                "subject": {"type": "user", "id": "alice"},
                "resource": {"type": "document", "id": "budget"},
                "action": {"name": "read"}
            }),
        )
        .await;

        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["code"], json!("ledger_not_served"));
    }

    /// CL CLI (`check`: `--tenant` beside `--zone`): a request names the tenant of its zone,
    /// `application` when it names none, and is decided only from that tenant's mirrors: the
    /// same names under another tenant are a ledger this plane does not serve, and a tenant that
    /// is none is refused before anything is looked up.
    #[tokio::test]
    async fn a_request_is_decided_from_the_mirrors_of_the_tenant_it_names() {
        let root = scratch("http-tenant").join("mirrors");
        let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest,
            &[("app", vec![&CEDAR_READ], None)],
        );
        let asked = |tenant: Option<&str>| {
            let mut payload = json!({
                "zone": "acme", "ledger": "main-ledger",
                "subject": {"type": "user", "id": "alice"},
                "resource": {"type": "document", "id": "budget"},
                "action": {"name": "read"}
            });
            if let Some(tenant) = tenant {
                payload["tenant"] = json!(tenant);
            }
            payload
        };

        for tenant in [None, Some("platform")] {
            let (status, body, _) = post(&root, "/access/v1/evaluation", asked(tenant)).await;
            assert_eq!(status, StatusCode::OK, "{tenant:?}");
            assert_eq!(body["decision"], json!(true));
        }
        let (status, body, _) = post(
            &root,
            "/access/v1/evaluation",
            asked(Some("2000000000000077")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["code"], json!("ledger_not_served"));
        let (status, body, _) =
            post(&root, "/access/v1/evaluation", asked(Some("Application"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], json!("invalid_argument"));
    }

    #[tokio::test]
    async fn an_unserveable_ledger_is_a_503_which_is_not_a_deny() {
        let root = scratch("http-503").join("mirrors");
        let manifest = manifest(&[("app", "cedar", false)], ">=99.0.0");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest,
            &[("app", vec![&CEDAR_READ], None)],
        );

        let (status, body, _) = post(
            &root,
            "/access/v1/evaluation",
            json!({
                "zone": "acme", "ledger": "main-ledger",
                "subject": {"type": "user", "id": "alice"},
                "resource": {"type": "document", "id": "budget"},
                "action": {"name": "read"}
            }),
        )
        .await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["code"], json!("ledger_incompatible"));
    }

    /// One helper for both discovery documents, so the two tests below differ only in the path.
    async fn fetch(root: &Path, path: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .uri(path)
            .body(Body::empty())
            .expect("the request builds");
        let response = router(root)
            .oneshot(request)
            .await
            .expect("the router answers");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("the body reads")
            .to_bytes();

        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// The interface names itself, the endpoints it advertises are the ones mounted, and the
    /// obvious aliases of its path are not served.
    ///
    /// The last clause is deliberately modest, because a test cannot enumerate every path a router
    /// does not mount. What it *can* do is check the ones a well-meaning person would add — the
    /// name without its version, the bare product name — since a second address for this document
    /// is a compatibility surface somebody then has to keep honest. That the router mounts the
    /// document only at [`CONFIGURATION_PATH`](permguard_languages::request::CONFIGURATION_PATH)
    /// is guaranteed by construction, not by this test: the route is that constant.
    #[tokio::test]
    async fn the_configuration_describes_this_interface_and_its_aliases_are_not_served() {
        let root = scratch("http-config").join("mirrors");
        std::fs::create_dir_all(&root).expect("the root exists");

        let declared = permguard_languages::request::CONFIGURATION_PATH;
        let (status, document) = fetch(&root, declared).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(document["interface"], json!("permguard.api.pdp.native.v1"));
        assert_eq!(
            document["endpoints"]["evaluation"],
            json!("http://127.0.0.1:7443/access/v1/evaluation")
        );
        assert_eq!(
            document["endpoints"]["evaluations"],
            json!("http://127.0.0.1:7443/access/v1/evaluations")
        );
        assert_eq!(document["store_scope"]["zone"], json!("required"));

        // Every capability is this interface's own. A URN borrowed from somebody else's
        // specification would be claiming their contract along with it.
        for capability in document["capabilities"]
            .as_array()
            .expect("capabilities is an array")
        {
            let urn = capability.as_str().expect("a URN is a string");
            assert!(urn.starts_with("urn:permguard:pdp:v1:"), "{urn}");
        }

        // The advertised endpoints really answer — an advertisement nobody honours is worse than
        // none, because a caller configures itself from it.
        for endpoint in ["evaluation", "evaluations"] {
            let path = document["endpoints"][endpoint]
                .as_str()
                .expect("an endpoint")
                .trim_start_matches("http://127.0.0.1:7443")
                .to_owned();
            let (status, _, _) = post(&root, &path, json!({})).await;
            assert_ne!(
                status,
                StatusCode::NOT_FOUND,
                "{endpoint} is advertised and not mounted"
            );
        }

        // The aliases a second surface would most likely take: the interface's name without its
        // version, and a bare product name. Neither is served — and the point of naming them is
        // that the generic `404` for an unknown path says nothing about *which* paths somebody
        // might have meant to add.
        let candidates = [
            declared,
            "/.well-known/permguard-pdp-configuration",
            "/.well-known/permguard-configuration",
        ];
        let mut publishing = Vec::new();
        for candidate in candidates {
            let (status, body) = fetch(&root, candidate).await;
            if status == StatusCode::OK && body["interface"] == json!("permguard.api.pdp.native.v1")
            {
                publishing.push(candidate);
            }
        }

        assert_eq!(
            publishing,
            vec![declared],
            "of these, only the declared path publishes the configuration"
        );
    }

    #[tokio::test]
    async fn a_body_that_is_not_json_is_refused_as_a_bad_request() {
        let root = scratch("http-garbage").join("mirrors");
        std::fs::create_dir_all(&root).expect("the root exists");

        let request = Request::builder()
            .method("POST")
            .uri("/access/v1/evaluation")
            .header("content-type", "application/json")
            .body(Body::from("not json"))
            .expect("the request builds");
        let response = router(&root)
            .oneshot(request)
            .await
            .expect("the router answers");

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}

/// SEC-012: no decision is made on a mirror older than its `expire_after`: past it a decision is
/// refused `ledger_expired`, never decided from the old state (`req1-iam-community.md`
/// Revocation). Every other call on the zone past the bound is WP-39's.
#[tokio::test]
async fn sec_012_no_decision_is_made_on_a_mirror_older_than_its_expire_after() {
    const EXPIRE_AFTER: std::time::Duration = std::time::Duration::from_secs(2);
    let root = scratch("expiry").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    let mirror = provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = Arc::new(
        Decider::new(
            root.to_path_buf(),
            Arc::new(Cache::new(64, 8 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        )
        .with_expiry(Some(EXPIRE_AFTER)),
    );

    // Freshly confirmed: served, with the whole bound left for one decision however slow the
    // machine.
    let confirmed = std::time::Instant::now();
    permguard_data_plane::authz::store::touch_synced(&mirror.path, std::time::SystemTime::now());
    let answer = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("a fresh mirror answers");
    assert!(answer.decision);

    // Past the bound: refused as unavailable, not decided from the old state. Asked once the
    // bound and a margin have passed since the confirmation, by construction, not after a sleep
    // raced against the decision above.
    std::thread::sleep(
        (confirmed + EXPIRE_AFTER + std::time::Duration::from_millis(100))
            .saturating_duration_since(std::time::Instant::now()),
    );
    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("an expired mirror is refused");
    assert_eq!(refused.code(), "ledger_expired");
}

/// BUG-0445: a mirror diverged from its coordinator is refused as unavailable, naming why, and
/// served again once a synchronization verifies and clears the mark.
/// BUG-0437: a mirror whose task is past the offline grace its coordinator signed is refused
/// `ledger_expired`, naming why, and served again once the task is leased again.
#[tokio::test]
async fn a_mirror_past_its_tasks_offline_grace_is_refused_until_leased_again() {
    let root = scratch("lapsed").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    let mirror = provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = Arc::new(Decider::new(
        root.to_path_buf(),
        Arc::new(Cache::new(64, 8 * 1024 * 1024)),
        Metrics::none(),
        None,
        256,
    ));
    permguard_data_plane::authz::store::touch_synced(&mirror.path, std::time::SystemTime::now());
    permguard_data_plane::authz::store::mark_lapsed(
        &mirror.path,
        "its coordinator has not leased its task `policy-mirror` since the offline grace ended",
    )
    .expect("marked");
    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("a lapsed mirror is refused");
    assert_eq!(refused.code(), "ledger_expired");
    assert!(refused.to_string().contains("offline grace"), "{refused}");

    permguard_data_plane::authz::store::clear_lapsed(&mirror.path);
    let answer = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("served again");
    assert!(answer.decision);
}

#[tokio::test]
async fn a_diverged_mirror_is_refused_until_it_verifies_again() {
    let root = scratch("diverged").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    let mirror = provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = Arc::new(Decider::new(
        root.to_path_buf(),
        Arc::new(Cache::new(64, 8 * 1024 * 1024)),
        Metrics::none(),
        None,
        256,
    ));
    permguard_data_plane::authz::store::touch_synced(&mirror.path, std::time::SystemTime::now());
    let answer = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("a verified mirror answers");
    assert!(answer.decision);

    permguard_data_plane::authz::store::mark_diverged(
        &mirror.path,
        "equivocation: the server presented a different head for counter 2",
    )
    .expect("marked");
    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("a diverged mirror is refused");
    assert_eq!(refused.code(), "ledger_diverged");
    assert!(refused.to_string().contains("equivocation"), "{refused}");

    permguard_data_plane::authz::store::clear_diverged(&mirror.path);
    let answer = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("served again");
    assert!(answer.decision);
}

#[tokio::test]
async fn sec_012_a_mirror_whose_freshness_cannot_be_dated_is_past_its_expiry() {
    // No SYNCED marker: nothing dates the mirror's confirmation. Where the deployment set a bound
    // it decides nothing on it, `ledger_expired`, never unbounded (Revocation bounds, SEC-012);
    // without a bound it answers.
    let root = scratch("expiry-unsynced").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = |expiry| {
        Arc::new(
            Decider::new(
                root.to_path_buf(),
                Arc::new(Cache::new(64, 8 * 1024 * 1024)),
                Metrics::none(),
                None,
                256,
            )
            .with_expiry(expiry),
        )
    };

    let refused = decider(Some(std::time::Duration::from_secs(86_400)))
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("undated: past the bound");
    assert_eq!(
        refused.code(),
        permguard_core::codes::pdp_native::LEDGER_EXPIRED
    );
    let answer = decider(None)
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("answered");
    assert!(answer.decision);
}

/// Two Cedar partitions with **different schemas**, each given its own entity store.
///
/// This is the case a language cannot route: both partitions are Cedar, so anything addressed to
/// "the Cedar partitions" reaches both — and a store legal for one schema is refused by the other,
/// which used to mean a profile like this could not be answered at all. `partition_inputs`
/// addresses a partition by name, which is the only identity that separates them.
#[tokio::test]
async fn two_cedar_partitions_with_different_schemas_each_read_their_own_graph() {
    const FINANCE: Policy = Policy {
        id: "01a0-finance",
        media_type: registry::MEDIA_TYPE_POLICY_CEDAR,
        source: "@alias(\"finance-readers\")\npermit(principal in Group::\"finance\", action == Action::\"read\", resource);",
    };
    const OWNERS: Policy = Policy {
        id: "01a0-owners",
        media_type: registry::MEDIA_TYPE_POLICY_CEDAR,
        source: "@alias(\"team-owners\")\npermit(principal in Team::\"payments\", action == Action::\"read\", resource);",
    };
    // One schema knows `Group`, the other knows `Team`. Neither accepts the other's entities.
    const GROUPS: &str = "entity Group;\nentity User in [Group];\nentity Document;\naction read appliesTo { principal: [User], resource: [Document] };";
    const TEAMS: &str = "entity Team;\nentity User in [Team];\nentity Document;\naction read appliesTo { principal: [User], resource: [Document] };";

    let root = scratch("two-cedar").join("mirrors");
    let manifest = manifest(
        &[("groups", "cedar", true), ("teams", "cedar", true)],
        ">=0.0.0",
    );
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[
            ("groups", vec![&FINANCE], Some(GROUPS)),
            ("teams", vec![&OWNERS], Some(TEAMS)),
        ],
    );
    let decider = decider(&root);

    let ask = |partitions: serde_json::Value| -> wire::CheckRequest {
        serde_json::from_value(json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "User", "id": "alice"},
            "resource": {"type": "Document", "id": "budget"},
            "action": {"name": "read"},
            "partition_inputs": partitions
        }))
        .expect("the payload parses")
    };
    let store = |items: serde_json::Value| json!({"type": permguard_languages::input::CEDAR_ENTITIES_V1, "data": items});

    // Each partition is handed the graph its own schema declares.
    let answer = decider
        .decide(
            &ask(json!({
                "groups": store(json!([
                    {"uid": {"type": "Group", "id": "finance"}, "attrs": {}, "parents": []},
                    {"uid": {"type": "User", "id": "alice"}, "attrs": {},
                     "parents": [{"type": "Group", "id": "finance"}]}
                ])),
                "teams": store(json!([
                    {"uid": {"type": "Team", "id": "payments"}, "attrs": {}, "parents": []},
                    {"uid": {"type": "User", "id": "alice"}, "attrs": {},
                     "parents": [{"type": "Team", "id": "payments"}]}
                ]))
            })),
            None,
        )
        .await
        .expect("the ledger is served");

    assert!(answer.decision, "both schemas were satisfied");
    let cited = answer.context.expect("a context").policies;
    assert!(
        cited.contains(&FINANCE.id.to_owned()) && cited.contains(&OWNERS.id.to_owned()),
        "both partitions decided, not one: {cited:?}"
    );

    // And the stores are genuinely separate: give `teams` the group store and its own schema
    // refuses it — before any policy runs, because a store the schema does not declare is a bad
    // request and not a decision anybody's rules have an opinion about.
    let refused = decider
        .decide(
            &ask(json!({
                "teams": store(json!([
                    {"uid": {"type": "Group", "id": "finance"}, "attrs": {}, "parents": []}
                ]))
            })),
            None,
        )
        .await
        .expect_err("a store its schema does not declare");

    assert_eq!(refused.code(), "partition_input_schema");
    assert_eq!(refused.class(), permguard_core::ErrorClass::Validation);
    assert!(
        refused
            .disclosed_message(permguard_core::Disclosure::Full)
            .contains("teams"),
        "{refused:?}"
    );
}

/// The PDP over a **real socket**: the production client, the production server, and TCP between
/// them.
///
/// # Why this exists on top of everything above
///
/// The HTTP tests drive the router in process, and the conversion tests check each side of the
/// protobuf mapping on its own. Neither can see a field that is *lost between them* — and one was.
/// `partition_inputs` inside a boxcarred evaluation was a bare proto3 map, and a map cannot tell an
/// absent field from an empty one, so an evaluation stating `{}` arrived as "unset" and inherited
/// the request's defaults. The same payload was refused over HTTP and answered over gRPC.
///
/// So this asks both transports the same two questions and requires the same two answers. Nothing
/// is faked: the client is `permguard_client::pdp::client`, the one the CLI uses, and the
/// server is `PdpApi` over the same `Decider` the HTTP surface holds.
mod grpc_socket {
    use super::*;

    use permguard_data_plane_server::authz::grpc::PdpApi;

    /// Serves a real PDP on an ephemeral port, and answers its `grpc://` URL.
    fn serve(root: &Path) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port is free");
        let address = listener.local_addr().expect("the address is known");
        listener
            .set_nonblocking(true)
            .expect("the listener goes non-blocking for tokio");

        let api = PdpApi {
            authorization: permissive(),
            decider: decider(root),
            disclosure: Disclosure::Full,
            base_url: format!("http://{address}"),
            describer: permguard_core::stages::Describer::detached("data-plane"),
        };

        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("the server runtime starts");
            runtime.block_on(async move {
                let listener =
                    tokio::net::TcpListener::from_std(listener).expect("tokio adopts it");
                let incoming = async_stream::stream! {
                    loop {
                        match listener.accept().await {
                            Ok((stream, _)) => yield Ok(stream),
                            Err(error) => yield Err(error),
                        }
                    }
                };
                let _ = tonic::transport::Server::builder()
                    .add_service(served(api))
                    .serve_with_incoming(incoming)
                    .await;
            });
        });

        format!("grpc://{address}")
    }

    /// The two payloads: one whose evaluation inherits the request's inputs, one whose evaluation
    /// states `{}` — which replaces them with nothing.
    fn payloads() -> (Value, Value) {
        let store = json!({
            "type": permguard_languages::input::CEDAR_ENTITIES_V1,
            "data": [
                {"uid": {"type": "Group", "id": "finance"}, "attrs": {}, "parents": []},
                {"uid": {"type": "user", "id": "alice"}, "attrs": {},
                 "parents": [{"type": "Group", "id": "finance"}]}
            ]
        });
        let base = json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "document", "id": "budget"},
            "action": {"name": "read"},
            "partition_inputs": {"cedar": store}
        });

        let mut inherits = base.clone();
        inherits["evaluations"] = json!([{"request_id": "one"}]);

        let mut states_none = base;
        states_none["evaluations"] = json!([{"request_id": "one", "partition_inputs": {}}]);

        (inherits, states_none)
    }

    /// The two bindings describe the same interface, or "same contract, two transports" is a
    /// claim nobody checks.
    ///
    /// A caller configures itself from whichever document it can reach. If the gRPC one named a
    /// capability the HTTP one did not — or a different endpoint, or a different interface — a
    /// deployment would behave differently depending on how its PEP happened to connect.
    #[test]
    fn both_transports_publish_the_same_configuration() {
        let root = scratch("grpc-config").join("mirrors");
        std::fs::create_dir_all(&root).expect("the root exists");

        let url = serve(&root);
        let over_grpc = permguard_client::pdp::client(
            &url,
            &permguard_client::TlsOptions::default(),
            Box::new(permguard_peer_client::narrate::Silent),
        )
        .expect("the endpoint parses")
        .configuration()
        .expect("the plane answers");

        // The HTTP document the same plane would serve, built by the one function both call.
        let base = over_grpc["pdp"].as_str().expect("a pdp identifier");
        let over_http: Value = serde_json::from_str(
            &permguard_data_plane::authz::configuration::document(
                base,
                permguard_core::stages::Describer::detached("data-plane")
                    .header(permguard_core::domains::interface::PDP_NATIVE_V1)
                    .expect("served"),
                256,
                None,
            )
            .expect("the configuration serializes"),
        )
        .expect("it is JSON");

        assert_eq!(
            over_grpc, over_http,
            "the same interface, described the same way, whichever transport asked"
        );
        assert_eq!(over_grpc["interface"], json!("permguard.api.pdp.native.v1"));
    }

    #[test]
    fn an_evaluation_stating_no_inputs_is_answered_the_same_over_both_transports() {
        let root = scratch("grpc-socket").join("mirrors");
        // One Cedar partition whose policy only permits through the group the store carries, so
        // *having* the store or not is the difference between permit and deny — which is exactly
        // what the lost field decided.
        let manifest = manifest(&[("cedar", "cedar", false)], ">=0.0.0");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest,
            &[("cedar", vec![&CEDAR_GROUP], None)],
        );

        let url = serve(&root);
        let client = permguard_client::pdp::client(
            &url,
            &permguard_client::TlsOptions::default(),
            Box::new(permguard_peer_client::narrate::Silent),
        )
        .expect("the endpoint parses");

        let (inherits, states_none) = payloads();

        // Over the socket.
        let over_grpc_inherits = client.evaluate(&inherits).expect("the plane answers");
        let over_grpc_states_none = client.evaluate(&states_none).expect("the plane answers");

        // And the same two, in process, over HTTP.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let over_http = |body: Value| {
            let root = root.clone();
            runtime.block_on(async move {
                let (_, answer, _) =
                    crate::surface::post(&root, "/access/v1/evaluation", body).await;

                answer
            })
        };
        let over_http_inherits = over_http(inherits);
        let over_http_states_none = over_http(states_none);

        // Inheriting, the store is there and the group permits.
        assert_eq!(
            over_grpc_inherits["decision"],
            json!(true),
            "gRPC: what an evaluation does not state, it inherits"
        );
        assert_eq!(
            over_http_inherits["decision"], over_grpc_inherits["decision"],
            "and both transports say so"
        );

        // Stating `{}`, the store is gone: `alice` is in no group, and nothing permits.
        assert_eq!(
            over_grpc_states_none["decision"],
            json!(false),
            "gRPC: `{{}}` replaces the defaults whole — a bare map read it as `unset` and \
             inherited them, which is the bug this test exists for"
        );
        assert_eq!(
            over_http_states_none["decision"], over_grpc_states_none["decision"],
            "and both transports say so"
        );
    }

    /// WP-6.6a: the evidence object crosses gRPC as the REST answer writes it, and a nonce is
    /// refused over both while nothing signs.
    #[test]
    fn the_evidence_and_the_nonce_refusal_are_the_same_over_both_transports() {
        let root = scratch("grpc-evidence").join("mirrors");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest(&[("app", "cedar", false)], ">=0.0.0"),
            &[("app", vec![&CEDAR_READ], None)],
        );
        let url = serve(&root);
        let client = permguard_client::pdp::client(
            &url,
            &permguard_client::TlsOptions::default(),
            Box::new(permguard_peer_client::narrate::Silent),
        )
        .expect("the endpoint parses");
        let body = json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "document", "id": "budget"},
            "action": {"name": "read"},
        });
        let over_grpc = client.evaluate(&body).expect("the plane answers");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let over_http = |body: Value| {
            let root = root.clone();
            runtime.block_on(async move {
                crate::surface::post(&root, "/access/v1/evaluation", body).await
            })
        };
        let (_, http_answer, _) = over_http(body.clone());
        assert_eq!(
            over_grpc["context"]["evidence"],
            json!({"mode": "disabled", "status": "disabled", "record_id": null, "position": null})
        );
        assert_eq!(
            over_grpc["context"]["evidence"], http_answer["context"]["evidence"],
            "one object, whichever transport"
        );

        let mut signed = body;
        signed["request_nonce"] = json!("AAECAwQFBgcICQoLDA0ODw");
        let refused = client.evaluate(&signed).expect_err("nothing signs");
        assert_eq!(
            (refused.class.as_str(), refused.reason.as_str()),
            ("unavailable", "response_signing_unavailable"),
            "{refused}"
        );
        let (status, http_refused, _) = over_http(signed);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(http_refused["code"], "response_signing_unavailable");
    }
}

/// Sixteen requests arriving on a cold ledger compile it once, not sixteen times.
///
/// # What this is actually about
///
/// Compiling is idempotent and expensive, so without a gate every request that arrives while the
/// first is compiling repeats the same work and throws it away. Two requests is merely wasteful; a
/// fleet's worth at a restart, at a commit change, or the moment an entry is evicted is a stampede
/// — all of them parsing the same policies at once, on the same machine, while the cache they
/// would each have hit sits empty until the first one finishes.
///
/// The compile counter is what makes it visible: it counts compilations, so N concurrent requests
/// on one cold partition must leave it at one.
#[tokio::test]
async fn concurrent_requests_on_a_cold_ledger_compile_it_once() {
    let root = scratch("stampede").join("mirrors");
    let registry = Arc::new(permguard_std::metrics::Registry::new());
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = Arc::new(Decider::new(
        root.clone(),
        Arc::new(Cache::new(64, 8 * 1024 * 1024)),
        Metrics::new(Arc::clone(&registry) as Arc<dyn Recorder>),
        None,
        256,
    ));

    // Sixteen at once, all cold, all for the same partition of the same commit.
    let mut asked = Vec::new();
    for _ in 0..16 {
        let decider = Arc::clone(&decider);
        asked.push(tokio::spawn(async move {
            decider
                .decide(&ask("acme", "main-ledger", "alice", "read"), None)
                .await
        }));
    }
    for held in asked {
        let answered = held.await.expect("the task finishes").expect("it decides");
        assert!(answered.decision, "every one of them is answered");
    }

    let compiled: f64 = registry
        .snapshot()
        .into_iter()
        .filter(|sample| sample.metric.name() == "permguard_authz_compilations_total")
        .map(|sample| match sample.reading {
            permguard_core::metrics::Reading::Value(value) => value,
            permguard_core::metrics::Reading::Distribution { sum, .. } => sum,
        })
        .sum();
    assert_eq!(
        compiled, 1.0,
        "sixteen concurrent requests on one cold partition compiled it {compiled} times"
    );
    let (entries, _) = decider.cache().holdings();
    assert_eq!(
        entries, 2,
        "and sixteen requests left one head and one partition behind, not sixteen of each"
    );
}

/// A decision whose budget the load already spent refuses rather than evaluating past it.
///
/// The budget bounds the *work*, and loading holds a blocking thread exactly as evaluating does.
/// Measured from after the load, a budget could be spent in full on top of a slow one and outlive
/// the response it was meant to fit inside — so it is measured from the start of the decision, and
/// a decision that reaches evaluation with nothing left refuses there: every partition is `E`
/// with `evaluation_deadline_exceeded`, the result is indeterminate, and the request is answered
/// with the typed refusal — fail-closed, and never a deny.
#[tokio::test]
async fn a_decision_whose_budget_the_load_already_spent_refuses() {
    let root = scratch("budget").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    // A budget of one nanosecond: whatever reading and compiling the mirror costs, it costs more
    // than that, so evaluation begins past the deadline.
    let decider = Decider::new(
        root.clone(),
        Arc::new(Cache::new(64, 8 * 1024 * 1024)),
        Metrics::none(),
        None,
        256,
    )
    .with_budget(Some(std::time::Duration::from_nanos(1)));

    let refused = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("a spent budget is an indeterminate result, not a decision");

    assert_eq!(
        refused.code(),
        permguard_core::codes::pdp_native::EVALUATION_INDETERMINATE,
        "fail-closed, and typed: {refused}"
    );
    let detail = refused.internal_detail().unwrap_or_default();
    assert!(
        detail.contains(permguard_core::codes::pdp_native::EVALUATION_DEADLINE_EXCEEDED)
            && detail.contains("time"),
        "and it says why, rather than denying mutely: {detail}"
    );
}

/// The PDP answers the same over REST and gRPC: every payload below is sent through the production
/// client once per transport, against one plane served on both, and must get the same canonical
/// answer or the same `{class, code}`.
mod parity {
    use super::*;

    use permguard_conformance::parity::{
        Outcome, assert_parity, expected_statuses, outcome, serve,
    };
    use permguard_data_plane_server::authz::grpc::PdpApi;
    use permguard_data_plane_server::v1::policy_decision_point_server::PolicyDecisionPoint as _;

    fn pdp(url: &str) -> Box<dyn permguard_client::pdp::Pdp> {
        permguard_client::pdp::client(
            url,
            &permguard_client::TlsOptions::default(),
            Box::new(permguard_peer_client::narrate::Silent),
        )
        .expect("the endpoint parses")
    }

    fn ask(subject: &str, action: &str) -> Value {
        json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": subject},
            "resource": {"type": "document", "id": "budget"},
            "action": {"name": action}
        })
    }

    #[test]
    fn test_every_payload_gets_the_same_answer_or_refusal_over_rest_and_grpc() {
        let root = scratch("parity").join("mirrors");
        let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest,
            &[("app", vec![&CEDAR_READ, &CEDAR_NOT_BOB], None)],
        );
        let decider = decider(&root);
        let base_url = "http://127.0.0.1:7443".to_owned();
        let served = serve(
            http::routes(http::Surface {
                authorization: permissive(),
                decider: decider.clone(),
                disclosure: Disclosure::Full,
                base_url: base_url.clone(),
                describer: permguard_core::stages::Describer::detached("data-plane"),
            }),
            tonic::service::Routes::new(served(PdpApi {
                authorization: permissive(),
                decider,
                disclosure: Disclosure::Full,
                base_url,
                describer: permguard_core::stages::Describer::detached("data-plane"),
            })),
        );
        let over_http = pdp(&served.http);
        let over_grpc = pdp(&served.grpc);

        let mut unknown_ledger = ask("alice", "read");
        unknown_ledger["ledger"] = json!("other-ledger");
        let mut boxcarred = ask("alice", "read");
        boxcarred["evaluations"] = json!([
            {"request_id": "one"},
            {"request_id": "two", "subject": {"type": "user", "id": "bob"}}
        ]);
        let mut subject_without_id = ask("alice", "read");
        subject_without_id["subject"] = json!({"type": "user"});
        let cases = [
            ("a permit", ask("alice", "read")),
            ("a deny", ask("bob", "read")),
            ("a boxcar of a permit and a deny", boxcarred),
            (
                "no store named",
                json!({"subject": {"type": "user", "id": "alice"}}),
            ),
            ("a ledger this plane does not serve", unknown_ledger),
            ("a subject without an id", subject_without_id),
        ];

        let mut refusals = 0;
        for (case, payload) in cases {
            let http = outcome(over_http.evaluate(&payload));
            let grpc = outcome(over_grpc.evaluate(&payload));
            if matches!(http, Outcome::Refused { .. }) {
                refusals += 1;
            }
            // The decision id is minted per call: two calls cannot share it.
            assert_parity(case, http.masked(&["id"]), grpc.masked(&["id"]));
        }
        assert!(refusals >= 3, "the refusals are exercised ({refusals})");
    }

    /// WP-7.5b, IFACE-06: the adversarial payloads get the same answer or the same refusal over
    /// REST and gRPC through the production client — numeric edges at and past ±2^53 (an integer
    /// and a double), a whole number written as a decimal, an unknown member, a retired member
    /// (the downgrade to a request shape this interface no longer reads), and a duplicated
    /// member, which a JSON object can spell and a client value cannot (REST refuses it below).
    #[test]
    fn test_adversarial_payloads_get_the_same_answer_or_refusal_over_rest_and_grpc() {
        let root = scratch("parity-adversarial").join("mirrors");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest(&[("app", "cedar", false)], ">=0.0.0"),
            &[("app", vec![&CEDAR_READ, &CEDAR_NOT_BOB], None)],
        );
        let decider = decider(&root);
        let base_url = "http://127.0.0.1:7443".to_owned();
        let served = serve(
            http::routes(http::Surface {
                authorization: permissive(),
                decider: decider.clone(),
                disclosure: Disclosure::Full,
                base_url: base_url.clone(),
                describer: permguard_core::stages::Describer::detached("data-plane"),
            }),
            tonic::service::Routes::new(served(PdpApi {
                authorization: permissive(),
                decider,
                disclosure: Disclosure::Full,
                base_url,
                describer: permguard_core::stages::Describer::detached("data-plane"),
            })),
        );
        let over_http = pdp(&served.http);
        let over_grpc = pdp(&served.grpc);
        let with_context = |context: Value| {
            let mut payload = ask("alice", "read");
            payload["context"] = context;
            payload
        };
        let exact = i64::try_from(permguard_languages::request::EXACT_INTEGER).expect("2^53");
        let mut unknown = ask("alice", "read");
        unknown["colour"] = json!("red");
        let mut retired = ask("alice", "read");
        retired["entities"] = json!([]);

        let unrepresentable = Outcome::Refused {
            class: "validation".to_owned(),
            code: permguard_core::codes::notp::VALUE_UNREPRESENTABLE.to_owned(),
        };
        let cases = [
            (
                "an integer at 2^53",
                with_context(json!({"n": exact})),
                None,
            ),
            (
                "an integer at -2^53",
                with_context(json!({"n": -exact})),
                None,
            ),
            (
                "an integer past 2^53",
                with_context(json!({"n": exact + 1})),
                Some(unrepresentable.clone()),
            ),
            (
                "an integer past -2^53, nested",
                with_context(json!({"deep": [{"n": -exact - 1}]})),
                Some(unrepresentable.clone()),
            ),
            (
                "a double past 2^53",
                with_context(json!({"n": 1e300})),
                Some(unrepresentable),
            ),
            (
                "a whole number written as a decimal",
                with_context(json!({"n": 42.0})),
                None,
            ),
            (
                "an unknown member",
                unknown,
                Some(Outcome::Refused {
                    class: "validation".to_owned(),
                    code: permguard_core::codes::notp::PAYLOAD_MALFORMED.to_owned(),
                }),
            ),
            (
                "a retired member",
                retired,
                Some(Outcome::Refused {
                    class: "validation".to_owned(),
                    code: permguard_core::codes::pdp_native::FIELD_REMOVED.to_owned(),
                }),
            ),
        ];
        for (case, payload, expected) in cases {
            let http = outcome(over_http.evaluate(&payload)).masked(&["id"]);
            let grpc = outcome(over_grpc.evaluate(&payload)).masked(&["id"]);
            match expected {
                Some(refused) => assert_eq!(http, refused, "`{case}` over REST"),
                None => assert!(
                    matches!(&http, Outcome::Answered(answer) if answer["decision"] == json!(true)),
                    "`{case}` is answered: {http:?}"
                ),
            }
            assert_parity(case, http, grpc);
        }

        // A duplicated member has no single meaning: REST refuses it at every depth before any
        // policy runs. A gRPC `Struct` is a map whose decoder keeps the last entry, the parity the
        // published `grpc.transport_parity_partial` names.
        let raw = reqwest_free_post(
            &served.http,
            r#"{"zone": "acme", "ledger": "main-ledger",
                "subject": {"type": "user", "id": "alice"},
                "resource": {"type": "document", "id": "budget"},
                "action": {"name": "read"},
                "context": {"n": 1, "n": 2}}"#,
        );
        assert_eq!(raw.0, 400, "{}", raw.1);
        let refused: Value = serde_json::from_str(&raw.1).expect("a refusal body");
        assert_eq!(
            refused["code"],
            json!(permguard_core::codes::notp::PAYLOAD_MALFORMED)
        );

        // BUG-0181: whole is a property of the literal. A fraction whose nearest double is whole
        // would reach the policy as that integer, so REST refuses it on the bytes, at any depth;
        // a whole number in any spelling, and a fraction a double keeps fractional, are not this.
        // A client value is already the double, so the production client cannot send these: the
        // CLI refuses them on its file before either transport (`cli.rs`).
        let with_number = |number: &str| {
            format!(
                r#"{{"zone": "acme", "ledger": "main-ledger",
                    "subject": {{"type": "user", "id": "alice"}},
                    "resource": {{"type": "document", "id": "budget"}},
                    "action": {{"name": "read"}},
                    "context": {{"deep": [{{"n": {number}}}]}}}}"#
            )
        };
        for literal in [
            "4.9999999999999999",
            "4.99999999999999999999",
            "5.0000000000000001",
            "-4.9999999999999999",
            "1e-400",
        ] {
            let (status, body) = reqwest_free_post(&served.http, &with_number(literal));
            assert_eq!(status, 400, "{literal}: {body}");
            let refused: Value = serde_json::from_str(&body).expect("a refusal body");
            assert_eq!(
                refused["code"],
                json!(permguard_core::codes::notp::VALUE_UNREPRESENTABLE),
                "{literal}"
            );
            assert!(
                refused["message"]
                    .as_str()
                    .is_some_and(|message| message.contains(literal)),
                "the refusal names the literal: {body}"
            );
        }
        for literal in ["5", "5.0", "5e0", "50e-1"] {
            let (status, body) = reqwest_free_post(&served.http, &with_number(literal));
            assert_eq!(status, 200, "{literal} is answered: {body}");
        }
        // A fraction a double keeps fractional reaches the engine as the fraction it is, and
        // Cedar, which has no fractions, refuses it there: never as an integer.
        for literal in ["4.5", "4.999999999999999"] {
            let (status, body) = reqwest_free_post(&served.http, &with_number(literal));
            assert_eq!(status, 400, "{literal}: {body}");
            let refused: Value = serde_json::from_str(&body).expect("a refusal body");
            assert_eq!(
                refused["code"],
                json!("evaluation_input_rejected"),
                "{literal}"
            );
        }
    }

    /// One raw POST to the evaluation path over a plain socket: the client cannot send a JSON
    /// object with a duplicated member, so the bytes are written here.
    fn reqwest_free_post(base: &str, body: &str) -> (u16, String) {
        use std::io::{Read as _, Write as _};

        let address = base.trim_start_matches("http://");
        let mut stream = std::net::TcpStream::connect(address).expect("the plane listens");
        write!(
            stream,
            "POST {} HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            permguard_languages::request::EVALUATION_PATH,
            body.len()
        )
        .expect("the request is written");
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .expect("the response is read");
        let status = response
            .split_whitespace()
            .nth(1)
            .and_then(|status| status.parse().ok())
            .expect("a status line");
        let body = response
            .split_once("\r\n\r\n")
            .map(|(_, body)| body.to_owned())
            .unwrap_or_default();
        (status, body)
    }

    /// Below the client: each transport's raw status is the one its `{class, code}` maps to.
    #[tokio::test]
    async fn test_every_refusal_answers_the_status_its_class_maps_to_on_both_transports() {
        let root = scratch("parity-raw").join("mirrors");
        std::fs::create_dir_all(&root).expect("the root exists");

        let mut unknown_ledger = ask("alice", "read");
        unknown_ledger["ledger"] = json!("other-ledger");
        for (case, payload) in [
            (
                "no store named over HTTP",
                json!({"subject": {"type": "user", "id": "alice"}}),
            ),
            ("an unserved ledger over HTTP", unknown_ledger),
        ] {
            let (status, body, _) =
                crate::surface::post(&root, "/access/v1/evaluation", payload).await;
            let (class, code) = (
                body["class"].as_str().unwrap_or_default(),
                body["code"].as_str().unwrap_or_default(),
            );
            assert_eq!(
                status.as_u16(),
                expected_statuses(class, code).0,
                "`{case}`: `{class}/{code}`"
            );
        }

        let api = PdpApi {
            authorization: permissive(),
            decider: decider(&root),
            disclosure: Disclosure::Full,
            base_url: "http://127.0.0.1:7443".to_owned(),
            describer: permguard_core::stages::Describer::detached("data-plane"),
        };
        for (case, request) in [
            (
                "no store named over gRPC",
                permguard_data_plane_server::v1::EvaluateRequest::default(),
            ),
            (
                "an unserved ledger over gRPC",
                permguard_data_plane_server::v1::EvaluateRequest {
                    zone: "acme".to_owned(),
                    ledger: "other-ledger".to_owned(),
                    ..Default::default()
                },
            ),
        ] {
            let refused = api
                .evaluate(anonymous_request(request))
                .await
                .expect_err("the case is a refusal");
            let metadata = |key: &str| {
                refused
                    .metadata()
                    .get(key)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_owned()
            };
            let (class, code) = (
                metadata(permguard_core::GRPC_ERROR_CLASS),
                metadata(permguard_core::GRPC_ERROR_CODE),
            );
            assert_eq!(
                refused.code() as i32,
                expected_statuses(&class, &code).1,
                "`{case}`: `{class}/{code}`"
            );
        }
    }
}

/// H-13: identifiers a client chooses — tenant names, ledger names, request ids, principals —
/// never become a metric label and never reach a log line, on an answer or on a refusal.
mod adversarial_ids {
    use super::*;

    use std::sync::Mutex;

    const ZONE: &str = "zone-spy-7f3a91";
    const LEDGER: &str = "ledger-spy-91c2e0";
    const REQUEST: &str = "request-spy-55aa13";
    const SUBJECT: &str = "principal-spy-3b8d42";
    /// The id the transport drew for the request, which the log may carry.
    const DRAWN: &str = "5e1f0c9a7b3d2e48";
    const UNKNOWN_ZONE: &str = "zone-spy-unknown-0d1e";
    const UNKNOWN_LEDGER: &str = "ledger-spy-unknown-a4c7";
    const PARTITION: &str = "partition-spy-c0ffee";
    const PROFILE: &str = "profile-spy-unknown-6e2b";
    const SPIES: [&str; 8] = [
        ZONE,
        LEDGER,
        REQUEST,
        SUBJECT,
        UNKNOWN_ZONE,
        UNKNOWN_LEDGER,
        PARTITION,
        PROFILE,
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

    #[tokio::test(flavor = "current_thread")]
    async fn test_adversarial_ids_never_become_labels_or_log_lines() {
        let root = scratch("adversarial-ids").join("mirrors");
        let manifest = manifest(&[(PARTITION, "cedar", false)], ">=0.0.0");
        let mirror = provision(
            &root,
            "acme",
            "main",
            &manifest,
            &[(PARTITION, vec![&CEDAR_READ, &CEDAR_CLEARANCE], None)],
        );
        // The names a client addresses the ledger by are the spies; the ids stay unrelated.
        permguard_data_plane::authz::store::record(
            &mirror.path,
            &Identity {
                tenant: permguard_core::identifier::Tenant::Platform,
                task: Some(MIRROR_TASK.to_owned()),
                authority: Some(MIRROR_AUTHORITY),
                zone_id: zone_id_of("acme"),
                zone_name: ZONE.to_owned(),
                ledger_id: ledger_id_of("main"),
                ledger_name: LEDGER.to_owned(),
                server: "http://127.0.0.1:6443".to_owned(),
            },
        )
        .expect("the identity is recorded");
        confirm_fences(&mirror.path, MIRROR_AUTHORITY);

        let registry = Arc::new(permguard_std::metrics::Registry::new());
        // With a journal, so the line that leads from a log to the audit record is exercised too.
        let spool = scratch("adversarial-ids-spool");
        let journal = TestRecorder::open(
            &spool,
            WhenFull::Open,
            Bounds {
                max_bytes: 64 * 1024 * 1024,
                max_age_secs: 3600,
            },
        )
        .expect("the journal opens");
        let decider = Arc::new(
            Decider::new(
                root.clone(),
                Arc::new(Cache::new(64, 8 * 1024 * 1024)),
                Metrics::new(Arc::clone(&registry) as Arc<dyn Recorder>),
                None,
                256,
            )
            .with_journal(
                Some(Arc::new(journal)),
                subjects(),
                permguard_core::decisions::IncludeSection::default(),
            ),
        );
        let logs = Captured::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        // Global, because the decider runs part of its work on blocking threads a thread-local
        // subscriber would not see. No other test of this binary installs one.
        tracing::subscriber::set_global_default(subscriber).expect("one subscriber per process");

        let mut permitted = ask(ZONE, LEDGER, SUBJECT, "read");
        permitted.request_id = Some(REQUEST.to_owned());
        // The span the transport opens around every request, with the id it drew.
        let answer = {
            use tracing::Instrument as _;

            decider
                .decide(&permitted, None)
                .instrument(tracing::info_span!("request", request.id = DRAWN))
                .await
                .expect("an answer")
        };
        assert!(answer.decision, "the spy ledger answers like any other");
        for (zone, ledger) in [(ZONE, UNKNOWN_LEDGER), (UNKNOWN_ZONE, LEDGER)] {
            let mut refused = ask(zone, ledger, SUBJECT, "read");
            refused.request_id = Some(REQUEST.to_owned());
            assert!(
                decider.decide(&refused, None).await.is_err(),
                "{zone}/{ledger} is refused"
            );
        }
        // A profile the ledger does not declare: the refusal repeats it to the caller, and only
        // to the caller.
        let mut unknown_profile = ask(ZONE, LEDGER, SUBJECT, "read");
        unknown_profile.request_id = Some(REQUEST.to_owned());
        unknown_profile.profile = Some(PROFILE.to_owned());
        assert!(
            decider.decide(&unknown_profile, None).await.is_err(),
            "an undeclared profile is refused"
        );
        // An evaluation that fails: Cedar's own error names the spy subject, and the log names
        // the failure by its code alone.
        let mut failing = ask(ZONE, LEDGER, SUBJECT, "audit");
        failing.request_id = Some(REQUEST.to_owned());
        assert!(
            decider.decide(&failing, None).await.is_err(),
            "an indeterminate evaluation is refused"
        );

        let series = registry.snapshot();
        assert!(!series.is_empty(), "the decisions were measured");
        // Every value the decider recorded was inside its label's vocabulary: an incomplete
        // vocabulary would otherwise hide here as `other`.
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
        assert!(!logged.is_empty(), "the decisions were logged");
        assert!(
            logged
                .lines()
                .any(|line| line.contains("authz.evaluation_failed")
                    && line.contains(permguard_core::codes::pdp_native::EVALUATION_FAILED)
                    && line.contains("indeterminate")),
            "the failure is logged by its code:\n{logged}"
        );
        assert!(
            !logged.contains("clearance"),
            "the engine's own text never reaches a log line:\n{logged}"
        );
        for spy in SPIES {
            assert!(
                !logged.contains(spy),
                "`{spy}` reached a log line:\n{logged}"
            );
        }

        // Correlation survives: one log line carries the request's drawn id and the id of the
        // audit record the decision became, and that record is in the journal.
        drop(decider);
        let recorded: Vec<String> = std::fs::read_dir(&spool)
            .expect("the spool can be listed")
            .map(|entry| entry.expect("a spool entry").path())
            .filter(|path| path.extension().and_then(std::ffi::OsStr::to_str) == Some("jsonl"))
            .flat_map(|path| {
                std::fs::read_to_string(path)
                    .expect("the segment can be read")
                    .lines()
                    .map(|line| serde_json::from_str::<Value>(line).expect("the record is JSON"))
                    .collect::<Vec<_>>()
            })
            .filter(|record| record["kind"] == json!("decision"))
            .filter(|record| record["outcome"] == json!("permit"))
            .filter_map(|record| record["id"].as_str().map(ToOwned::to_owned))
            .collect();
        assert_eq!(recorded.len(), 1, "the answered decision was recorded");
        assert!(
            logged
                .lines()
                .any(|line| line.contains(DRAWN) && line.contains(&recorded[0])),
            "no log line joins request `{DRAWN}` to decision `{}`:\n{logged}",
            recorded[0]
        );
    }
}

/// TL-1: an evaluation nothing could decide is answered as what it is — a typed refusal, never a
/// deny — on both transports, and recorded as `indeterminate`.
mod indeterminate {
    use super::*;

    use permguard_conformance::parity::{Outcome, assert_parity, outcome, serve};
    use permguard_data_plane_server::authz::grpc::PdpApi;

    /// The wire payload: `audit` reaches `CEDAR_CLEARANCE`, which errors; anything else does not.
    fn asked(subject: &str, action: &str) -> Value {
        json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": subject},
            "resource": {"type": "document", "id": "budget"},
            "action": {"name": action}
        })
    }

    fn ledger(tag: &str) -> PathBuf {
        let root = scratch(tag).join("mirrors");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest(&[("app", "cedar", false)], ">=0.0.0"),
            &[("app", vec![&CEDAR_READ, &CEDAR_CLEARANCE], None)],
        );

        root
    }

    /// The contract's status table: `503`, class `unavailable`, code `evaluation_indeterminate`,
    /// and no `decision` in the body — while a request the same ledger decides stays a `200`.
    #[tokio::test]
    async fn an_indeterminate_evaluation_is_a_typed_refusal_not_a_deny() {
        let root = ledger("indeterminate-http");

        let (status, body, _) =
            crate::surface::post(&root, "/access/v1/evaluation", asked("alice", "audit")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["class"], json!("unavailable"), "{body}");
        assert_eq!(
            body["code"],
            json!(permguard_core::codes::pdp_native::EVALUATION_INDETERMINATE),
            "{body}"
        );
        assert!(
            body.get("decision").is_none(),
            "a refusal is not a decision: {body}"
        );
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|message| message.contains("clearance")),
            "full disclosure names the failed partition's error: {body}"
        );

        // A policy deny on the same ledger is still a decision.
        let (status, body, _) =
            crate::surface::post(&root, "/access/v1/evaluation", asked("alice", "delete")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["decision"], json!(false), "{body}");
        assert_eq!(
            body["context"]["reason_admin"]["code"],
            json!("403"),
            "{body}"
        );
    }

    /// A batch with one evaluation nothing could decide is refused whole, naming it; the
    /// evaluations beside it are not answered as if the batch had decided.
    #[tokio::test]
    async fn a_batch_with_an_indeterminate_evaluation_is_refused_whole() {
        let root = ledger("indeterminate-batch");
        let mut payload = asked("alice", "read");
        payload["evaluations"] = json!([
            {"request_id": "reads"},
            {"request_id": "audits", "action": {"name": "audit"}},
        ]);

        let (status, body, _) = crate::surface::post(&root, "/access/v1/evaluation", payload).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(
            body["code"],
            json!(permguard_core::codes::pdp_native::EVALUATION_INDETERMINATE)
        );
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|message| message.contains("`audits`")),
            "the refusal names the evaluation that could not be evaluated: {body}"
        );
        assert!(body.get("evaluations").is_none(), "{body}");
    }

    /// The same refusal over REST and gRPC, for the payload asked of the ledger at `root`.
    fn over_both(root: &Path, payload: &Value) -> (Outcome, Outcome) {
        let decider = decider(root);
        let base_url = "http://127.0.0.1:7443".to_owned();
        let served = serve(
            http::routes(http::Surface {
                authorization: permissive(),
                decider: decider.clone(),
                disclosure: Disclosure::Full,
                base_url: base_url.clone(),
                describer: permguard_core::stages::Describer::detached("data-plane"),
            }),
            tonic::service::Routes::new(served(PdpApi {
                authorization: permissive(),
                decider,
                disclosure: Disclosure::Full,
                base_url,
                describer: permguard_core::stages::Describer::detached("data-plane"),
            })),
        );
        let pdp = |url: &str| {
            permguard_client::pdp::client(
                url,
                &permguard_client::TlsOptions::default(),
                Box::new(permguard_peer_client::narrate::Silent),
            )
            .expect("the endpoint parses")
        };

        (
            outcome(pdp(&served.http).evaluate(payload)),
            outcome(pdp(&served.grpc).evaluate(payload)),
        )
    }

    /// An input the engine rejects is the same `400` `validation` `evaluation_input_rejected` on
    /// both transports.
    #[test]
    fn test_an_input_the_engine_rejects_is_the_same_refusal_over_rest_and_grpc() {
        let root = scratch("input-rejected-parity").join("mirrors");
        let schema = "entity user;\nentity document;\naction read appliesTo { principal: [user], resource: [document] };\n";
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest(&[("app", "cedar", true)], ">=0.0.0"),
            &[("app", vec![&CEDAR_READ], Some(schema))],
        );

        let (over_http, over_grpc) = over_both(&root, &asked("alice", "teleport"));

        assert!(
            matches!(
                &over_http,
                Outcome::Refused { class, code }
                    if class == "validation"
                        && code == permguard_core::codes::pdp_native::EVALUATION_INPUT_REJECTED
            ),
            "{over_http:?}"
        );
        assert_parity("an input the engine rejects", over_http, over_grpc);
    }

    /// One facade, two transports: the indeterminate payload gets the same `{class, code}`.
    #[test]
    fn test_an_indeterminate_evaluation_is_the_same_refusal_over_rest_and_grpc() {
        let root = ledger("indeterminate-parity");
        let decider = decider(&root);
        let base_url = "http://127.0.0.1:7443".to_owned();
        let served = serve(
            http::routes(http::Surface {
                authorization: permissive(),
                decider: decider.clone(),
                disclosure: Disclosure::Full,
                base_url: base_url.clone(),
                describer: permguard_core::stages::Describer::detached("data-plane"),
            }),
            tonic::service::Routes::new(served(PdpApi {
                authorization: permissive(),
                decider,
                disclosure: Disclosure::Full,
                base_url,
                describer: permguard_core::stages::Describer::detached("data-plane"),
            })),
        );
        let pdp = |url: &str| {
            permguard_client::pdp::client(
                url,
                &permguard_client::TlsOptions::default(),
                Box::new(permguard_peer_client::narrate::Silent),
            )
            .expect("the endpoint parses")
        };
        let payload = asked("alice", "audit");

        let over_http = outcome(pdp(&served.http).evaluate(&payload));
        let over_grpc = outcome(pdp(&served.grpc).evaluate(&payload));

        assert!(
            matches!(
                &over_http,
                Outcome::Refused { class, code }
                    if class == "unavailable"
                        && code == permguard_core::codes::pdp_native::EVALUATION_INDETERMINATE
            ),
            "{over_http:?}"
        );
        assert_parity("an indeterminate evaluation", over_http, over_grpc);
    }

    /// A journal that records every decision, permits included.
    fn journal(spool: &Path) -> TestRecorder {
        TestRecorder::open(
            spool,
            WhenFull::Open,
            Bounds {
                max_bytes: 64 * 1024 * 1024,
                max_age_secs: 3600,
            },
        )
        .expect("the journal opens")
    }

    /// Every decision record the spool holds, in order.
    fn recorded(spool: &Path) -> Vec<Value> {
        let mut segments: Vec<PathBuf> = std::fs::read_dir(spool)
            .expect("the spool can be listed")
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

    /// Refused on the wire, recorded in the log: the record says `indeterminate`, not a deny,
    /// cites no policy, and names its cause by code.
    #[tokio::test]
    async fn an_indeterminate_evaluation_is_recorded_as_such() {
        let root = ledger("indeterminate-record");
        let spool = scratch("indeterminate-record-spool");
        let decider = decider_with_journal(&root, journal(&spool));

        let refused = decider
            .decide(&ask("acme", "main-ledger", "alice", "audit"), None)
            .await
            .expect_err("an indeterminate evaluation is refused");
        assert_eq!(
            refused.code(),
            permguard_core::codes::pdp_native::EVALUATION_INDETERMINATE
        );
        drop(decider);

        let records = recorded(&spool);
        assert_eq!(records.len(), 1, "refused on the wire, recorded in the log");
        let record = &records[0];
        assert_eq!(record["outcome"], json!("indeterminate"), "{record}");
        assert_eq!(record["decision"], json!(false), "{record}");
        assert_eq!(
            record["reason"]["code"],
            json!(permguard_core::codes::pdp_native::EVALUATION_INDETERMINATE),
            "{record}"
        );
        assert!(
            record["policies"].as_array().is_some_and(Vec::is_empty),
            "an evaluation that failed cites no policy: {record}"
        );
        assert_eq!(
            record["causes"],
            json!([permguard_core::codes::pdp_native::EVALUATION_FAILED]),
            "the cause travels in evidence, by code: {record}"
        );
    }

    /// A batch refused whole still records every evaluation it reached: the decided one as a
    /// permit, the one nothing could decide as `indeterminate`.
    #[tokio::test]
    async fn a_refused_batch_records_every_evaluation_it_reached() {
        let root = ledger("indeterminate-batch-record");
        let spool = scratch("indeterminate-batch-record-spool");
        let decider = decider_with_journal(&root, journal(&spool));
        let batch: wire::CheckRequest = serde_json::from_value({
            let mut payload = asked("alice", "read");
            payload["evaluations"] = json!([
                {"request_id": "reads"},
                {"request_id": "audits", "action": {"name": "audit"}},
            ]);
            payload
        })
        .expect("the payload parses");

        let refused = decider
            .decide(&batch, None)
            .await
            .expect_err("a batch with an indeterminate evaluation is refused whole");
        assert_eq!(
            refused.code(),
            permguard_core::codes::pdp_native::EVALUATION_INDETERMINATE
        );
        drop(decider);

        let records = recorded(&spool);
        let outcomes: Vec<(&str, &str)> = records
            .iter()
            .map(|record| {
                (
                    record["request_id"].as_str().unwrap_or_default(),
                    record["outcome"].as_str().unwrap_or_default(),
                )
            })
            .collect();
        assert_eq!(
            outcomes,
            [("reads", "permit"), ("audits", "indeterminate")],
            "every evaluation that was decided is still recorded as evidence"
        );
        assert_eq!(records[0]["decision"], json!(true));
        assert!(records[0].get("causes").is_none(), "{}", records[0]);
    }

    /// The batch semantics only decide where a batch stops: `deny_on_first_deny` stops at the
    /// indeterminate evaluation, which is not a permit, and `permit_on_first_permit` refuses a
    /// batch whose indeterminate evaluation comes before its permit — whatever `||` would have
    /// answered.
    #[tokio::test]
    async fn an_indeterminate_evaluation_before_the_stop_refuses_the_batch_under_every_semantic() {
        let root = ledger("indeterminate-semantics");
        let spool = scratch("indeterminate-semantics-spool");
        let decider = decider_with_journal(&root, journal(&spool));
        let batch = |semantic: &str| -> wire::CheckRequest {
            let mut payload = asked("alice", "read");
            payload["options"] = json!({"evaluations_semantic": semantic});
            payload["evaluations"] = json!([
                {"request_id": "audits", "action": {"name": "audit"}},
                {"request_id": "reads"},
            ]);
            serde_json::from_value(payload).expect("the payload parses")
        };

        for semantic in [
            "execute_all",
            "deny_on_first_deny",
            "permit_on_first_permit",
        ] {
            let refused = decider
                .decide(&batch(semantic), None)
                .await
                .expect_err("refused, whatever the semantic would have answered");
            assert_eq!(
                refused.code(),
                permguard_core::codes::pdp_native::EVALUATION_INDETERMINATE,
                "{semantic}"
            );
        }
        drop(decider);

        let reached: Vec<String> = recorded(&spool)
            .iter()
            .map(|record| record["request_id"].as_str().unwrap_or_default().to_owned())
            .collect();
        assert_eq!(
            reached,
            ["audits", "reads", "audits", "audits", "reads"],
            "`execute_all` runs both, `deny_on_first_deny` stops at the indeterminate one, \
             `permit_on_first_permit` runs on to the permit"
        );
    }

    /// A forbid that fired dominates a failure of another policy in the same partition: `200`,
    /// a deny citing the forbid. The failure beside it is counted by cause, and the request's
    /// result is counted as the algebra's own — while a request the failure alone decides is
    /// counted `indeterminate`.
    #[tokio::test]
    async fn a_forbid_beside_a_failure_is_a_deny_and_both_are_counted_apart() {
        let root = scratch("indeterminate-forbid").join("mirrors");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest(&[("app", "cedar", false)], ">=0.0.0"),
            &[(
                "app",
                vec![&CEDAR_READ, &CEDAR_CLEARANCE, &CEDAR_NOT_BOB],
                None,
            )],
        );
        let registry = Arc::new(permguard_std::metrics::Registry::new());
        let spool = scratch("indeterminate-forbid-spool");
        let decider = Arc::new(
            Decider::new(
                root.clone(),
                Arc::new(Cache::new(64, 8 * 1024 * 1024)),
                Metrics::new(Arc::clone(&registry) as Arc<dyn Recorder>),
                None,
                256,
            )
            .with_journal(
                Some(Arc::new(journal(&spool))),
                subjects(),
                permguard_core::decisions::IncludeSection::default(),
            ),
        );

        let denied = decider
            .decide(&ask("acme", "main-ledger", "bob", "audit"), None)
            .await
            .expect("a deny a forbid determined is a decision");
        assert!(!denied.decision);
        let context = denied.context.expect("a context");
        assert_eq!(context.policies, ["01a0-cedar-not-bob".to_owned()]);
        assert_eq!(
            context.reason_admin.expect("a reason").code,
            "403",
            "a policy deny, not an indeterminate result"
        );

        decider
            .decide(&ask("acme", "main-ledger", "alice", "audit"), None)
            .await
            .expect_err("the failure alone is indeterminate");
        decider
            .decide(&ask("acme", "main-ledger", "alice", "write"), None)
            .await
            .expect("nothing permits a write");

        let counted = |name: &str, label: (&str, &str)| -> f64 {
            registry
                .snapshot()
                .into_iter()
                .filter(|sample| sample.metric.name() == name)
                .filter(|sample| {
                    sample
                        .labels
                        .iter()
                        .any(|(key, value)| key == label.0 && value == label.1)
                })
                .map(|sample| match sample.reading {
                    permguard_core::metrics::Reading::Value(value) => value,
                    permguard_core::metrics::Reading::Distribution { sum, .. } => sum,
                })
                .sum()
        };
        for (outcome, expected) in [
            ("deny", 1.0),
            ("indeterminate", 1.0),
            ("deny_by_default", 1.0),
            ("permit", 0.0),
        ] {
            assert_eq!(
                counted("permguard_authz_decisions_total", ("outcome", outcome)),
                expected,
                "decisions_total{{outcome={outcome}}}"
            );
        }
        assert_eq!(
            counted(
                "permguard_authz_partition_failures_total",
                (
                    "reason",
                    permguard_core::codes::pdp_native::EVALUATION_FAILED
                )
            ),
            2.0,
            "the failure beside the deny and the one that decided are both counted"
        );

        // The deny is recorded as a policy deny: its failure is no cause of it.
        drop(decider);
        let records = recorded(&spool);
        assert_eq!(records[0]["outcome"], json!("deny"), "{}", records[0]);
        assert!(records[0].get("causes").is_none(), "{}", records[0]);
        assert_eq!(
            records[1]["outcome"],
            json!("indeterminate"),
            "{}",
            records[1]
        );
        assert_eq!(
            records[1]["causes"],
            json!([permguard_core::codes::pdp_native::EVALUATION_FAILED])
        );
    }
}

/// The decision log on the Host's stream producer (WP-6.1): a volume with its identity, its
/// `host.operations` and `data.attest` rings and the engine's decision producer.
mod host_log {
    use permguard_host::membership::contracts::DECISIONS_SHIP;
    use std::sync::Arc;
    use std::time::Duration;

    use permguard_core::Metrics;
    use permguard_core::assurance::AssuranceProfile;
    use permguard_core::authz::{Resource, Selector};
    use permguard_core::identifier::{HostId, LedgerId, ZoneId};
    use permguard_data_plane::decisions::host::Bounds;
    use permguard_data_plane::decisions::{Decided, HostLog, Written};
    use permguard_decisions::record::{GENESIS, digest_of};
    use permguard_decisions::stream::{Codec, STREAM};
    use permguard_host::composition::{Declaration, Host, Subscribed};
    use permguard_host::identity::{Identity, Suite, directories};
    use permguard_host::keys::FileKeyProvider;
    use permguard_host::keys::ring::testing::DATA_ATTEST;
    use permguard_host::keys::ring::{Policy, Ring};
    use permguard_host::streams::Served;
    use permguard_host::streams::descriptor::testing::produced;
    use permguard_host::time::TimeGuard;
    use permguard_host_core::rings::HOST_OPERATIONS;
    use permguard_host_core::storage::volume::Volume;
    use permguard_stream::engine::{Producer, Streams};
    use serde_json::{Value, json};

    /// The zone and the ledger every decision of these tests is taken in.
    const ZONE: ZoneId = ZoneId::from_bytes([0xa3; 16]);
    const LEDGER: LedgerId = LedgerId::from_bytes([0xb3; 16]);

    pub(super) struct HostStream {
        volume: Volume,
        identity: Arc<Identity>,
        operations: Arc<Ring>,
        attest: Arc<Ring>,
        time: Arc<TimeGuard>,
    }

    impl HostStream {
        pub(super) fn new(tag: &str) -> Self {
            let root = super::scratch(tag);
            std::fs::create_dir_all(&root).expect("a volume directory");
            let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
            let time = Arc::new(TimeGuard::system(Duration::from_secs(30)));
            let identity = Arc::new(
                Identity::provision(
                    &volume,
                    Arc::new(FileKeyProvider::new(
                        directories(&volume).expect("the identity directory").1,
                    )),
                    Suite::Ed25519Sha256V1,
                    permguard_core::time::unix_now(),
                    permguard_core::time::unix_now() * 1000,
                )
                .expect("provisioned"),
            );
            let ring = |id: &'static str| {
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
                permguard_core::KeyManager::maintain(ring.as_ref()).expect("the first key");
                ring
            };
            let operations = ring(HOST_OPERATIONS);
            let attest = ring(DATA_ATTEST);
            Self {
                volume,
                identity,
                operations,
                attest,
                time,
            }
        }

        /// The engine's decision producer on this volume, sealing under `data.attest`.
        pub(super) fn producer(&self) -> Arc<Producer<Codec>> {
            Arc::new(
                Streams::open(
                    &self.volume,
                    &self.identity,
                    Arc::clone(&self.operations),
                    Arc::clone(&self.time),
                )
                .expect("the engine opens")
                .register_producer(
                    permguard_host_core::ids::PlaneId::from_bytes([0x5a; 16]),
                    permguard_decisions::stream::descriptor(),
                    Codec,
                )
                .expect("registered")
                .with_signer(Arc::clone(&self.attest))
                .expect("the descriptor's ring"),
            )
        }

        /// The log a data plane composed on this Host records with, appending to `producer`.
        pub(super) fn log(&self, producer: &Arc<Producer<Codec>>, bounds: Bounds) -> HostLog {
            self.log_sampled(producer, bounds, "1.0")
        }

        /// [`Self::log`], keeping permits at `sampling`.
        pub(super) fn log_sampled(
            &self,
            producer: &Arc<Producer<Codec>>,
            bounds: Bounds,
            sampling: &str,
        ) -> HostLog {
            let registration = Host::builder()
                .contracts(permguard_host::membership::contracts::contracts())
                .plane_streams(
                    "data",
                    Arc::new(Served::default().with(STREAM, Arc::clone(producer) as _)),
                )
                .host_id(self.identity.host_id())
                .build()
                .register(Declaration::new("data").stream(produced(STREAM)))
                .expect("registers");
            HostLog::new(
                registration
                    .stream_producer(STREAM)
                    .expect("declared")
                    .expect("composed"),
                self.identity.host_id(),
                permguard_data_plane::decisions::Epoch {
                    version: "0.1.0".to_owned(),
                    build: None,
                    engines: std::collections::BTreeMap::new(),
                    sampling: sampling.to_owned(),
                },
                permguard_decisions::Commitment::new(*b"a-key-of-at-least-32-bytes-long!!", "v1"),
                bounds,
                Metrics::none(),
            )
        }

        /// The log a data plane composed on this Host records with, following the zone keys
        /// `keyring` holds as the Host holds them (BUG-0344).
        pub(super) fn following(
            &self,
            producer: &Arc<Producer<Codec>>,
            keyring: &Arc<permguard_host::secrets::ZoneKeyring>,
        ) -> HostLog {
            use permguard_host::secrets::ZonePurpose;

            let registration = Arc::new(
                Host::builder()
                    .contracts(permguard_host::membership::contracts::contracts())
                    .plane_streams(
                        "data",
                        Arc::new(Served::default().with(STREAM, Arc::clone(producer) as _)),
                    )
                    .host_id(self.identity.host_id())
                    .zone_keyring(Arc::clone(keyring))
                    .build()
                    .register(
                        Declaration::new("data")
                            .stream(produced(STREAM))
                            .uses_zone_key(ZonePurpose::DecisionCommitment)
                            .uses_zone_key(ZonePurpose::AuditPseudonym),
                    )
                    .expect("registers"),
            );
            let held = Arc::clone(&registration);
            HostLog::following(
                registration
                    .stream_producer(STREAM)
                    .expect("declared")
                    .expect("composed"),
                self.identity.host_id(),
                permguard_data_plane::decisions::Epoch {
                    version: "0.1.0".to_owned(),
                    build: None,
                    engines: std::collections::BTreeMap::new(),
                    sampling: "1.0".to_owned(),
                },
                permguard_data_plane::decisions::HostKeys {
                    held: Box::new(move |purpose| held.zone_key(purpose).ok().flatten()),
                    witness: Box::new(|_, _| Ok(())),
                    tenants: Box::new(Vec::new),
                },
                LOOSE,
                Metrics::none(),
            )
        }

        /// The volume's root, for a fault scoped to it.
        pub(super) fn root(&self) -> &std::path::Path {
            self.volume.root()
        }

        /// The `data.attest` ring, which signs responses as it signs batches (WP-6.6b).
        pub(super) fn attest(&self) -> Arc<Ring> {
            Arc::clone(&self.attest)
        }

        pub(super) fn host_hex(&self) -> String {
            self.identity.host_id().hex()
        }
    }

    pub(super) const LOOSE: Bounds = Bounds {
        max_bytes: 1 << 30,
        max_age_secs: 3600,
    };

    pub(super) fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    pub(super) fn ledger(zone_id: ZoneId, ledger_id: LedgerId) -> Resource {
        Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Platform,
            zone_id,
            ledger_id,
        )
    }

    /// Every record of `resource`'s stream, in order, from sequence 1 of the current run.
    pub(super) fn records(producer: &Producer<Codec>, resource: &Resource) -> Vec<(u64, Value)> {
        producer
            .read(resource, 1, 1000)
            .expect("the stream reads")
            .records
    }

    /// A subscription of a coordinator's `decisions.ship` task covering `selector`.
    pub(super) fn shipping(selector: &Selector) -> Subscribed<'_> {
        Subscribed {
            membership_id: [7; 16],
            task_type: DECISIONS_SHIP.task_type,
            task_id: "decisions",
            required: true,
            epoch: 1,
            selector,
            coordinator_boot_id: None,
        }
    }

    fn decided(id: &str, permit: bool) -> Decided<'_> {
        Decided {
            tenant: permguard_core::identifier::Tenant::Platform,
            id,
            at: "2026-10-18T10:00:00Z".to_owned(),
            zone: "acme",
            ledger: "main-ledger",
            zone_id: ZONE,
            ledger_id: LEDGER,
            commit: "sha256:ec1773bf",
            counter: 3,
            profile: "default",
            subject: ("User".to_owned(), "v1:9f2c".to_owned()),
            subject_properties: None,
            resource: ("Document".to_owned(), "budget".to_owned()),
            resource_properties: None,
            included_context: None,
            action: "read".to_owned(),
            principal: None,
            context: Some(json!({"ip": "10.0.0.1"})),
            partition_inputs: None,
            absent_inputs: Vec::new(),
            permit,
            outcome: if permit {
                permguard_decisions::record::Outcome::Permit
            } else {
                permguard_decisions::record::Outcome::Deny
            },
            causes: Vec::new(),
            policies: vec!["read".to_owned()],
            reason: if permit { "permit" } else { "deny" }.to_owned(),
            trace: None,
            request_id: None,
            latency_us: 12,
            event: None,
            interface: None,
            actor: None,
            question: None,
            descriptors: Default::default(),
            token_status: None,
            keys: None,
        }
    }

    /// WP-6.1, F-06 and F-09: a record names the Host and its run, at the engine's sequence and
    /// chained by the engine's digests; the first one this process writes to a run is preceded by
    /// its marker, and the chain verifies as a version 1 stream.
    #[test]
    fn a_decision_names_the_host_and_its_run() {
        let host = HostStream::new("host-log-names");
        let producer = host.producer();
        let log = host.log(&producer, LOOSE);
        assert_eq!(
            log.record(&decided("d-1", false)).expect("recorded"),
            Written::Recorded { seq: 2 },
            "after the marker governing it"
        );
        assert_eq!(
            log.record(&decided("d-2", true)).expect("recorded"),
            Written::Recorded { seq: 3 },
            "one marker per run"
        );
        let resource = ledger(ZONE, LEDGER);
        let run = producer
            .state(&resource)
            .expect("state")
            .expect("a run")
            .run_id;
        let records = records(&producer, &resource);
        let values: Vec<Value> = records.iter().map(|(_, value)| value.clone()).collect();
        assert_eq!(
            records.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        for (seq, record) in &records {
            assert_eq!(record["seq"], json!(seq), "the engine's sequence");
            assert_eq!(
                record["stream"]["id"],
                json!(host.host_hex()),
                "the host_id"
            );
            assert_eq!(record["stream"]["instance"], json!(hex(&run)), "the run");
        }
        assert_eq!(values[0]["kind"], json!("marker"));
        assert_eq!(values[0]["commitments"]["key_version"], json!("v1"));
        assert_eq!(values[0]["prev"], json!(GENESIS));
        assert_eq!(values[1]["kind"], json!("decision"));
        assert_eq!(values[1]["id"], json!("d-1"));
        assert_eq!(
            values[1]["store"]["zone"],
            json!("acme"),
            "the public names"
        );
        assert_eq!(
            values[1]["prev"],
            json!(digest_of(&values[0]).expect("a digest"))
        );
        assert_eq!(
            values[2]["prev"],
            json!(digest_of(&values[1]).expect("a digest"))
        );
        assert!(
            values[1]["inputs"]["context"]
                .as_str()
                .is_some_and(|tag| !tag.contains("10.0.0.1")),
            "the input is tagged, never kept"
        );
        let verified = permguard_decisions::chain::verify(&values, None).expect("the chain holds");
        assert_eq!(verified.last_seq, 3);
        assert!(
            values.iter().all(|value| value.get("pdp_id").is_none()),
            "no producer id"
        );
    }

    /// WP-6.1: a permit may be sampled out; a denial or an error never is, however low the rate.
    #[test]
    fn a_deny_is_never_sampled_out_and_only_a_permit_is() {
        let host = HostStream::new("host-log-sampling");
        let resource = ledger(ZONE, LEDGER);
        let producer = host.producer();
        let log = host.log_sampled(&producer, LOOSE, "0.0");
        assert_eq!(
            log.record(&decided("p-1", true)).expect("answered"),
            Written::SampledOut
        );
        assert_eq!(
            log.record(&decided("d-1", false)).expect("recorded"),
            Written::Recorded { seq: 2 },
            "a marker, then the denial"
        );
        let records = records(&producer, &resource);
        assert_eq!(records.len(), 2);
        assert!(
            records
                .iter()
                .all(|(_, record)| record["id"] != json!("p-1"))
        );
        assert_eq!(records[1].1["id"], json!("d-1"));
    }

    /// WP-6.1: a run the engine rolls over to starts at sequence 1 with its own marker, and so
    /// does the first decision a restarted process writes, in the run it resumes.
    #[test]
    fn a_marker_heads_every_run() {
        let host = HostStream::new("host-log-runs");
        let resource = ledger(ZONE, LEDGER);
        let producer = host.producer();
        let log = host.log(&producer, LOOSE);
        log.record(&decided("d-1", false)).expect("recorded");
        let successor = producer.rollover(&resource, None).expect("rolled over");
        assert_eq!(
            log.record(&decided("d-2", false)).expect("recorded"),
            Written::Recorded { seq: 2 }
        );
        let records = records(&producer, &resource);
        assert_eq!(records[0].1["kind"], json!("marker"));
        assert_eq!(records[0].1["prev"], json!(GENESIS));
        assert_eq!(
            records[0].1["stream"]["instance"],
            json!(hex(&successor.run_id))
        );
        assert_eq!(records[1].1["id"], json!("d-2"));
        // A restart: the same Host resumes the same run, its first record a marker.
        drop(log);
        drop(producer);
        let producer = host.producer();
        let log = host.log(&producer, LOOSE);
        assert_eq!(
            log.record(&decided("d-3", false)).expect("recorded"),
            Written::Recorded { seq: 4 }
        );
        let records = super::host_log::records(&producer, &resource);
        assert_eq!(records.len(), 4);
        assert_eq!(records[2].1["kind"], json!("marker"));
        assert_eq!(
            records[3].1["stream"]["instance"],
            json!(hex(&successor.run_id))
        );
        assert_eq!(records[3].1["stream"]["id"], json!(host.host_hex()));
        permguard_decisions::chain::verify(
            &records
                .into_iter()
                .map(|(_, value)| value)
                .collect::<Vec<_>>(),
            None,
        )
        .expect("one chain across the restart");
    }

    /// WP-6.1: a stream holding past its bounds what its required subscription has not
    /// acknowledged refuses its decisions, writing nothing; with no subscription nothing is owed
    /// and no bound is ever reached; a denial is never sampled out.
    #[test]
    fn the_bounds_measure_only_what_a_required_subscription_owes() {
        let host = HostStream::new("host-log-pressure");
        let resource = ledger(ZONE, LEDGER);
        let producer = host.producer();
        let tight = Bounds {
            max_bytes: 1,
            max_age_secs: 3600,
        };
        let log = host.log(&producer, tight);
        for n in 0..5 {
            assert!(matches!(
                log.record(&decided(&format!("free-{n}"), false))
                    .expect("recorded"),
                Written::Recorded { .. }
            ));
            log.measure();
        }
        // A coordinator's required subscription attaches: the run is fenced by it, and what it has
        // not acknowledged counts.
        let covering = Selector::under(Resource::plane("data"));
        permguard_host::composition::StreamShipping::due(producer.as_ref(), &shipping(&covering))
            .expect("due");
        assert!(matches!(
            log.record(&decided("owed", false)).expect("recorded"),
            Written::Recorded { .. }
        ));
        log.measure();
        let before = producer.state(&resource).expect("state").expect("a run");
        assert_eq!(
            log.record(&decided("refused", false)).expect("answered"),
            Written::Refused(permguard_core::codes::stream::SPOOL_FULL.to_owned())
        );
        let after = producer.state(&resource).expect("state").expect("a run");
        assert_eq!(after.next_seq, before.next_seq, "nothing written");
    }

    /// A stream whose coordinator is down: nothing is ever acknowledged, so every byte appended
    /// is owed, and the measure counts them (BUG-0119).
    #[derive(Default)]
    struct Unacknowledged {
        appended: std::sync::Mutex<(u64, u64)>,
        /// The most bytes one append wrote.
        largest: std::sync::atomic::AtomicU64,
    }

    impl permguard_host::composition::StreamAppender for Unacknowledged {
        fn append(
            &self,
            _: &Resource,
            _: &[u8],
        ) -> Result<permguard_host::composition::StreamReceipt, String> {
            Err("not in this test".to_owned())
        }

        fn append_with(
            &self,
            _: &Resource,
            build: permguard_host::composition::BuildRecords<'_>,
        ) -> Result<permguard_host::composition::StreamReceipt, String> {
            let mut held = self.appended.lock().expect("held");
            let records = build(permguard_host::composition::StreamPosition {
                run_id: [9; 16],
                seq: held.1 + 1,
                prev: [0; 32],
            })?;
            let length = records
                .iter()
                .map(|record| record.len() as u64)
                .sum::<u64>();
            held.0 += length;
            held.1 += records.len() as u64;
            self.largest
                .fetch_max(length, std::sync::atomic::Ordering::SeqCst);
            Ok(permguard_host::composition::StreamReceipt {
                run_id: [9; 16],
                seq: held.1,
            })
        }

        fn pressure(
            &self,
            resource: &Resource,
            max_bytes: u64,
            max_age_secs: u64,
        ) -> Result<Option<&'static str>, String> {
            self.measure_pressure(resource, max_bytes, max_age_secs)
                .map(|measured| measured.verdict)
        }

        fn measure_pressure(
            &self,
            _: &Resource,
            max_bytes: u64,
            _: u64,
        ) -> Result<permguard_host::composition::PressureMeasure, String> {
            let bytes = self.appended.lock().expect("held").0;
            Ok(permguard_host::composition::PressureMeasure {
                verdict: (bytes >= max_bytes).then_some(permguard_core::codes::stream::SPOOL_FULL),
                unacknowledged_bytes: Some(bytes),
                oldest_unacknowledged_at: None,
            })
        }
    }

    struct Owing(Arc<Unacknowledged>);

    impl permguard_host::composition::StreamEngine for Owing {
        fn producer(
            &self,
            _: &str,
        ) -> Option<Arc<dyn permguard_host::composition::StreamAppender>> {
            Some(Arc::clone(&self.0) as Arc<dyn permguard_host::composition::StreamAppender>)
        }
    }

    /// BUG-0119: with nothing acknowledged, decisions are recorded until the unacknowledged bytes
    /// would pass `spool.bytes`, and refused from there, however fast they come: the log adds what
    /// it appended to its last measure and measures again before crossing, so at most one record
    /// lies past the bound, never ten seconds of traffic.
    #[test]
    fn a_small_spool_bound_is_held_to_one_record_however_fast_decisions_come() {
        let stream = Arc::new(Unacknowledged::default());
        let registration = Host::builder()
            .contracts(permguard_host::membership::contracts::contracts())
            .plane_streams("data", Arc::new(Owing(Arc::clone(&stream))))
            .build()
            .register(Declaration::new("data").stream(produced(STREAM)))
            .expect("registers");
        let bound = 8 * 1024;
        let log = HostLog::new(
            registration
                .stream_producer(STREAM)
                .expect("declared")
                .expect("composed"),
            HostId::from_bytes([1; 16]),
            permguard_data_plane::decisions::Epoch {
                version: "0.1.0".to_owned(),
                build: None,
                engines: std::collections::BTreeMap::new(),
                sampling: "1.0".to_owned(),
            },
            permguard_decisions::Commitment::new(*b"a-key-of-at-least-32-bytes-long!!", "v1"),
            Bounds {
                max_bytes: bound,
                max_age_secs: 3600,
            },
            Metrics::none(),
        );
        let mut largest = 0;
        let mut recorded = 0;
        let refused = loop {
            let before = stream.appended.lock().expect("held").0;
            match log
                .record(&decided(&format!("d-{recorded}"), false))
                .expect("answered")
            {
                Written::Recorded { .. } => {
                    recorded += 1;
                    let after = stream.appended.lock().expect("held").0;
                    largest = largest.max(after - before);
                    assert!(recorded < 1000, "never refused");
                }
                other => break other,
            }
        };
        assert_eq!(
            refused,
            Written::Refused(permguard_core::codes::stream::SPOOL_FULL.to_owned())
        );
        let owed = stream.appended.lock().expect("held").0;
        assert!(recorded > 1, "decisions were recorded before the bound");
        assert!(
            owed <= bound + largest,
            "{owed} bytes owed against a {bound}-byte bound, one record being {largest}"
        );
    }

    /// BUG-0119, under concurrency: sixteen threads deciding at once against the same small bound,
    /// nothing acknowledged, are refused from the moment the bound is reached, so at most one
    /// append lies past it, not one per thread that asked at once.
    #[test]
    fn concurrent_decisions_hold_a_small_spool_bound_to_one_record() {
        let stream = Arc::new(Unacknowledged::default());
        let registration = Host::builder()
            .contracts(permguard_host::membership::contracts::contracts())
            .plane_streams("data", Arc::new(Owing(Arc::clone(&stream))))
            .build()
            .register(Declaration::new("data").stream(produced(STREAM)))
            .expect("registers");
        let bound = 8 * 1024;
        let log = Arc::new(HostLog::new(
            registration
                .stream_producer(STREAM)
                .expect("declared")
                .expect("composed"),
            HostId::from_bytes([1; 16]),
            permguard_data_plane::decisions::Epoch {
                version: "0.1.0".to_owned(),
                build: None,
                engines: std::collections::BTreeMap::new(),
                sampling: "1.0".to_owned(),
            },
            permguard_decisions::Commitment::new(*b"a-key-of-at-least-32-bytes-long!!", "v1"),
            Bounds {
                max_bytes: bound,
                max_age_secs: 3600,
            },
            Metrics::none(),
        ));
        let threads: Vec<_> = (0..16)
            .map(|thread| {
                let log = Arc::clone(&log);
                std::thread::spawn(move || {
                    let mut recorded = 0;
                    loop {
                        match log
                            .record(&decided(&format!("t{thread}-d{recorded}"), false))
                            .expect("answered")
                        {
                            Written::Recorded { .. } => {
                                recorded += 1;
                                assert!(recorded < 1000, "never refused");
                            }
                            refused => break (recorded, refused),
                        }
                    }
                })
            })
            .collect();
        let mut total = 0;
        for thread in threads {
            let (recorded, refused) = thread.join().expect("the thread ends");
            assert_eq!(
                refused,
                Written::Refused(permguard_core::codes::stream::SPOOL_FULL.to_owned())
            );
            total += recorded;
        }
        let owed = stream.appended.lock().expect("held").0;
        let largest = stream.largest.load(std::sync::atomic::Ordering::SeqCst);
        assert!(total > 1, "decisions were recorded before the bound");
        assert!(
            owed <= bound + largest,
            "{owed} bytes owed against a {bound}-byte bound, one append being {largest}"
        );
    }

    /// An engine whose stream cannot say its pressure, or cannot append: what a damaged volume
    /// answers.
    struct Failing {
        pressure: bool,
    }

    impl permguard_host::composition::StreamAppender for Failing {
        fn append(
            &self,
            _: &Resource,
            _: &[u8],
        ) -> Result<permguard_host::composition::StreamReceipt, String> {
            Err("the stream stopped".to_owned())
        }

        fn append_with(
            &self,
            _: &Resource,
            _: permguard_host::composition::BuildRecords<'_>,
        ) -> Result<permguard_host::composition::StreamReceipt, String> {
            Err("the stream stopped".to_owned())
        }

        fn pressure(&self, _: &Resource, _: u64, _: u64) -> Result<Option<&'static str>, String> {
            if self.pressure {
                Err("the journal does not read".to_owned())
            } else {
                Ok(None)
            }
        }
    }

    impl permguard_host::composition::StreamEngine for Failing {
        fn producer(
            &self,
            _: &str,
        ) -> Option<Arc<dyn permguard_host::composition::StreamAppender>> {
            Some(Arc::new(Failing {
                pressure: self.pressure,
            }))
        }
    }

    fn failing_log(pressure: bool) -> HostLog {
        let registration = Host::builder()
            .contracts(permguard_host::membership::contracts::contracts())
            .plane_streams("data", Arc::new(Failing { pressure }))
            .build()
            .register(Declaration::new("data").stream(produced(STREAM)))
            .expect("registers");
        HostLog::new(
            registration
                .stream_producer(STREAM)
                .expect("declared")
                .expect("composed"),
            HostId::from_bytes([1; 16]),
            permguard_data_plane::decisions::Epoch {
                version: "0.1.0".to_owned(),
                build: None,
                engines: std::collections::BTreeMap::new(),
                sampling: "1.0".to_owned(),
            },
            permguard_decisions::Commitment::new(*b"a-key-of-at-least-32-bytes-long!!", "v1"),
            LOOSE,
            Metrics::none(),
        )
    }

    /// WP-6.1: fail closed: a stream whose pressure cannot be measured refuses its decisions, and
    /// an append the engine refuses is an error, never a decision recorded.
    #[test]
    fn a_stream_that_cannot_be_measured_or_written_records_nothing() {
        assert_eq!(
            failing_log(true)
                .record(&decided("unmeasured", false))
                .expect("answered"),
            Written::Refused(permguard_core::codes::stream::STORE_UNAVAILABLE.to_owned())
        );
        assert!(
            failing_log(false)
                .record(&decided("unwritten", false))
                .is_err()
        );
        // A permit sampled out writes nothing and says so; a denial is never sampled.
        let host = HostStream::new("host-log-sampling");
        let producer = host.producer();
        let registration = Host::builder()
            .contracts(permguard_host::membership::contracts::contracts())
            .plane_streams(
                "data",
                Arc::new(Served::default().with(STREAM, Arc::clone(&producer) as _)),
            )
            .build()
            .register(Declaration::new("data").stream(produced(STREAM)))
            .expect("registers");
        let never = HostLog::new(
            registration
                .stream_producer(STREAM)
                .expect("declared")
                .expect("composed"),
            HostId::from_bytes([1; 16]),
            permguard_data_plane::decisions::Epoch {
                version: "0.1.0".to_owned(),
                build: None,
                engines: std::collections::BTreeMap::new(),
                sampling: "0.0".to_owned(),
            },
            permguard_decisions::Commitment::new(*b"a-key-of-at-least-32-bytes-long!!", "v1"),
            LOOSE,
            Metrics::none(),
        );
        assert_eq!(
            never.record(&decided("p", true)).expect("answered"),
            Written::SampledOut
        );
        assert_eq!(
            never.record(&decided("d", false)).expect("answered"),
            Written::Recorded { seq: 2 }
        );
    }

    /// WP-6.1, after the review: a record past the stream's bound is refused before it takes a
    /// sequence, and leaves the run unmarked: the next record still follows its marker.
    #[test]
    fn a_refused_record_leaves_the_run_unmarked() {
        let host = HostStream::new("host-log-oversize");
        let producer = host.producer();
        let log = host.log(&producer, LOOSE);
        let mut oversize = decided("oversize", false);
        oversize.included_context = Some(serde_json::Map::from_iter([(
            "blob".to_owned(),
            json!("x".repeat(300 * 1024)),
        )]));
        assert!(log.record(&oversize).is_err(), "past the stream's bound");
        assert_eq!(
            log.record(&decided("next", false)).expect("recorded"),
            Written::Recorded { seq: 2 }
        );
        let records = records(&producer, &ledger(ZONE, LEDGER));
        assert_eq!(records[0].1["kind"], json!("marker"));
        assert_eq!(records[1].1["id"], json!("next"));
    }

    /// WP-6.1, F-12: under concurrent decisions, every one recorded is answered with its durable
    /// sequence, each sequence once, and each is on disk after the stream is reopened.
    #[test]
    fn every_recorded_decision_is_durable_at_its_sequence() {
        let host = HostStream::new("host-log-durable");
        let resource = ledger(ZONE, LEDGER);
        let producer = host.producer();
        let log = Arc::new(host.log(&producer, LOOSE));
        let threads: Vec<_> = (0..8)
            .map(|thread| {
                let log = Arc::clone(&log);
                std::thread::spawn(move || {
                    (0..25)
                        .map(|n| {
                            let id = format!("{thread}-{n}");
                            match log.record(&decided(&id, false)).expect("recorded") {
                                Written::Recorded { seq } => (seq, id),
                                other => panic!("{other:?}"),
                            }
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut answered: Vec<(u64, String)> = threads
            .into_iter()
            .flat_map(|thread| thread.join().expect("the thread"))
            .collect();
        answered.sort();
        drop(log);
        drop(producer);
        let producer = host.producer();
        let records = records(&producer, &resource);
        assert_eq!(records.len(), 201, "the marker and 200 decisions");
        for (seq, id) in &answered {
            let (held, record) = &records[(*seq - 1) as usize];
            assert_eq!(held, seq);
            assert_eq!(record["id"], json!(id), "answered at the sequence it holds");
        }
    }
}

/// WP-6.1, F-12: saturating a `required` log refuses decisions `unavailable` with
/// `decision_unrecordable`, and every decision answered has its durable record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saturated_required_log_refuses_with_unavailable_and_every_answer_is_recorded() {
    let root = scratch("host-log-saturated").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let host = host_log::HostStream::new("host-log-saturated-volume");
    let producer = host.producer();
    // The coordinator's required subscription fences the stream once it holds a run.
    let covering =
        permguard_core::authz::Selector::under(permguard_core::authz::Resource::plane("data"));
    let log = Arc::new(host.log(
        &producer,
        permguard_data_plane::decisions::host::Bounds {
            max_bytes: 16 * 1024,
            max_age_secs: 3600,
        },
    ));
    let decider = Arc::new(
        Decider::new(
            root.clone(),
            Arc::new(Cache::new(64, 8 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        )
        .with_journal(
            Some(Arc::clone(&log) as Arc<dyn permguard_data_plane::decisions::DecisionRecorder>),
            subjects(),
            permguard_core::decisions::IncludeSection::default(),
        ),
    );
    let resource = host_log::ledger(zone_id_of("acme"), ledger_id_of("main-ledger"));
    producer.open_run(&resource, None).expect("a genesis run");
    permguard_host::composition::StreamShipping::due(
        producer.as_ref(),
        &host_log::shipping(&covering),
    )
    .expect("due");
    let mut answered = 0usize;
    let mut refused = 0usize;
    for _ in 0..40 {
        let calls: Vec<_> = (0..8)
            .map(|_| {
                let decider = Arc::clone(&decider);
                tokio::spawn(async move {
                    decider
                        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
                        .await
                })
            })
            .collect();
        for call in calls {
            match call.await.expect("the call") {
                Ok(_) => answered += 1,
                Err(error) => {
                    assert_eq!(error.code(), "decision_unrecordable", "{error}");
                    assert_eq!(error.class(), permguard_core::ErrorClass::Unavailable);
                    refused += 1;
                }
            }
        }
        let measured = Arc::clone(&log);
        tokio::task::spawn_blocking(move || measured.measure())
            .await
            .expect("measured");
    }
    assert!(answered > 0, "answered before the bound");
    assert!(refused > 0, "refused past it");
    drop(decider);
    drop(log);
    drop(producer);
    let producer = host.producer();
    let recorded = host_log::records(&producer, &resource)
        .iter()
        .filter(|(_, record)| record["kind"] == json!("decision"))
        .count();
    assert_eq!(
        recorded, answered,
        "every answer has its record, and nothing more"
    );
}

/// BUG-0344: a decider recording on a log that follows the Host pseudonymises its subjects with
/// the zone keys the Host holds now, and the marker governing the record names them: refused while
/// none is held, the coordinator's once delivered, and another key, under the same version label,
/// marked again with its own fingerprint.
#[tokio::test]
async fn a_decision_is_pseudonymised_and_marked_under_the_keys_the_host_holds_now() {
    use permguard_data_plane::authz::decide::Asker;
    use permguard_host::secrets::{
        Coordinator, KeyVersion, Root, ZoneHandle, ZoneKeyring, ZonePurpose,
    };

    let root = scratch("zone-keys-following").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let host = host_log::HostStream::new("zone-keys-following-volume");
    let producer = host.producer();
    let keyring = Arc::new(ZoneKeyring::default());
    let log = Arc::new(host.following(&producer, &keyring));
    let decider = Decider::new(
        root.clone(),
        Arc::new(Cache::new(64, 8 * 1024 * 1024)),
        Metrics::none(),
        None,
        256,
    )
    .with_journal(
        Some(Arc::clone(&log) as Arc<dyn permguard_data_plane::decisions::DecisionRecorder>),
        None,
        permguard_core::decisions::IncludeSection::default(),
    );
    let request: wire::CheckRequest = serde_json::from_value(json!({
        "zone": "acme", "ledger": "main-ledger",
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "document", "id": "budget"},
        "action": {"name": "read"},
    }))
    .expect("a request");
    let resource = host_log::ledger(zone_id_of("acme"), ledger_id_of("main-ledger"));
    let zone = zone_id_of("acme");
    let records = || -> Vec<Value> {
        host_log::records(&producer, &resource)
            .into_iter()
            .map(|(_, record)| record)
            .collect()
    };

    log.refresh_keys();
    assert!(
        decider
            .decide_signed(&request, None, None, Asker::default())
            .await
            .is_err(),
        "no zone keys held: not answered"
    );
    assert!(records().is_empty(), "and nothing recorded");

    let keyed = |material: u8| {
        let coordinator = Coordinator::of_root(
            Root::from_material(&[material; 32], KeyVersion::new(1).expect("v1")).expect("a root"),
            HostId::from_bytes([5; 16]),
        );
        keyring.replace(vec![
            ZoneHandle::coordinated(ZonePurpose::DecisionCommitment, coordinator.clone()),
            ZoneHandle::coordinated(ZonePurpose::AuditPseudonym, coordinator.clone()),
        ]);
        log.refresh_keys();
        let subjects = ZoneHandle::coordinated(ZonePurpose::AuditPseudonym, coordinator);
        (
            subjects
                .pseudonym(
                    permguard_core::identifier::Tenant::Platform,
                    &zone,
                    "subject",
                    "alice",
                )
                .expect("a pseudonym"),
            subjects
                .fingerprint(
                    permguard_core::identifier::Tenant::Platform,
                    &zone,
                    &zone.uuid(),
                )
                .expect("a fingerprint"),
        )
    };
    let (first, first_key) = keyed(0x5a);
    decider
        .decide_signed(&request, None, None, Asker::default())
        .await
        .expect("decided");
    let (other, other_key) = keyed(0x5b);
    decider
        .decide_signed(&request, None, None, Asker::default())
        .await
        .expect("decided");
    assert_ne!(first, other, "two keys, two pseudonyms, both `v1`");
    assert_ne!(first_key, other_key);

    let records = records();
    let kinds: Vec<&str> = records
        .iter()
        .map(|record| record["kind"].as_str().expect("a kind"))
        .collect();
    assert_eq!(kinds, ["marker", "decision", "marker", "decision"]);
    for (marker, decision, pseudonym, key) in [
        (&records[0], &records[1], &first, &first_key),
        (&records[2], &records[3], &other, &other_key),
    ] {
        assert_eq!(decision["subject"]["id"], json!(pseudonym), "{decision}");
        assert_eq!(marker["pseudonyms"]["key_version"], json!("v1"));
        assert_eq!(
            marker["pseudonyms"]["key_fingerprint"],
            json!(key),
            "{marker}"
        );
    }
    permguard_decisions::chain::verify(&records, None).expect("one run that chains");
}

/// WP-7.5c, IFACE-04 and IFACE-05: a record binds the interface, the authenticated actor apart
/// from the principal the caller asserted, a keyed commitment to the question and the descriptor
/// of each partition. Another actor is another actor and the same question; another assertion is
/// another question from the same actor; neither identifier is in the record in clear; and a
/// request no transport authenticated records no actor rather than the assertion as one.
#[tokio::test]
async fn a_record_binds_its_interface_its_actor_apart_from_the_asserted_principal_and_its_question()
{
    use permguard_data_plane::authz::decide::Asker;

    let root = scratch("evidence-binding").join("mirrors");
    let mut manifest = manifest(
        &[("app", "cedar", false), ("gateway", "rego", false)],
        ">=0.0.0",
    );
    // A profile built from one of the two partitions: its records name that one runtime only.
    manifest.profiles.insert(
        "narrow".to_owned(),
        Profile {
            r#type: permguard_objects::manifest::PROFILE_PDP_NATIVE_V1.to_owned(),
            partitions: vec!["app".to_owned()],
        },
    );
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[
            ("app", vec![&CEDAR_READ], None),
            ("gateway", vec![&REGO_READ], None),
        ],
    );
    let host = host_log::HostStream::new("evidence-binding-volume");
    let producer = host.producer();
    let log = Arc::new(host.log(&producer, host_log::LOOSE));
    let decider = Decider::new(
        root.clone(),
        Arc::new(Cache::new(64, 8 * 1024 * 1024)),
        Metrics::none(),
        None,
        256,
    )
    .with_journal(
        Some(Arc::clone(&log) as Arc<dyn permguard_data_plane::decisions::DecisionRecorder>),
        subjects(),
        permguard_core::decisions::IncludeSection::default(),
    );
    let about = |subject: &str, principal: &str| -> wire::CheckRequest {
        serde_json::from_value(json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": subject},
            "resource": {"type": "document", "id": "budget"},
            "action": {"name": "read"},
            "principal": {"type": "user", "id": principal},
        }))
        .expect("a request")
    };
    let asserting = |principal: &str| about("alice", principal);
    let acting = |actor: &str| Asker {
        actor: Some(actor.to_owned()),
        ..Asker::default()
    };
    for (request, asker) in [
        (asserting("mallory"), acting("sa:pep")),
        (asserting("mallory"), acting("spiffe://acme/other-pep")),
        (asserting("trent"), acting("sa:pep")),
        (asserting("mallory"), Asker::default()),
        // BUG-0174: the transport's reserved anonymous principal, a request with no credential.
        (
            asserting("mallory"),
            acting(&permguard_core::authz::Principal::Anonymous.to_string()),
        ),
        (about("carol", "mallory"), acting("sa:pep")),
        (
            {
                let mut narrow = asserting("mallory");
                narrow.profile = Some("narrow".to_owned());
                narrow
            },
            acting("sa:pep"),
        ),
        // WP-12.5: a caller that acted by an access token.
        (
            asserting("mallory"),
            Asker {
                token_status: Some(permguard_core::authz::TokenStatusRef {
                    uri: "https://iam.example/iam/v1/status-lists/l".to_owned(),
                    iat: 1_800_000_000,
                    digest: format!("sha256:{}", "ab".repeat(32)),
                }),
                ..acting("sa:billing")
            },
        ),
    ] {
        decider
            .decide_signed(&request, None, None, asker)
            .await
            .expect("decided");
    }

    let resource = host_log::ledger(zone_id_of("acme"), ledger_id_of("main-ledger"));
    let records: Vec<Value> = host_log::records(&producer, &resource)
        .into_iter()
        .map(|(_, record)| record)
        .filter(|record| record["kind"] == json!("decision"))
        .collect();
    let [
        pep,
        other_pep,
        other_assertion,
        unauthenticated,
        anonymous,
        other_subject,
        narrow,
        tokened,
    ] = records.as_slice()
    else {
        panic!("eight decisions, eight records: {records:?}");
    };
    let digest = |language: &str| {
        permguard_languages::descriptor::descriptor_digest(language).expect("carried")
    };

    for record in &records {
        assert_eq!(
            record["interface"],
            json!(permguard_core::domains::interface::PDP_NATIVE_V1),
            "{record}"
        );
        let profile = if record == narrow {
            json!({"app": digest("cedar")})
        } else {
            json!({"app": digest("cedar"), "gateway": digest("rego")})
        };
        assert_eq!(
            record["descriptors"], profile,
            "each partition of the profile, and only those: {record}"
        );
        assert!(
            record["question"]
                .as_str()
                .is_some_and(|question| question.starts_with("hmac-sha256:")
                    && !question.ends_with(":unavailable")),
            "a keyed commitment: {record}"
        );
        let rendered = record.to_string();
        for clear in ["mallory", "trent", "carol", "spiffe://acme"] {
            assert!(!rendered.contains(clear), "`{clear}` in clear: {record}");
        }
    }
    assert_eq!(pep["actor"]["type"], json!("Actor"), "{pep}");
    assert!(pep["actor"]["id"].is_string(), "{pep}");
    assert_ne!(
        pep["actor"]["id"], pep["principal"]["id"],
        "the actor is never the assertion"
    );
    assert_ne!(pep["actor"], other_pep["actor"], "another actor");
    assert_eq!(
        pep["question"], other_pep["question"],
        "the same question, whoever asked it"
    );
    assert_eq!(pep["actor"], other_assertion["actor"], "the same actor");
    assert_ne!(
        pep["question"], other_assertion["question"],
        "another assertion is another question"
    );
    assert_ne!(pep["principal"], other_assertion["principal"]);
    assert!(
        unauthenticated.get("actor").is_none(),
        "no transport authenticated it, and the assertion is not made the actor: {unauthenticated}"
    );
    assert!(
        anonymous.get("actor").is_none(),
        "the reserved anonymous principal is nobody: no actor (BUG-0174): {anonymous}"
    );
    assert_eq!(unauthenticated["principal"], pep["principal"]);
    assert_eq!(
        unauthenticated["question"], pep["question"],
        "the question is what was asked, not who asked it"
    );
    assert_ne!(
        other_subject["question"], pep["question"],
        "another subject is another question"
    );
    assert_ne!(
        narrow["question"], pep["question"],
        "the same evaluation of another profile is another question"
    );
    // The status list version the token was checked against, beside the actor; never the token,
    // and nothing for a caller that presented none.
    assert_eq!(
        tokened["token_status"],
        json!({
            "uri": "https://iam.example/iam/v1/status-lists/l",
            "iat": 1_800_000_000_u64,
            "digest": format!("sha256:{}", "ab".repeat(32)),
        }),
        "{tokened}"
    );
    assert_eq!(tokened["actor"]["type"], json!("Actor"), "{tokened}");
    for record in [
        pep,
        other_pep,
        other_assertion,
        unauthenticated,
        other_subject,
        narrow,
    ] {
        assert!(record.get("token_status").is_none(), "{record}");
    }
}

/// WP-7.5c, IFACE-04: the transport hands on the principal it authorized the request as on every
/// request, a signature asked for or not, the reserved anonymous one included, and nothing for a
/// credential no rule maps; the body's `principal` never becomes it.
#[test]
fn the_transport_hands_on_the_authorized_principal_as_the_actor_and_never_the_assertion() {
    use permguard_core::authz::{Actor, ActorContext, Authentication, Principal};
    use permguard_data_plane::authz::signing::asker;

    let mut asked = json!({
        "zone": "acme", "ledger": "main-ledger",
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "document", "id": "budget"},
        "action": {"name": "read"},
        "principal": {"type": "user", "id": "mallory"},
    });
    let plain: wire::CheckRequest = serde_json::from_value(asked.clone()).expect("a request");
    asked["request_nonce"] = json!("AAECAwQFBgcICQoLDA0ODw");
    let nonced: wire::CheckRequest = serde_json::from_value(asked).expect("a request");
    let authenticated = Actor::Authenticated(ActorContext::new(
        Principal::of_subject(
            "https://authority.test",
            "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/pep",
        )
        .expect("a principal"),
        Authentication::Certificate,
        Some("the PEP".to_owned()),
    ));

    for request in [&plain, &nonced] {
        let handed = asker(&authenticated, request, None).expect("handed on");
        assert_eq!(
            handed.actor.as_deref(),
            Some(
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/pep"
            )
        );
        let handed = asker(&Actor::Anonymous, request, None).expect("handed on");
        assert_eq!(
            handed.actor.as_deref(),
            Some(Principal::Anonymous.to_string().as_str())
        );
        let handed = asker(
            &Actor::Unmapped {
                reason: "an unknown certificate".to_owned(),
            },
            request,
            None,
        )
        .expect("handed on");
        assert_eq!(handed.actor, None, "no rule maps it: no actor");
        assert_eq!(handed.token_status, None);
        // WP-12.5: an access token's bearer is handed on with the list version it was checked
        // against; any other caller with none.
        let tokened = Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(
                "https://authority.test",
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing",
            )
            .expect("a principal"),
            permguard_core::authz::TokenGrant {
                tenant: None,
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard".to_owned(),
                confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                details: Vec::new(),
                jti: "j".to_owned(),
                list_uri: "https://authority.example/authority/v1/status-lists/l".to_owned(),
                list_iat: 7,
                list_digest: [0xab; 32],
                list_index: 0,
            },
        ));
        let handed = asker(&tokened, request, None).expect("handed on");
        assert_eq!(
            handed.actor.as_deref(),
            Some(
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing"
            )
        );
        let status = handed.token_status.expect("the list version");
        assert_eq!(
            (status.uri.as_str(), status.iat, status.digest.as_str()),
            (
                "https://authority.example/authority/v1/status-lists/l",
                7,
                format!("sha256:{}", "ab".repeat(32)).as_str()
            )
        );
        let handed = asker(&authenticated, request, None).expect("handed on");
        assert_eq!(handed.token_status, None);
    }
}

/// WP-7.5d, IFACE-02: every interface goes through one pipeline. A native question is answered
/// by the native handler; a credential no rule maps is denied before any mirror is read; and a
/// question of an interface the surface does not serve is refused, never answered by another
/// interface's handler.
#[tokio::test]
async fn one_pipeline_authorizes_then_answers_each_question_by_its_own_interface() {
    use permguard_data_plane::evaluation::{
        Answer, EvaluationRequest, Refused, Services, evaluate,
    };

    let root = scratch("one-pipeline").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = decider(&root);
    let authorization = permissive();
    let services = Services {
        authorization: &authorization,
        decider: &decider,
        submitter: None,
    };

    let answered = evaluate(
        &services,
        &permguard_core::authz::Actor::Anonymous,
        EvaluationRequest::native(
            ask("acme", "main-ledger", "alice", "read"),
            Some("r-transport".to_owned()),
            None,
        ),
    )
    .await
    .expect("answered");
    let Answer::Native(answered) = answered else {
        panic!("a native question is answered natively");
    };
    assert!(answered.decision, "the policy permits alice to read");
    assert_eq!(
        answered.request_id.as_deref(),
        Some("r-transport"),
        "the transport's id fills a body that carries none"
    );

    let denied = evaluate(
        &services,
        &permguard_core::authz::Actor::Unmapped {
            reason: "an unknown certificate".to_owned(),
        },
        EvaluationRequest::native(ask("acme", "main-ledger", "alice", "read"), None, None),
    )
    .await
    .expect_err("an unmapped credential is denied");
    assert!(
        matches!(denied, Refused::Denied(_)),
        "denied by the gate, not failed by a handler: {denied:?}"
    );

    let refused = evaluate(
        &services,
        &permguard_core::authz::Actor::Anonymous,
        EvaluationRequest::temporal(
            serde_json::from_value(json!({
                "store": {"zone": "acme", "ledger": "main-ledger"},
            }))
            .expect("a submission"),
        ),
    )
    .await
    .expect_err("this surface serves no temporal handler");
    let Refused::Failed(refused) = refused else {
        panic!("refused by the pipeline, not denied: {refused:?}");
    };
    assert_eq!(refused.code(), permguard_core::codes::common::UNAVAILABLE);
    assert_eq!(refused.class(), permguard_core::ErrorClass::Unavailable);
}

/// WP-7.2a: a ledger two mirrors answer to — two coordinators' — is refused
/// `unavailable`, naming the contest, never answered from whichever directory lists first and
/// never mistaken for one this plane does not mirror.
#[tokio::test]
async fn a_ledger_two_mirrors_answer_to_is_refused_as_contested() {
    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).expect("the copy's directory");
        for entry in std::fs::read_dir(from).expect("the source lists").flatten() {
            let target = to.join(entry.file_name());
            if entry.path().is_dir() {
                copy(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), &target).expect("a file copies");
            }
        }
    }

    let root = scratch("contested-ledger").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let first = decider(&root);
    first
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("one mirror answers");

    // A ledger of the same names from a second authority, a zone of its own: two mirrors answer
    // to one name.
    let authority = HostId::from_bytes([0x22; 16]);
    let elsewhere = mirror_at(
        &root,
        zone_id_of("acme-elsewhere"),
        ledger_id_of("main-ledger"),
    );
    copy(
        &mirror_at(&root, zone_id_of("acme"), ledger_id_of("main-ledger")),
        &elsewhere,
    );
    let identity = permguard_data_plane::authz::store::identity_of(&elsewhere).expect("copied");
    permguard_data_plane::authz::store::record(
        &elsewhere,
        &Identity {
            authority: Some(authority),
            server: format!("host:{}", authority.hex()),
            zone_id: zone_id_of("acme-elsewhere"),
            ..identity
        },
    )
    .expect("the identity");
    confirm_fences(&elsewhere, authority);
    let refused = decider(&root)
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect_err("two mirrors answer");
    assert_eq!(refused.class(), permguard_core::ErrorClass::Unavailable);
    assert_eq!(refused.code(), permguard_core::codes::common::UNAVAILABLE);
    assert!(
        refused.to_string().contains("more than one mirror"),
        "{refused}"
    );
}

/// F-14 (WP-7.2d): every request checks the staleness bound; an answer from a mirror past it is
/// still given, and counted, a fresh one is not.
#[tokio::test]
async fn every_request_from_a_stale_mirror_is_answered_and_counted() {
    let root = scratch("stale-served").join("mirrors");
    let mirror = provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    permguard_data_plane::authz::store::touch_synced(&mirror.path, std::time::SystemTime::now());
    let registry = Arc::new(permguard_std::metrics::Registry::new());
    let decider = Decider::new(
        root.clone(),
        Arc::new(Cache::new(64, 8 * 1024 * 1024)),
        Metrics::new(Arc::clone(&registry) as Arc<dyn Recorder>),
        None,
        256,
    )
    .with_staleness(Some(std::time::Duration::from_secs(3600)));
    let counted = || -> f64 {
        registry
            .snapshot()
            .into_iter()
            .filter(|sample| sample.metric.name() == "permguard_authz_stale_served_total")
            .map(|sample| match sample.reading {
                permguard_core::metrics::Reading::Value(value) => value,
                permguard_core::metrics::Reading::Distribution { sum, .. } => sum,
            })
            .sum()
    };
    let alice = ask("acme", "main-ledger", "alice", "read");

    assert!(
        decider
            .decide(&alice, None)
            .await
            .expect("decided")
            .decision
    );
    assert_eq!(counted(), 0.0, "fresh");
    std::fs::File::options()
        .write(true)
        .open(
            mirror
                .path
                .join(permguard_data_plane::authz::store::SYNCED_FILE),
        )
        .expect("the marker")
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3601))
        .expect("aged");
    for times in [1.0, 2.0] {
        assert!(
            decider
                .decide(&alice, None)
                .await
                .expect("still decided")
                .decision,
            "stale is answered"
        );
        assert_eq!(counted(), times, "every request is counted");
    }
}

/// F-17 (WP-7.2d): two coordinators serve a ledger under one name; both are mirrored, each zone its
/// own, and the name is refused until an alias says which authority it means — then
/// only that authority's policy decides, never the other's and never by order; an alias to an
/// authority that holds nothing under the names serves nothing.
#[tokio::test]
async fn two_coordinators_with_one_name_are_refused_until_an_alias_names_one() {
    use permguard_data_plane::authz::store::{self, Alias};

    let staging = scratch("one-name-staging");
    let root = scratch("one-name").join("mirrors");
    let (permits, denies) = (
        HostId::from_bytes([0xaa; 16]),
        HostId::from_bytes([0xbb; 16]),
    );
    for (authority, policies) in [(permits, vec![&CEDAR_READ]), (denies, vec![&CEDAR_NOT_BOB])] {
        let held = provision(
            &staging.join(authority.hex()),
            "acme",
            "main-ledger",
            &manifest(&[("app", "cedar", false)], ">=0.0.0"),
            &[("app", policies, None)],
        );
        // Each coordinator's zone has its own id, whatever its name.
        let zone_id = zone_id_of(&format!("acme-{}", authority.hex()));
        let target = mirror_at(&root, zone_id, ledger_id_of("main-ledger"));
        std::fs::create_dir_all(target.parent().expect("a zone")).expect("the zone");
        std::fs::rename(&held.path, &target).expect("moved into the mirrors' root");
        store::record(
            &target,
            &Identity {
                zone_id,
                authority: Some(authority),
                task: Some(format!("membership/{}", authority.hex())),
                server: format!("host:{}", authority.hex()),
                ..held.identity
            },
        )
        .expect("the identity");
        confirm_fences(&target, authority);
    }
    let alice = ask("acme", "main-ledger", "alice", "read");

    store::assign_aliases(&root, Vec::new());
    let refused = decider(&root)
        .decide(&alice, None)
        .await
        .expect_err("two authorities answer to one name");
    assert_eq!(refused.code(), permguard_core::codes::common::UNAVAILABLE);
    assert!(store::find(&root, "acme", "main-ledger").is_none());
    assert_eq!(store::contested(&root, "acme", "main-ledger").len(), 2);
    assert_eq!(
        store::contests(&root).len(),
        1,
        "the round sees the contest"
    );

    let alias = |authority: HostId| Alias {
        zone: "acme".to_owned(),
        ledger: "main-ledger".to_owned(),
        authority,
    };
    store::assign_aliases(&root, vec![alias(permits)]);
    assert!(
        decider(&root)
            .decide(&alice, None)
            .await
            .expect("decided")
            .decision,
        "the permitting authority's policy decides"
    );
    assert!(
        store::contests(&root).is_empty(),
        "the alias settles the pair"
    );
    assert_eq!(
        store::find(&root, "acme", "main-ledger")
            .expect("one")
            .identity
            .authority,
        Some(permits)
    );

    store::assign_aliases(&root, vec![alias(denies)]);
    assert!(
        !decider(&root)
            .decide(&alice, None)
            .await
            .expect("decided")
            .decision,
        "the other authority's policy decides, never the first by order"
    );

    store::assign_aliases(&root, vec![alias(HostId::from_bytes([0xcc; 16]))]);
    let refused = decider(&root)
        .decide(&alice, None)
        .await
        .expect_err("the named authority holds nothing under the names");
    assert_eq!(
        refused.code(),
        permguard_core::codes::pdp_native::LEDGER_NOT_SERVED
    );
    // The pair the alias does not assign is still contested.
    store::assign_aliases(
        &root,
        vec![Alias {
            ledger: "other-ledger".to_owned(),
            ..alias(permits)
        }],
    );
    assert_eq!(store::contested(&root, "acme", "main-ledger").len(), 2);
    // Nor does one of another zone, for the same ledger name.
    store::assign_aliases(
        &root,
        vec![Alias {
            zone: "other-zone".to_owned(),
            ..alias(permits)
        }],
    );
    assert_eq!(store::contested(&root, "acme", "main-ledger").len(), 2);
}

/// WP-6.6a: every decision says what became of its record — `disabled` with no log, `durable`
/// with the record's id and its Host position with one, on each boxcarred evaluation and never on
/// the batch's own context — and a request for a signed response is refused before anything is
/// decided or recorded while nothing signs one, a nonce the contract does not define refused as
/// what it is.
#[tokio::test]
async fn every_decision_names_its_evidence_and_a_nonce_is_refused_until_something_signs() {
    use permguard_languages::attestation::{Evidence, EvidenceMode, EvidenceStatus};

    let root = scratch("evidence-object").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );

    // No log: nothing promised, and the answer says so.
    let unlogged = decider(&root)
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("decided");
    let evidence = unlogged
        .context
        .as_ref()
        .and_then(|context| context.evidence.clone())
        .expect("the evidence");
    assert_eq!(evidence, Evidence::disabled());
    evidence
        .check(unlogged.decision)
        .expect("as the contract allows");

    // On the Host's log: the record's id, and where it sits.
    let host = host_log::HostStream::new("evidence-object-volume");
    let producer = host.producer();
    let log = Arc::new(host.log(&producer, host_log::LOOSE));
    let logged = Arc::new(
        Decider::new(
            root.clone(),
            Arc::new(Cache::new(64, 8 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        )
        .with_journal(
            Some(Arc::clone(&log) as Arc<dyn permguard_data_plane::decisions::DecisionRecorder>),
            subjects(),
            permguard_core::decisions::IncludeSection::default(),
        ),
    );
    let answered = logged
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("decided");
    let context = answered.context.expect("a context");
    let evidence = context.evidence.expect("the evidence");
    assert_eq!(
        (evidence.mode, evidence.status),
        (EvidenceMode::Required, EvidenceStatus::Durable)
    );
    assert_eq!(
        evidence.record_id, context.id,
        "one id, never a second authority"
    );
    evidence
        .check(answered.decision)
        .expect("as the contract allows");
    let position = evidence.position.expect("a durable position");
    let host_hex = host.host_hex();
    assert_eq!(position.host_id.hex(), host_hex);
    let resource = host_log::ledger(zone_id_of("acme"), ledger_id_of("main-ledger"));
    let records = host_log::records(&producer, &resource);
    let (sequence, record) = records.last().expect("the record");
    assert_eq!(position.sequence, sequence.to_string());
    assert_eq!(
        record["id"],
        json!(context.id),
        "the position holds that record"
    );
    assert_eq!(record["stream"]["instance"], json!(position.run));

    // A batch: each evaluation its own record, the batch none.
    let batch: wire::CheckRequest = serde_json::from_value(json!({
        "zone": "acme", "ledger": "main-ledger",
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "document", "id": "budget"},
        "action": {"name": "read"},
        "evaluations": [{"request_id": "one"}, {"request_id": "two"}],
    }))
    .expect("a batch");
    let answered = logged.decide(&batch, None).await.expect("decided");
    assert!(
        answered
            .context
            .as_ref()
            .is_some_and(|context| context.evidence.is_none()),
        "no record is of the batch"
    );
    let records = host_log::records(&producer, &resource);
    let evaluations = answered.evaluations.expect("each evaluation");
    assert_eq!(evaluations.len(), 2);
    for decision in evaluations {
        let evidence = decision
            .context
            .as_ref()
            .and_then(|context| context.evidence.clone())
            .expect("its evidence");
        evidence.check(decision.decision).expect("allowed");
        let sequence: u64 = evidence
            .position
            .expect("durable")
            .sequence
            .parse()
            .expect("decimal");
        let (_, record) = records
            .iter()
            .find(|(held, _)| *held == sequence)
            .expect("the record at that position");
        // Each evaluation's evidence names its own record, never its sibling's.
        assert_eq!(record["id"], json!(evidence.record_id), "{record}");
        assert_eq!(
            evidence.record_id,
            decision.context.and_then(|context| context.id)
        );
    }

    // A nonce: refused before anything is decided or recorded.
    let before = host_log::records(&producer, &resource).len();
    let mut signed = ask("acme", "main-ledger", "alice", "read");
    signed.request_nonce = Some("AAECAwQFBgcICQoLDA0ODw".to_owned());
    let refused = logged
        .decide(&signed, None)
        .await
        .expect_err("nothing signs");
    assert_eq!(refused.code(), "response_signing_unavailable");
    assert_eq!(refused.class(), permguard_core::ErrorClass::Unavailable);
    assert_eq!(
        host_log::records(&producer, &resource).len(),
        before,
        "nothing recorded for an answer that was never given"
    );
    // One the contract does not define is not a request for anything.
    signed.request_nonce = Some("AAECAwQFBgcICQoLDA0O".to_owned());
    let refused = logged.decide(&signed, None).await.expect_err("15 bytes");
    assert_eq!(refused.code(), "invalid_argument");
    assert_eq!(refused.class(), permguard_core::ErrorClass::Validation);

    // Over HTTP, the same refusal with its status.
    let (status, body, _) = surface::post(
        &root,
        "/access/v1/evaluation",
        json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "document", "id": "budget"},
            "action": {"name": "read"},
            "request_nonce": "AAECAwQFBgcICQoLDA0ODw",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "response_signing_unavailable", "{body}");
}

/// WP-6.6b: a signed native response, end to end, under a real `data.attest` ring.
mod signed_response {
    use super::*;

    use base64::Engine as _;
    use permguard_data_plane::authz::signing::{ResponseSigner, ResponseSigning};
    use permguard_languages::attestation::{Attestation, Payload};

    pub(super) const AUDIENCE: &str =
        "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/pep";
    pub(super) const NONCE: &str = "AAECAwQFBgcICQoLDA0ODw";
    pub(super) const NOW: i64 = 1_790_000_000;

    /// The Host's own signing of a response, at a fixed time so two transports sign alike.
    pub(super) struct RingSigner {
        pub(super) ring: Arc<permguard_host::keys::ring::Ring>,
        pub(super) refuses: bool,
    }

    impl ResponseSigner for RingSigner {
        fn sign(&self, payload: &[u8]) -> Result<Attestation, String> {
            if self.refuses {
                return Err("the ring is unavailable".to_owned());
            }
            let parts = permguard_host::composition::sign_jws::<
                permguard_host::composition::DecisionResponseV1,
            >(payload, self.ring.as_ref())
            .map_err(|error| error.to_string())?;
            Ok(Attestation {
                protected: parts.protected,
                payload: parts.payload,
                signature: parts.signature,
            })
        }

        fn now(&self) -> i64 {
            NOW
        }

        fn ready(&self) -> Result<(), String> {
            if self.refuses {
                return Err("the ring is unavailable".to_owned());
            }
            Ok(())
        }
    }

    pub(super) fn b64(part: &str) -> Vec<u8> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .expect("base64url")
    }

    /// Verifies `attestation` under `ring`'s published key, as a PEP would.
    pub(super) fn verified(
        attestation: &Attestation,
        ring: &permguard_host::keys::ring::Ring,
    ) -> Payload {
        use permguard_core::keys::PublicSet as _;
        let header: Value = serde_json::from_slice(&b64(&attestation.protected)).expect("JSON");
        let kid = header["kid"].as_str().expect("a kid").to_owned();
        assert_eq!(
            String::from_utf8(b64(&attestation.protected)).expect("UTF-8"),
            format!(r#"{{"alg":"EdDSA","kid":"{kid}","typ":"permguard.decision.response.v1"}}"#),
            "the closed JCS header"
        );
        let key = ring
            .public_keys()
            .expect("published")
            .into_iter()
            .find(|key| key.kid == kid)
            .expect("the key it names");
        permguard_objects::crypto::suite::Suite::Ed25519Sha256V1
            .verify(
                &b64(&key.x),
                format!("{}.{}", attestation.protected, attestation.payload).as_bytes(),
                &b64(&attestation.signature),
            )
            .expect("the signature verifies");
        let bytes = b64(&attestation.payload);
        permguard_stream::jcs::decode_canonical(&bytes).expect("the payload is JCS");
        let payload: Payload = serde_json::from_slice(&bytes).expect("the closed payload");
        payload.check().expect("every form exact");
        payload
    }

    pub(super) fn decider_signing(
        root: &Path,
        host: &host_log::HostStream,
        refuses: bool,
    ) -> Arc<Decider> {
        decider_signing_on(root, host, &host.producer(), refuses)
    }

    /// [`decider_signing`], its log appending to `producer`: the one a test counts records on.
    pub(super) fn decider_signing_on(
        root: &Path,
        host: &host_log::HostStream,
        producer: &Arc<permguard_stream::engine::Producer<permguard_decisions::stream::Codec>>,
        refuses: bool,
    ) -> Arc<Decider> {
        let log = Arc::new(host.log(producer, host_log::LOOSE));
        Arc::new(
            Decider::new(
                root.to_path_buf(),
                Arc::new(Cache::new(64, 8 * 1024 * 1024)),
                Metrics::none(),
                None,
                256,
            )
            .with_journal(
                Some(log as Arc<dyn permguard_data_plane::decisions::DecisionRecorder>),
                subjects(),
                permguard_core::decisions::IncludeSection::default(),
            )
            .with_response_signing(Some(ResponseSigning {
                signer: Arc::new(RingSigner {
                    ring: host.attest(),
                    refuses,
                }),
                validity: std::time::Duration::from_secs(300),
                clock_skew: std::time::Duration::from_secs(30),
            })),
        )
    }

    /// The asker a transport hands on: the authenticated caller, the digest of what it sent.
    fn asker(request: &wire::CheckRequest) -> permguard_data_plane::authz::decide::Asker {
        permguard_data_plane::authz::decide::Asker::of(Some(AUDIENCE.to_owned()), request)
    }

    fn signed_ask(body: Value) -> wire::CheckRequest {
        let mut body = body;
        body["request_nonce"] = json!(NONCE);
        serde_json::from_value(body).expect("a request")
    }

    #[tokio::test]
    async fn a_signed_response_binds_the_request_the_answer_and_the_policy_state() {
        let root = scratch("signed-response").join("mirrors");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest(&[("app", "cedar", false)], ">=0.0.0"),
            &[("app", vec![&CEDAR_READ], None)],
        );
        let host = host_log::HostStream::new("signed-response-volume");
        let decider = decider_signing(&root, &host, false);
        let request = signed_ask(json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "document", "id": "budget"},
            "action": {"name": "read"},
            "request_id": "r-1",
        }));
        let response = decider
            .decide_signed(&request, None, None, asker(&request))
            .await
            .expect("decided and signed");
        let attestation = response.attestation.clone().expect("signed");
        let payload = verified(&attestation, &host.attest());

        assert_eq!(
            payload.audience, AUDIENCE,
            "the authenticated caller, exactly"
        );
        assert_eq!(payload.request_nonce, NONCE);
        assert_eq!(payload.request_ids, vec![Some("r-1".to_owned())]);
        assert_eq!(
            payload.request_digest,
            permguard_languages::attestation::request_digest(&request).expect("a digest")
        );
        assert_eq!(
            payload.response_digest,
            permguard_languages::attestation::response_digest(&response).expect("a digest"),
            "the answer as sent, its attestation aside"
        );
        assert_eq!(payload.decision, response.decision);
        assert_eq!(
            Some(&payload.evidence),
            response
                .context
                .as_ref()
                .and_then(|context| context.evidence.as_ref())
        );
        assert_eq!(payload.policy.authority_host_id, AUTHORITY);
        assert_eq!(payload.policy.zone_id, zone_id_of("acme"));
        assert_eq!(payload.policy.ledger_id, ledger_id_of("main-ledger"));
        assert_eq!(payload.policy.reference, "main");
        assert_eq!(payload.policy.counter, "1");
        assert_eq!(payload.policy.profile, "default");
        assert!(payload.policy.commit.starts_with("sha256:"));
        assert_eq!(payload.issued_at, permguard_core::time::to_rfc3339(NOW));
        assert_eq!(
            payload.expires_at,
            permguard_core::time::to_rfc3339(NOW + 300)
        );

        // A batch: one id per evaluation, in order; its evidence the last evaluation's.
        let batch = signed_ask(json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "document", "id": "budget"},
            "action": {"name": "read"},
            "evaluations": [{"request_id": "one"}, {}],
        }));
        let answered = decider
            .decide_signed(&batch, None, None, asker(&batch))
            .await
            .expect("signed");
        let payload = verified(
            answered.attestation.as_ref().expect("signed"),
            &host.attest(),
        );
        assert_eq!(payload.request_ids, vec![Some("one".to_owned()), None]);
        assert_eq!(
            Some(&payload.evidence),
            answered
                .evaluations
                .as_ref()
                .and_then(|evaluations| evaluations
                    .last()
                    .and_then(|decision| decision.context.as_ref())
                    .and_then(|context| context.evidence.as_ref()))
        );

        // No nonce, no attestation.
        let mut plain = request.clone();
        plain.request_nonce = None;
        let answered = decider
            .decide_signed(&plain, None, None, asker(&plain))
            .await
            .expect("decided");
        assert!(answered.attestation.is_none());
    }

    #[tokio::test]
    async fn a_signature_that_cannot_be_made_refuses_the_answer_and_never_downgrades() {
        let root = scratch("signed-refusals").join("mirrors");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest(&[("app", "cedar", false)], ">=0.0.0"),
            &[("app", vec![&CEDAR_READ], None)],
        );
        let host = host_log::HostStream::new("signed-refusals-volume");
        let resource = host_log::ledger(zone_id_of("acme"), ledger_id_of("main-ledger"));
        let request = signed_ask(json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "document", "id": "budget"},
            "action": {"name": "read"},
        }));

        // Nobody authenticated to address it to: refused before anything is recorded.
        let producer = host.producer();
        let decider = decider_signing_on(&root, &host, &producer, false);
        // One decision recorded first, so a count that does not move means something.
        let mut plain = request.clone();
        plain.request_nonce = None;
        decider
            .decide_signed(&plain, None, None, Default::default())
            .await
            .expect("decided");
        assert!(!host_log::records(&producer, &resource).is_empty());
        let before = host_log::records(&producer, &resource).len();
        let refused = decider
            .decide_signed(
                &request,
                None,
                None,
                permguard_data_plane::authz::decide::Asker::default(),
            )
            .await
            .expect_err("no audience");
        assert_eq!(refused.code(), "response_signing_unavailable");
        assert_eq!(host_log::records(&producer, &resource).len(), before);

        // A ring that cannot sign now: refused before anything is recorded, never unsigned.
        let failing = decider_signing_on(&root, &host, &producer, true);
        let before = host_log::records(&producer, &resource).len();
        let refused = failing
            .decide_signed(&request, None, None, asker(&request))
            .await
            .expect_err("the ring refused");
        assert_eq!(refused.code(), "response_signing_unavailable");
        assert_eq!(refused.class(), permguard_core::ErrorClass::Unavailable);
        assert_eq!(host_log::records(&producer, &resource).len(), before);
        // No digest of what the caller sent: never recomputed from a body the transport touched.
        let refused = decider
            .decide_signed(
                &request,
                None,
                None,
                permguard_data_plane::authz::decide::Asker {
                    audience: Some(AUDIENCE.to_owned()),
                    request_digest: None,
                    digest_refused: None,
                    actor: None,
                    token_status: None,
                },
            )
            .await
            .expect_err("no digest");
        assert_eq!(refused.code(), "response_signing_unavailable");

        // BUG-0175: a payload the request digest cannot be taken over is the caller's: refused
        // `400` `value_unrepresentable`, naming why, never the plane's `503`; nothing recorded.
        let unrepresentable = signed_ask(json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "document", "id": "budget"},
            "action": {"name": "read"},
            "context": {"n": 9_007_199_254_740_993_u64},
        }));
        let before = host_log::records(&producer, &resource).len();
        let refused = decider
            .decide_signed(&unrepresentable, None, None, asker(&unrepresentable))
            .await
            .expect_err("a request no digest binds");
        assert_eq!(
            (refused.class(), refused.code()),
            (
                permguard_core::ErrorClass::Validation,
                "value_unrepresentable"
            )
        );
        assert_eq!(
            host_log::records(&producer, &resource).len(),
            before,
            "nothing recorded"
        );

        // A mirror pulled before it kept its head's authority signs nothing, refused unrecorded.
        let store = permguard_mirror::store::FsStore::new(
            permguard_data_plane::authz::store::find(&root, "acme", "main-ledger")
                .expect("located")
                .path,
        );
        let held = permguard_mirror::checkpoint::read(&store, "refs/main")
            .expect("reads")
            .expect("held");
        permguard_mirror::checkpoint::write(
            &store,
            "refs/main",
            &permguard_mirror::checkpoint::Checkpoint {
                authority_host_id: None,
                reference: None,
                ..held.clone()
            },
        )
        .expect("written");
        let older = decider_signing_on(&root, &host, &producer, false);
        let before = host_log::records(&producer, &resource).len();
        let refused = older
            .decide_signed(&request, None, None, asker(&request))
            .await
            .expect_err("no authority kept");
        assert_eq!(refused.code(), "response_signing_unavailable");
        assert_eq!(
            host_log::records(&producer, &resource).len(),
            before,
            "refused before anything is decided"
        );

        // An authority that is no Host's id: the checkpoint is corrupt, and the answer is refused
        // rather than signed with a malformed state.
        permguard_mirror::checkpoint::write(
            &store,
            "refs/main",
            &permguard_mirror::checkpoint::Checkpoint {
                authority_host_id: Some(HostId::from_bytes([0x15; 16])),
                reference: Some("main".to_owned()),
                ..held.clone()
            },
        )
        .expect("written");
        let path = permguard_data_plane::authz::store::find(&root, "acme", "main-ledger")
            .expect("located")
            .path
            .join("refs/main");
        let written = std::fs::read_to_string(&path).expect("the checkpoint reads");
        let malformed = written.replace(&HostId::from_bytes([0x15; 16]).hyphenated(), "NOT-A-UUID");
        assert_ne!(malformed, written);
        std::fs::write(&path, malformed).expect("written");
        let tampered = decider_signing_on(&root, &host, &producer, false);
        let refused = tampered
            .decide_signed(&request, None, None, asker(&request))
            .await
            .expect_err("not exact");
        assert_eq!(
            (refused.class(), refused.code()),
            (permguard_core::ErrorClass::Unavailable, "ledger_damaged")
        );
    }

    fn authenticated() -> Arc<permguard_core::authz::Actor> {
        Arc::new(permguard_core::authz::Actor::Authenticated(
            permguard_core::authz::ActorContext::new(
                permguard_core::authz::Principal::of_subject("https://authority.test", AUDIENCE)
                    .expect("a principal"),
                permguard_core::authz::Authentication::AccessToken,
                None,
            ),
        ))
    }

    fn authenticating(
        mut request: tonic::Request<()>,
    ) -> Result<tonic::Request<()>, tonic::Status> {
        request.extensions_mut().insert(authenticated());
        Ok(request)
    }

    /// Serves `decider` over gRPC on an ephemeral port, every caller authenticated as
    /// [`AUDIENCE`].
    fn serve_signed(decider: Arc<Decider>, boundary: Anonymising) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("the address");
        listener.set_nonblocking(true).expect("non-blocking");
        let api = permguard_data_plane_server::authz::grpc::PdpApi {
            authorization: permissive(),
            decider,
            disclosure: Disclosure::Full,
            base_url: format!("http://{address}"),
            describer: permguard_core::stages::Describer::detached("data-plane"),
        };
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("adopted");
                let incoming = async_stream::stream! {
                    loop {
                        match listener.accept().await {
                            Ok((stream, _)) => yield Ok(stream),
                            Err(error) => yield Err(error),
                        }
                    }
                };
                let _ = tonic::transport::Server::builder()
                    .add_service(
                        permguard_data_plane_server::v1::policy_decision_point_server::PolicyDecisionPointServer::with_interceptor(
                            api, boundary,
                        ),
                    )
                    .serve_with_incoming(incoming)
                    .await;
            });
        });
        format!("grpc://{address}")
    }

    /// BUG-0183: discovery offers a signed response exactly where a caller can be authenticated to
    /// address it to: on a listener that authenticates nobody, every signed request is refused
    /// `401`, so neither the capability nor an `optional` signing state is published there.
    #[tokio::test]
    async fn discovery_offers_signing_only_where_a_caller_can_be_authenticated() {
        let root = scratch("signed-discovery").join("mirrors");
        let host = host_log::HostStream::new("signed-discovery-volume");
        let producer = host.producer();
        let decider = decider_signing_on(&root, &host, &producer, false);
        let ask = |authenticates: Option<bool>| {
            let decider = Arc::clone(&decider);
            async move {
                let router = permguard_data_plane_server::authz::http::routes(http::Surface {
                    authorization: permissive(),
                    decider,
                    disclosure: Disclosure::Full,
                    base_url: "http://127.0.0.1:7443".to_owned(),
                    describer: permguard_core::stages::Describer::detached("data-plane"),
                })
                .into_router();
                let mut request = Request::builder()
                    .method("GET")
                    .uri("/.well-known/permguard-pdp-v1-configuration");
                if let Some(authenticates) = authenticates {
                    request = request
                        .extension(permguard_core::authz::ListenerAuthenticates(authenticates));
                }
                let response = router
                    .oneshot(request.body(Body::empty()).expect("the request builds"))
                    .await
                    .expect("answers");
                let bytes = response
                    .into_body()
                    .collect()
                    .await
                    .expect("the body")
                    .to_bytes();
                serde_json::from_slice::<Value>(&bytes).expect("JSON")
            }
        };
        let offered = |document: &Value| {
            document["capabilities"]
                .as_array()
                .expect("capabilities")
                .iter()
                .any(|held| held == permguard_core::domains::capability::PDP_V1_SIGNED_RESPONSE)
        };
        let nobody = ask(Some(false)).await;
        assert!(!offered(&nobody), "{nobody}");
        assert_eq!(nobody["response_signing"]["state"], "disabled", "{nobody}");
        let somebody = ask(Some(true)).await;
        assert!(offered(&somebody), "{somebody}");
        assert_eq!(
            somebody["response_signing"]["state"], "optional",
            "{somebody}"
        );
    }

    /// BUG-0183: where discovery offers no signed response, because the listener authenticates
    /// nobody, none is given, even for an actor that reached the plane authenticated: the nonce is
    /// refused `401` before anything is decided, and the same request without one is answered.
    #[test]
    fn a_listener_that_authenticates_nobody_signs_nothing() {
        let root = scratch("signed-clear-listener").join("mirrors");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest(&[("app", "cedar", false)], ">=0.0.0"),
            &[("app", vec![&CEDAR_READ], None)],
        );
        let host = host_log::HostStream::new("signed-clear-listener-volume");
        let decider = decider_signing(&root, &host, false);
        let ask = |body: Value| {
            let decider = Arc::clone(&decider);
            async move {
                let router = permguard_data_plane_server::authz::http::routes(http::Surface {
                    authorization: permissive(),
                    decider,
                    disclosure: Disclosure::Full,
                    base_url: "http://127.0.0.1:7443".to_owned(),
                    describer: permguard_core::stages::Describer::detached("data-plane"),
                })
                .into_router();
                let request = Request::builder()
                    .method("POST")
                    .uri("/access/v1/evaluation")
                    .header("content-type", "application/json")
                    .extension(authenticated())
                    .extension(permguard_core::authz::ListenerAuthenticates(false))
                    .body(Body::from(body.to_string()))
                    .expect("the request builds");
                let response = router.oneshot(request).await.expect("answers");
                let status = response.status();
                let bytes = response
                    .into_body()
                    .collect()
                    .await
                    .expect("the body")
                    .to_bytes();
                (
                    status,
                    serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
                )
            }
        };
        let mut body = json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "document", "id": "budget"},
            "action": {"name": "read"},
            "request_nonce": NONCE,
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let (status, refused) = runtime.block_on(ask(body.clone()));
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
        assert_eq!(refused["code"], "unauthenticated", "{refused}");
        body.as_object_mut()
            .expect("an object")
            .remove("request_nonce");
        let (status, answered) = runtime.block_on(ask(body));
        assert_eq!(status, StatusCode::OK, "{answered}");
        assert!(answered.get("attestation").is_none(), "{answered}");
    }

    async fn rest(
        decider: Arc<Decider>,
        actor: Arc<permguard_core::authz::Actor>,
        body: Value,
    ) -> (StatusCode, Value) {
        // The bare routes: the actor is the one this request carries, as an authentication
        // boundary would have attached it.
        let router = permguard_data_plane_server::authz::http::routes(http::Surface {
            authorization: permissive(),
            decider,
            disclosure: Disclosure::Full,
            base_url: "http://127.0.0.1:7443".to_owned(),
            describer: permguard_core::stages::Describer::detached("data-plane"),
        })
        .into_router();
        let request = Request::builder()
            .method("POST")
            .uri("/access/v1/evaluation")
            .header("content-type", "application/json")
            .header("x-request-id", "from-the-header")
            .extension(actor)
            .body(Body::from(body.to_string()))
            .expect("the request builds");
        let response = router.oneshot(request).await.expect("answers");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("the body")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Over REST and gRPC alike: an authenticated caller gets an attestation a PEP recomputes from
    /// what it sent and what it received — the header's request id never part of the request
    /// digest — and an anonymous one is refused `401` where this plane signs.
    #[test]
    fn both_transports_sign_what_the_caller_can_recompute_and_refuse_nobody() {
        let root = scratch("signed-transports").join("mirrors");
        provision(
            &root,
            "acme",
            "main-ledger",
            &manifest(&[("app", "cedar", false)], ">=0.0.0"),
            &[("app", vec![&CEDAR_READ], None)],
        );
        let host = host_log::HostStream::new("signed-transports-volume");
        let decider = decider_signing(&root, &host, false);
        let body = json!({
            "zone": "acme", "ledger": "main-ledger",
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "document", "id": "budget"},
            "action": {"name": "read"},
            "request_nonce": NONCE,
        });
        let sent: wire::CheckRequest = serde_json::from_value(body.clone()).expect("a request");
        let request_digest =
            permguard_languages::attestation::request_digest(&sent).expect("a digest");
        let recompute = |answer: &Value| {
            let mut unsigned = answer.clone();
            let attestation: Attestation =
                serde_json::from_value(unsigned["attestation"].clone()).expect("signed");
            unsigned
                .as_object_mut()
                .expect("an object")
                .remove("attestation");
            let payload = verified(&attestation, &host.attest());
            assert_eq!(
                payload.request_digest, request_digest,
                "what the caller sent"
            );
            assert_eq!(
                payload.response_digest,
                permguard_languages::attestation::response_value_digest(&unsigned)
                    .expect("a digest"),
                "what the caller received"
            );
            assert_eq!(payload.audience, AUDIENCE);
            payload
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let (status, over_rest) =
            runtime.block_on(rest(Arc::clone(&decider), authenticated(), body.clone()));
        assert_eq!(status, StatusCode::OK, "{over_rest}");
        let payload = recompute(&over_rest);
        assert_eq!(
            payload.request_ids,
            vec![Some("from-the-header".to_owned())],
            "the id the answer echoes, even from the header"
        );

        let client = permguard_client::pdp::client(
            &serve_signed(Arc::clone(&decider), authenticating as Anonymising),
            &permguard_client::TlsOptions::default(),
            Box::new(permguard_peer_client::narrate::Silent),
        )
        .expect("the endpoint parses");
        let over_grpc = client.evaluate(&body).expect("signed");
        recompute(&over_grpc);

        // And the verifier a PEP runs, on what each transport actually delivered (WP-6.6c).
        let keys = {
            use permguard_core::keys::PublicSet as _;
            host.attest().public_keys().expect("published")
        };
        let pep_verifies = |answer: &Value| {
            let mut nonces = permguard_client::attestation::Outstanding::default();
            nonces.issue(NONCE);
            permguard_client::attestation::verify(
                &serde_json::to_vec(&body).unwrap(),
                &serde_json::to_vec(answer).unwrap(),
                &keys,
                &permguard_client::attestation::Expectation {
                    audience: AUDIENCE,
                    now: NOW + 10,
                    validity_seconds: 300,
                    clock_skew_seconds: 30,
                    policy: None,
                },
                &mut nonces,
            )
            .unwrap_or_else(|refusal| panic!("{refusal}: {answer}"))
        };
        assert_eq!(pep_verifies(&over_rest).policy.authority_host_id, AUTHORITY);
        assert_eq!(pep_verifies(&over_grpc).policy.authority_host_id, AUTHORITY);

        // A batch over gRPC, a deny and a permit: what the client rebuilds still digests as signed.
        let mut batch = body.clone();
        batch["evaluations"] = json!([
            {"request_id": "denied", "action": {"name": "purge"}},
            {}
        ]);
        let sent_batch: wire::CheckRequest =
            serde_json::from_value(batch.clone()).expect("a batch");
        let over_grpc = client.evaluate(&batch).expect("signed");
        let mut unsigned = over_grpc.clone();
        let attestation: Attestation =
            serde_json::from_value(unsigned["attestation"].clone()).expect("signed");
        unsigned
            .as_object_mut()
            .expect("an object")
            .remove("attestation");
        let payload = verified(&attestation, &host.attest());
        assert_eq!(
            payload.request_digest,
            permguard_languages::attestation::request_digest(&sent_batch).expect("a digest")
        );
        assert_eq!(
            payload.response_digest,
            permguard_languages::attestation::response_value_digest(&unsigned).expect("a digest")
        );
        assert_eq!(payload.request_ids, vec![Some("denied".to_owned()), None]);
        assert_eq!(
            over_grpc["evaluations"][0]["decision"],
            json!(false),
            "{over_grpc}"
        );

        // Nobody authenticated over gRPC: `UNAUTHENTICATED`, as REST answers `401`.
        let anonymous = permguard_client::pdp::client(
            &serve_signed(Arc::clone(&decider), anonymous_interceptor as Anonymising),
            &permguard_client::TlsOptions::default(),
            Box::new(permguard_peer_client::narrate::Silent),
        )
        .expect("the endpoint parses");
        let refused = anonymous
            .evaluate(&body)
            .expect_err("nobody to address it to");
        assert_eq!(refused.reason, "unauthenticated", "{refused}");

        let (status, refused) = runtime.block_on(rest(
            decider,
            Arc::new(permguard_core::authz::Actor::Anonymous),
            body,
        ));
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
        assert_eq!(refused["code"], "unauthenticated", "{refused}");
    }
}

/// Holds every slot of `pool` with work that runs until the returned sender drops.
async fn hold_all(
    pool: &permguard_data_plane::blocking::Blocking,
) -> Vec<std::sync::mpsc::Sender<()>> {
    let mut releases = Vec::new();
    for _ in 0..pool.capacity() {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let pool = pool.clone();
        tokio::spawn(async move { pool.run(&[], move || held.recv().ok()).await });
        releases.push(release);
    }
    for _ in 0..400 {
        if pool.in_flight() == pool.capacity() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(pool.in_flight(), pool.capacity(), "every slot is held");
    releases
}

/// TS-3, P5 separate pools: evaluation and storage are bounded apart. With every evaluation slot
/// held, a decision is refused `evaluation_at_capacity` while the storage pool stays free; with every
/// storage slot held, the load is refused `load_at_capacity` and the evaluation pool is untouched.
/// Neither borrows the other's capacity, so neither can starve the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evaluation_and_storage_are_bounded_apart() {
    use permguard_data_plane::blocking::{Blocking, evaluation_pool};

    let root = scratch("pools").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ, &CEDAR_NOT_BOB], None)],
    );
    let evaluation = evaluation_pool(1, 0, Metrics::none());
    let storage = Blocking::new(2, Metrics::none());
    let decider = Arc::new(
        Decider::new(
            root.to_path_buf(),
            Arc::new(Cache::new(64, 8 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        )
        .with_blocking(storage.clone())
        .with_evaluation(evaluation.clone()),
    );
    let request = ask("acme", "main-ledger", "alice", "read");
    assert!(
        decider
            .decide(&request, None)
            .await
            .expect("both pools free")
            .decision
    );

    let releases = hold_all(&evaluation).await;
    let refused = decider
        .decide(&request, None)
        .await
        .expect_err("no evaluation slot and no queue");
    assert_eq!(refused.code(), "evaluation_at_capacity");
    assert_eq!(
        storage.in_flight(),
        0,
        "the load ran and returned its storage slot"
    );
    drop(releases);
    for _ in 0..400 {
        if evaluation.in_flight() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    let releases = hold_all(&storage).await;
    let refused = decider
        .decide(&request, None)
        .await
        .expect_err("no storage slot for the load");
    assert_eq!(refused.code(), "load_at_capacity");
    assert_eq!(
        evaluation.in_flight(),
        0,
        "the evaluation pool was not used"
    );
    drop(releases);
}

/// TS-3: decision records and the flush they wait on hold slots of their own. With every evidence
/// slot held, a `required` plane refuses the decision unrecorded — never answers it — while the
/// load and the evaluation it needed ran on their own pools and gave their slots back; a record
/// waiting for its flush can therefore never refuse the next request's load.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_wait_for_their_flush_on_slots_of_their_own() {
    use permguard_data_plane::blocking::{Blocking, evaluation_pool, evidence_pool};

    let root = scratch("evidence-pool").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ, &CEDAR_NOT_BOB], None)],
    );
    let spool = scratch("evidence-pool-spool");
    let journal = TestRecorder::open(
        &spool,
        WhenFull::Closed,
        Bounds {
            max_bytes: 64 * 1024 * 1024,
            max_age_secs: 3600,
        },
    )
    .expect("the journal opens");
    let storage = Blocking::new(2, Metrics::none());
    let evaluation = evaluation_pool(2, 0, Metrics::none());
    let evidence = evidence_pool(1, Metrics::none());
    let decider = Arc::new(
        Decider::new(
            root.to_path_buf(),
            Arc::new(Cache::new(64, 8 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        )
        .with_journal(
            Some(Arc::new(journal)),
            subjects(),
            permguard_core::decisions::IncludeSection::default(),
        )
        .with_blocking(storage.clone())
        .with_evaluation(evaluation.clone())
        .with_evidence(evidence.clone()),
    );
    let request = ask("acme", "main-ledger", "alice", "read");
    assert!(
        decider
            .decide(&request, None)
            .await
            .expect("every pool free: decided and recorded")
            .decision
    );

    let releases = hold_all(&evidence).await;
    let refused = decider
        .decide(&request, None)
        .await
        .expect_err("no evidence slot: refused, never answered unrecorded");
    assert_eq!(refused.code(), "decision_unrecordable");
    assert_eq!(
        (storage.in_flight(), evaluation.in_flight()),
        (0, 0),
        "the load and the evaluation ran on their own pools and gave their slots back"
    );
    drop(releases);
}

/// TS-4, storage latency: every flush of the Host's decision stream takes 50 ms. Sixteen decisions
/// at once under `required` evidence, four evidence slots: each is answered only once its record
/// is durable, or refused `decision_unrecordable` — none is answered unrecorded — and the answered
/// ones are exactly the records the stream holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_disk_delays_or_refuses_decisions_and_never_answers_one_unrecorded() {
    use permguard_core::fault::{Fault, inject};
    use permguard_data_plane::blocking::evidence_pool;

    let host = host_log::HostStream::new("slow-disk");
    let producer = host.producer();
    let log = host.log(&producer, host_log::LOOSE);
    let _slow = inject(
        host.root(),
        Fault::SlowFsync {
            delay: std::time::Duration::from_millis(50),
        },
    );
    let root = scratch("slow-disk-mirrors").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ, &CEDAR_NOT_BOB], None)],
    );
    let decider = Arc::new(
        Decider::new(
            root.to_path_buf(),
            Arc::new(Cache::new(64, 8 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        )
        .with_journal(
            Some(Arc::new(log)),
            subjects(),
            permguard_core::decisions::IncludeSection::default(),
        )
        .with_evidence(evidence_pool(4, Metrics::none())),
    );
    let mut asked = Vec::new();
    for _ in 0..16 {
        let decider = Arc::clone(&decider);
        asked.push(tokio::spawn(async move {
            let request = ask("acme", "main-ledger", "alice", "read");
            let started = std::time::Instant::now();
            let answer = decider.decide(&request, None).await;
            (answer, started.elapsed())
        }));
    }
    let (mut answered, mut refused) = (0, 0);
    for asked in asked {
        let (answer, took) = asked.await.expect("joins");
        match answer {
            Ok(answer) => {
                assert!(answer.decision);
                assert!(
                    took >= std::time::Duration::from_millis(50),
                    "answered in {took:?}, before a 50 ms flush could have settled its record"
                );
                answered += 1;
            }
            Err(error) => {
                assert_eq!(error.code(), "decision_unrecordable", "{error}");
                refused += 1;
            }
        }
    }
    assert_eq!(answered + refused, 16);
    assert!(
        answered >= 4,
        "the four evidence slots answered: {answered}"
    );
    let resource = host_log::ledger(zone_id_of("acme"), ledger_id_of("main-ledger"));
    let decisions = host_log::records(&producer, &resource)
        .iter()
        .filter(|(_, record)| record["kind"] == "decision")
        .count();
    assert_eq!(
        decisions, answered,
        "every answered decision has its record, and nothing refused left one"
    );
}

/// BUG-0430: the Host's volume fills. The decision whose record cannot be written is refused
/// `decision_unrecordable`, and so is every later one, while the log says it records none, what
/// holds the plane's readiness. Once the volume has room again the log's own measure resumes the
/// stream, without a restart: the next decision is answered and recorded at the sequence that
/// follows the last durable record, after the marker the refused write lost, and the stream holds
/// exactly the answered decisions in one verifiable chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_volume_refuses_decisions_until_it_has_room_and_then_records_every_one() {
    use permguard_core::fault::{Fault, inject};

    let host = host_log::HostStream::new("full-volume");
    let producer = host.producer();
    let log = Arc::new(host.log(&producer, host_log::LOOSE));
    let root = scratch("full-volume-mirrors").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ, &CEDAR_NOT_BOB], None)],
    );
    let decider = Decider::new(
        root.to_path_buf(),
        Arc::new(Cache::new(64, 8 * 1024 * 1024)),
        Metrics::none(),
        None,
        256,
    )
    .with_journal(
        Some(Arc::clone(&log) as Arc<dyn permguard_data_plane::decisions::DecisionRecorder>),
        subjects(),
        permguard_core::decisions::IncludeSection::default(),
    );
    let request = ask("acme", "main-ledger", "alice", "read");
    assert!(
        decider
            .decide(&request, None)
            .await
            .expect("answered")
            .decision
    );
    let resource = host_log::ledger(zone_id_of("acme"), ledger_id_of("main-ledger"));
    // A new run: the next decision is preceded by its marker, which the full volume refuses too.
    producer.rollover(&resource, None).expect("rolled over");

    {
        let _full = inject(host.root(), Fault::DiskFull { remaining_bytes: 0 });
        for _ in 0..2 {
            let refused = decider
                .decide(&request, None)
                .await
                .expect_err("nothing answered unrecorded");
            assert_eq!(refused.code(), "decision_unrecordable", "{refused}");
            log.measure();
            assert!(
                log.unrecordable()
                    .is_some_and(|reason| reason.contains("store_unavailable")),
                "readiness held: {:?}",
                log.unrecordable()
            );
        }
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while log.unrecordable().is_some() {
        assert!(
            std::time::Instant::now() < deadline,
            "the stream never resumed once the volume had room"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        log.measure();
    }
    let answered = decider
        .decide(&request, None)
        .await
        .expect("answered again");
    assert!(answered.decision);
    assert!(
        decider
            .decide(&request, None)
            .await
            .expect("answered")
            .decision
    );

    let records = host_log::records(&producer, &resource);
    let kinds: Vec<(u64, &str)> = records
        .iter()
        .map(|(seq, record)| (*seq, record["kind"].as_str().unwrap_or_default()))
        .collect();
    assert_eq!(
        kinds,
        [(1, "marker"), (2, "decision"), (3, "decision")],
        "the run's marker written again, then the answered decisions, nothing refused"
    );
    permguard_decisions::chain::verify(
        &records
            .into_iter()
            .map(|(_, value)| value)
            .collect::<Vec<_>>(),
        None,
    )
    .expect("one chain");
}

/// BUG-0430: the Host's volume is full before the plane's first decision, so its stream, whose
/// directory and journal exist, cannot open its run: its `RUN_OPEN` is refused. The decision is refused `decision_unrecordable`, and the log says it records
/// none, what holds the plane's readiness. Once the volume has room the log's own measure resumes
/// it without a restart: the decisions are answered and recorded in one run from its marker, and
/// the volume reopens without corruption, the next process going on in the same chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_full_before_the_first_decision_records_once_it_has_room_and_reopens() {
    use permguard_core::fault::{Fault, inject};

    let host = host_log::HostStream::new("full-before-genesis");
    let root = scratch("full-before-genesis-mirrors").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ, &CEDAR_NOT_BOB], None)],
    );
    let decider_on = |log: &Arc<permguard_data_plane::decisions::HostLog>| {
        Decider::new(
            root.to_path_buf(),
            Arc::new(Cache::new(64, 8 * 1024 * 1024)),
            Metrics::none(),
            None,
            256,
        )
        .with_journal(
            Some(Arc::clone(log) as Arc<dyn permguard_data_plane::decisions::DecisionRecorder>),
            subjects(),
            permguard_core::decisions::IncludeSection::default(),
        )
    };
    let request = ask("acme", "main-ledger", "alice", "read");
    let resource = host_log::ledger(zone_id_of("acme"), ledger_id_of("main-ledger"));
    let producer = host.producer();
    let log = Arc::new(host.log(&producer, host_log::LOOSE));
    let decider = decider_on(&log);
    // The stream opened, as an earlier process left it, and no run in it yet.
    producer
        .measure_pressure(
            &resource,
            permguard_stream::engine::PressureBounds {
                max_bytes: u64::MAX,
                max_age_secs: u64::MAX,
            },
        )
        .expect("measured");
    assert!(producer.state(&resource).expect("read").is_none());
    // The round that measures every stream spent: what follows is the plane's ordinary cadence.
    log.measure();

    {
        let _full = inject(host.root(), Fault::DiskFull { remaining_bytes: 0 });
        for _ in 0..2 {
            let refused = decider
                .decide(&request, None)
                .await
                .expect_err("nothing answered unrecorded");
            assert_eq!(refused.code(), "decision_unrecordable", "{refused}");
            log.measure();
            assert!(
                log.unrecordable()
                    .is_some_and(|reason| reason.contains("store_unavailable")),
                "readiness held: {:?}",
                log.unrecordable()
            );
        }
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while log.unrecordable().is_some() {
        assert!(
            std::time::Instant::now() < deadline,
            "the stream never resumed once the volume had room"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        log.measure();
    }
    for _ in 0..2 {
        assert!(
            decider
                .decide(&request, None)
                .await
                .expect("answered")
                .decision
        );
    }
    let kinds = |records: &[(u64, Value)]| -> Vec<(u64, String)> {
        records
            .iter()
            .map(|(seq, record)| (*seq, record["kind"].as_str().unwrap_or_default().to_owned()))
            .collect()
    };
    let records = host_log::records(&producer, &resource);
    assert_eq!(
        kinds(&records),
        [
            (1, "marker".to_owned()),
            (2, "decision".to_owned()),
            (3, "decision".to_owned())
        ],
        "one run from its marker, nothing refused"
    );

    // The next process on the same volume: the run reopens as it was, and goes on.
    drop(decider);
    drop(log);
    drop(producer);
    let producer = host.producer();
    let log = Arc::new(host.log(&producer, host_log::LOOSE));
    let decider = decider_on(&log);
    assert!(
        decider
            .decide(&request, None)
            .await
            .expect("answered after the restart")
            .decision
    );
    let records = host_log::records(&producer, &resource);
    assert_eq!(
        kinds(&records),
        [
            (1, "marker".to_owned()),
            (2, "decision".to_owned()),
            (3, "decision".to_owned()),
            (4, "marker".to_owned()),
            (5, "decision".to_owned())
        ]
    );
    permguard_decisions::chain::verify(
        &records
            .into_iter()
            .map(|(_, value)| value)
            .collect::<Vec<_>>(),
        None,
    )
    .expect("one chain across the restart");
}

/// TS-4: a decision's whole path runs inside the no-network scope — its record too, written on the
/// evidence pool's thread. A recorder that looks finds itself on the decision path, so a network
/// call it made would be refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decision_records_its_evidence_on_the_decision_path() {
    use permguard_data_plane::decisions::{Decided, DecisionRecorder, Written};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Looking(Arc<AtomicBool>);
    impl DecisionRecorder for Looking {
        fn record(&self, _decided: &Decided<'_>) -> Result<Written, String> {
            unreachable!("the decision path records located")
        }
        fn record_located(
            &self,
            _decided: &Decided<'_>,
        ) -> Result<(Written, Option<permguard_languages::attestation::Position>), String> {
            self.0
                .store(permguard_core::egress::on_decision_path(), Ordering::SeqCst);
            Ok((Written::Recorded { seq: 1 }, None))
        }
        fn refuses_unrecorded(&self) -> bool {
            true
        }
    }

    let root = scratch("egress-scope").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ, &CEDAR_NOT_BOB], None)],
    );
    let looked = Arc::new(AtomicBool::new(false));
    let decider = Decider::new(
        root.to_path_buf(),
        Arc::new(Cache::new(64, 8 * 1024 * 1024)),
        Metrics::none(),
        None,
        256,
    )
    .with_journal(
        Some(Arc::new(Looking(Arc::clone(&looked)))),
        subjects(),
        permguard_core::decisions::IncludeSection::default(),
    );
    let answer = decider
        .decide(&ask("acme", "main-ledger", "alice", "read"), None)
        .await
        .expect("decided and recorded");
    assert!(answer.decision);
    assert!(
        looked.load(Ordering::SeqCst),
        "the record was written outside the decision path's scope"
    );
    assert!(
        !permguard_core::egress::on_decision_path(),
        "and the scope ended with the decision"
    );
}

/// WP-12.3: a Data Plane caller acting by an access token is decided by the token alone, its
/// scopes' operations and selectors, over the real decision route; nothing is public.
#[tokio::test]
async fn a_token_caller_evaluates_within_its_scope_and_targets_alone() {
    use permguard_core::authz::{
        Actor, ActorContext, AuthorizationDetail, Principal, Selector, TokenGrant,
    };

    let root = scratch("token-caller").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = decider(&root);
    let actor = |scope: &str, target: &str| {
        Arc::new(Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(
                "https://authority.test",
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing",
            )
            .expect("a principal"),
            TokenGrant {
                tenant: None,
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard".to_owned(),
                confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                details: vec![AuthorizationDetail {
                    actions: std::iter::once(scope.to_owned()).collect(),
                    selector: Selector::parse(target).expect("a selector"),
                }],
                jti: "j".to_owned(),
                list_uri: "https://authority.example/authority/v1/status-lists/l".to_owned(),
                list_iat: 1,
                list_digest: [0; 32],
                list_index: 0,
            },
        )))
    };
    let ask = |actor: Arc<Actor>| {
        let router = permguard_data_plane_server::authz::http::routes(http::Surface {
            authorization: Arc::new(permguard_host::composition::Authorization::closed()),
            decider: Arc::clone(&decider),
            disclosure: Disclosure::Full,
            base_url: "http://127.0.0.1:7443".to_owned(),
            describer: permguard_core::stages::Describer::detached("data-plane"),
        })
        .into_router();
        async move {
            let request = Request::builder()
                .method("POST")
                .uri("/access/v1/evaluation")
                .header("content-type", "application/json")
                .extension(actor)
                .body(Body::from(
                    json!({
                        "zone": "acme", "ledger": "main-ledger",
                        "subject": {"type": "user", "id": "alice"},
                        "resource": {"type": "document", "id": "budget"},
                        "action": {"name": "read"},
                    })
                    .to_string(),
                ))
                .expect("the request builds");
            router.oneshot(request).await.expect("answers").status()
        }
    };
    let zone = uuid_of("acme");
    assert_eq!(
        ask(actor("decision.evaluate", "plane/data/*")).await,
        StatusCode::OK
    );
    assert_eq!(
        ask(actor(
            "decision.evaluate",
            &format!("plane/data/tenant/platform/profile/native/zone/{zone}/*")
        ))
        .await,
        StatusCode::OK,
        "a target of the ledger's zone"
    );
    assert_eq!(
        ask(actor("event.submit", "plane/data/*")).await,
        StatusCode::FORBIDDEN,
        "outside the token's scope"
    );
    assert_eq!(
        ask(actor(
            "decision.evaluate",
            &format!(
                "plane/data/tenant/platform/profile/native/zone/{}/*",
                uuid_of("other")
            )
        ))
        .await,
        StatusCode::FORBIDDEN,
        "outside the token's selector"
    );
}

/// A ledger applied and not mirrored yet answers a token covering the tenant's native resources
/// `ledger_not_served`, word for word what the anonymous caller of a public grant gets, never a
/// `forbidden` that reads as a missing permission; a token scoped to one zone still gets
/// `forbidden`, the same for a ledger this Plane does not serve as for one it serves outside the
/// scope.
#[tokio::test]
async fn a_ledger_not_served_yet_is_not_found_to_a_token_covering_the_tenant() {
    use permguard_core::authz::operations::DECISION_EVALUATE;
    use permguard_core::authz::{
        Actor, ActorContext, AuthorizationDetail, Principal, Selector, TokenGrant,
    };
    use permguard_host::authz::PublicGrant;
    use permguard_host::composition::Authorization;

    let root = scratch("token-not-served").join("mirrors");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest(&[("app", "cedar", false)], ">=0.0.0"),
        &[("app", vec![&CEDAR_READ], None)],
    );
    let decider = decider(&root);
    let token = |target: &str| {
        Arc::new(Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(
                "https://authority.test",
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/administrator",
            )
            .expect("a principal"),
            TokenGrant {
                tenant: None,
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard".to_owned(),
                confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                details: vec![AuthorizationDetail {
                    actions: std::iter::once(DECISION_EVALUATE.to_owned()).collect(),
                    selector: Selector::parse(target).expect("a selector"),
                }],
                jti: "j".to_owned(),
                list_uri: "https://authority.example/authority/v1/status-lists/l".to_owned(),
                list_iat: 1,
                list_digest: [0; 32],
                list_index: 0,
            },
        )))
    };
    let ask = |authorization: Authorization, actor: Arc<Actor>, ledger: &str| {
        let router = permguard_data_plane_server::authz::http::routes(http::Surface {
            authorization: Arc::new(authorization),
            decider: Arc::clone(&decider),
            disclosure: Disclosure::Full,
            base_url: "http://127.0.0.1:7443".to_owned(),
            describer: permguard_core::stages::Describer::detached("data-plane"),
        })
        .into_router();
        let request = Request::builder()
            .method("POST")
            .uri("/access/v1/evaluation")
            .header("content-type", "application/json")
            .extension(actor)
            .body(Body::from(
                json!({
                    "zone": "acme", "ledger": ledger,
                    "subject": {"type": "user", "id": "alice"},
                    "resource": {"type": "document", "id": "budget"},
                    "action": {"name": "read"},
                })
                .to_string(),
            ))
            .expect("the request builds");
        async move {
            let answer = router.oneshot(request).await.expect("answers");
            let status = answer.status();
            let body = answer
                .into_body()
                .collect()
                .await
                .expect("the body reads")
                .to_bytes();
            (
                status,
                serde_json::from_slice::<Value>(&body).expect("a JSON body"),
            )
        }
    };
    let public = || {
        Authorization::public_only(&[PublicGrant::new(
            &[DECISION_EVALUATE],
            Selector::parse("plane/data/*").expect("a selector"),
        )])
    };

    let (status, anonymous) = ask(public(), Arc::new(Actor::Anonymous), "new-ledger").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(anonymous["code"], json!("ledger_not_served"));
    let native = token("plane/data/tenant/platform/profile/native/*");
    let (status, tokened) = ask(Authorization::closed(), Arc::clone(&native), "new-ledger").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        tokened, anonymous,
        "the anonymous caller's answer, word for word"
    );
    let (status, decided) = ask(Authorization::closed(), native, "main-ledger").await;
    assert_eq!(status, StatusCode::OK, "{decided}");

    let zone = token(&format!(
        "plane/data/tenant/platform/profile/native/zone/{}/*",
        uuid_of("other")
    ));
    let (status, unserved) = ask(Authorization::closed(), Arc::clone(&zone), "new-ledger").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(unserved["code"], json!("forbidden"));
    let (status, outside) = ask(Authorization::closed(), zone, "main-ledger").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(unserved, outside, "nothing told of what this Plane serves");
}

/// BUG-0012: over gRPC a stated profile is a stated profile, even empty: it is refused
/// `profile_unknown` naming the ledger's profiles, as over HTTP, and only an absent one is
/// `default`.
#[tokio::test]
async fn an_empty_profile_over_grpc_is_refused_naming_the_ledgers_profiles() {
    use permguard_data_plane_server::authz::grpc::PdpApi;
    use permguard_data_plane_server::v1::policy_decision_point_server::PolicyDecisionPoint as _;

    let root = scratch("grpc-empty-profile").join("mirrors");
    let manifest = manifest(&[("app", "cedar", false)], ">=0.0.0");
    provision(
        &root,
        "acme",
        "main-ledger",
        &manifest,
        &[("app", vec![&CEDAR_READ], None)],
    );
    let api = PdpApi {
        authorization: permissive(),
        decider: decider(&root),
        disclosure: Disclosure::Full,
        base_url: "http://127.0.0.1:7443".to_owned(),
        describer: permguard_core::stages::Describer::detached("data-plane"),
    };
    let asked = |profile: Option<&str>| permguard_data_plane_server::v1::EvaluateRequest {
        zone: "acme".to_owned(),
        ledger: "main-ledger".to_owned(),
        profile: profile.map(str::to_owned),
        subject: Some(permguard_data_plane_server::v1::Entity {
            r#type: "user".to_owned(),
            id: "alice".to_owned(),
            properties: None,
        }),
        resource: Some(permguard_data_plane_server::v1::Entity {
            r#type: "document".to_owned(),
            id: "budget".to_owned(),
            properties: None,
        }),
        action: Some(permguard_data_plane_server::v1::Action {
            name: "read".to_owned(),
            properties: None,
        }),
        ..Default::default()
    };

    for empty in ["", "  "] {
        let refused = api
            .evaluate(anonymous_request(asked(Some(empty))))
            .await
            .expect_err("a stated empty profile is refused");
        let code = refused
            .metadata()
            .get(permguard_core::GRPC_ERROR_CODE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        assert_eq!(code, "profile_unknown", "{empty:?}: {}", refused.message());
        assert!(
            refused.message().contains("it declares: default"),
            "{empty:?}: {}",
            refused.message()
        );
    }
    let answered = api
        .evaluate(anonymous_request(asked(None)))
        .await
        .expect("an absent profile is `default`")
        .into_inner();
    assert!(answered.decision, "and `default` permits reading");
}

/// What the mirror at `path`'s coordinator `authority` confirmed of its fences in a round of this
/// boot just now, as a synchronization round keeps it: this test feeds the volume itself.
fn confirm_fences(path: &std::path::Path, authority: HostId) {
    let root = path
        .ancestors()
        .nth(6)
        .expect("a mirror lives at <root>/tenants/<tenant>/zones/<zone>/ledgers/<ledger>");
    permguard_mirror::fences::write(
        root,
        authority,
        &permguard_mirror::fences::Held::confirmed(Vec::new(), permguard_core::time::unix_now()),
    )
    .expect("the fences are kept");
}
