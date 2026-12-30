// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The whole developer flow, end to end, against an in-process server
//! engine: init → author (Cedar + Rego) → plan → apply, then a second
//! workspace clones, pulls, edits, applies, and the first converges.

use std::path::PathBuf;

use base64::Engine as _;
use permguard_core::identifier::{HostId, LedgerId, ZoneId};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};

use permguard_cli::engine::remote::{RefAnswer, Remote};
use permguard_cli::engine::{FsStore, Store, Workspace};
use permguard_control_plane::engine::{Engine, EngineError, EngineLimits, LedgerIdentity};
use permguard_control_plane::store::{FileObjectStore, LedgerStore as _};
use permguard_notp::*;
use permguard_objects::statement::SignedHead;

/// An in-process remote: the very server engine, one signing key, a JWKS.
struct EngineRemote {
    store: FileObjectStore,
    key: Ed25519KeyPair,
    /// What this simulated deployment has opted into, so a test can be a plane that has *not*.
    enabled: permguard_languages::registry::Enabled,
    /// The one ledger this remote serves — what `resolve` answers, whatever names it is asked.
    identity: LedgerIdentity,
    /// The mutation transaction its ref updates run in (WP-7.12).
    mutations: permguard_host::composition::MutationHandle,
    /// The ref and head a re-home imported, as the ledger's provenance names them (BUG-0185).
    imported: Option<(String, String)>,
}

impl EngineRemote {
    fn new(tag: &str) -> Self {
        Self::for_ledger(tag, LedgerId::from_bytes([0xc3; 16]))
    }

    /// The same plane, serving a different ledger: two of these are two ledgers of one zone.
    fn for_ledger(tag: &str, ledger_id: LedgerId) -> Self {
        let dir = std::env::temp_dir().join(format!("pg-ws-remote-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Self {
            store: FileObjectStore::new(dir.join("ledger")),
            mutations: permguard_control_plane::store::testing::offline_ref_mutations(
                &dir.join("volume"),
            )
            .expect("a mutation transaction opens"),
            key: Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
            enabled: permguard_languages::registry::Enabled::everything(),
            identity: LedgerIdentity {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone_id: ZoneId::from_bytes([0xb1; 16]),
                ledger_id,
            },
            imported: None,
        }
    }

    /// The same plane, with the provisional runtimes it has not turned on.
    fn without_dogwood(tag: &str) -> Self {
        Self {
            enabled: permguard_languages::registry::Enabled::stable_only(),
            ..Self::new(tag)
        }
    }

    fn engine(&self) -> Engine<'_> {
        Engine {
            store: &self.store,
            authority: HostId::from_bytes([0x11; 16]),
            // The test key is the `control.attest` set at epoch 1, the set its statements name.
            ring: (
                1,
                permguard_client::verify::key_set_digest_of(&published(&self.key), 1)
                    .expect("the test set digests"),
            ),
            caller: "tester".into(),
            mutations: &self.mutations,
            transfer: permguard_control_plane::engine::TransferPolicy {
                ttl: std::time::Duration::from_secs(900),
                grace: std::time::Duration::from_secs(3600),
            },
            identity: self.identity.clone(),
            limits: EngineLimits {
                max_batch_bytes: 8 * 1024 * 1024,
                max_batch_objects: 3, // deliberately tiny: exercise batching
                max_push_objects: 10_000,
                max_push_bytes: 64 * 1024 * 1024,
                ledger_quota_bytes: 256 * 1024 * 1024,
            },
            enabled: self.enabled.clone(),
            clock: &permguard_core::time::SystemClock,
        }
    }

    fn signer(
        &self,
    ) -> impl Fn(&permguard_objects::statement::HeadStatement) -> Result<Vec<u8>, EngineError> + '_
    {
        move |statement| {
            SignedHead::sign(statement, &self.key, kid_of(&self.key).as_bytes())
                .map(|signed| signed.encode().expect("it encodes"))
                .map_err(|error| EngineError::Internal {
                    detail: error.to_string(),
                })
        }
    }
}

/// The `kid` `key` is published under in the `control.attest` ring.
fn kid_of(key: &Ed25519KeyPair) -> String {
    use permguard_objects::crypto::{suite::Suite, thumbprint};
    thumbprint::kid(
        permguard_host::keys::ring::testing::CONTROL_ATTEST,
        &thumbprint::jwk_thumbprint(Suite::Ed25519Sha256V1, key.public_key().as_ref())
            .expect("a thumbprint"),
    )
}

/// `key` published as the one key of the `control.attest` set, under its thumbprint, as a
/// Control Plane publishes its ring.
fn published(key: &Ed25519KeyPair) -> Vec<u8> {
    let kid = kid_of(key);
    let public = key.public_key().as_ref();
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public);
    format!(
        r#"{{"keys":[{{"kid":"{kid}","kty":"OKP","crv":"Ed25519","x":"{x}","alg":"EdDSA","use":"sig"}}]}}"#
    )
    .into_bytes()
}

impl Remote for EngineRemote {
    fn resolve(&self, _zone: &str, _ledger: &str) -> Result<(ZoneId, LedgerId), String> {
        Ok((self.identity.zone_id, self.identity.ledger_id))
    }

    fn keyring(&self) -> Result<Vec<u8>, String> {
        Ok(published(&self.key))
    }

    fn get_ref(&self, r#ref: &str) -> Result<Option<RefAnswer>, String> {
        let signer = self.signer();
        match self.engine().get_ref(r#ref, &signer) {
            Ok((state, statement)) => Ok(Some(RefAnswer {
                head: state.head.to_string(),
                counter: state.counter,
                statement,
                ref_digest: state.ref_digest().map_err(|e| e.to_string())?.to_string(),
            })),
            Err(EngineError::NotFound { .. }) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    fn negotiate_push(
        &self,
        request: &NegotiatePushRequest,
    ) -> Result<NegotiatePushResponse, String> {
        self.engine()
            .negotiate_push(request)
            .map_err(|e| e.to_string())
    }

    fn upload(&self, request: &UploadObjectsRequest) -> Result<UploadObjectsResponse, String> {
        self.engine().upload(request).map_err(|e| e.to_string())
    }

    fn commit_push(&self, request: &CommitPushRequest) -> Result<CommitPushResponse, String> {
        let signer = self.signer();
        self.engine()
            .commit_push(request, &signer)
            .map_err(|e| e.to_string())
    }

    fn negotiate_pull(
        &self,
        request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse, String> {
        let signer = self.signer();
        self.engine()
            .negotiate_pull(request, &signer)
            .map_err(|e| e.to_string())
    }

    fn fetch(&self, request: &FetchObjectsRequest) -> Result<FetchObjectsResponse, String> {
        self.engine().fetch(request).map_err(|e| e.to_string())
    }

    fn imported_head(&self, r#ref: &str) -> Result<Option<String>, String> {
        Ok(self
            .imported
            .as_ref()
            .filter(|(named, _)| named == r#ref)
            .map(|(_, head)| head.clone()))
    }
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pg-ws-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const CEDAR: &str = r#"@alias("billing-ro")
permit (
    principal in Group::"finance",
    action == Action::"read",
    resource
);
"#;

const REGO: &str = r#"# METADATA
# custom:
#   alias: gateway-routes
package gateway.routes

import rego.v1

default allow := false

allow if {
    input.subject.type == "user"
    input.action.name == "read"
}
"#;

#[test]
fn the_whole_developer_flow() {
    let remote = EngineRemote::new("flow");

    // ---- author one: init, write Cedar and Rego, checkout, apply ----
    let dir_a = scratch("author-a");
    let store_a = FsStore::new(&dir_a);
    let ws_a = Workspace::open(&store_a);
    ws_a.init("acme-authz", &["cedar", "rego"]).unwrap();

    // An unsupported language is an error, listing the built-ins.
    let bad = Workspace::open(&FsStore::new(scratch("bad-lang"))).init("x", &["prolog"]);
    assert!(bad.unwrap_err().to_string().contains("cedar"));

    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();

    let mut config = ws_a.config().unwrap();
    config.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    ws_a.save_config(&config).unwrap();

    // Checkout binds the ledger (resolving names to GUIDs) — the ref does not exist yet, so the
    // ledger is bound empty and there is nothing to pull.
    let checkout = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(checkout.expect("an empty ledger is bound").counter, 0);

    // Plan: two creates, one per language.
    let (_, plan) = ws_a.plan().unwrap();
    assert_eq!(plan.actions.len(), 2);

    // Apply: pushes, counter 1.
    let applied = ws_a
        .apply(&remote, "alice@acme.com", "first policies")
        .unwrap();
    assert_eq!(applied.counter, 1);
    assert!(
        applied.uploaded >= 5,
        "blobs, trees, manifest, commit travelled"
    );

    // Idempotent second apply: nothing to do.
    let again = ws_a.apply(&remote, "alice@acme.com", "noop").unwrap();
    assert_eq!(again.counter, 1);
    assert_eq!(again.uploaded, 0);

    // ---- author two: clone (checkout into an empty workspace), edit, apply ----
    let dir_b = scratch("author-b");
    let store_b = FsStore::new(&dir_b);
    let ws_b = Workspace::open(&store_b);
    ws_b.init("acme-authz", &["cedar", "rego"]).unwrap();
    // A clone materializes the manifest and every policy file.
    std::fs::remove_file(dir_b.join("manifest.yml")).unwrap();
    let pulled = ws_b
        .checkout(
            &remote,
            "origin",
            "platform",
            "delivery",
            "main-ledger",
            "main",
        )
        .unwrap();
    assert_eq!(pulled.counter, 1);
    assert!(
        pulled
            .materialized
            .iter()
            .any(|path| path == "manifest.yml")
    );
    assert!(
        pulled
            .materialized
            .iter()
            .any(|path| path.starts_with("cedar/billing-ro"))
    );
    assert!(
        pulled
            .materialized
            .iter()
            .any(|path| path.starts_with("rego/gateway-routes"))
    );

    // Author two edits the Cedar policy (same alias → same identity).
    let edited = CEDAR.replace("Action::\"read\"", "Action::\"list\"");
    store_b
        .write("cedar/billing-ro.cedar", edited.as_bytes())
        .unwrap();
    let (_, plan_b) = ws_b.plan().unwrap();
    assert_eq!(plan_b.actions.len(), 1, "one update: {plan_b:?}");
    let applied_b = ws_b
        .apply(&remote, "bob@acme.com", "billing update")
        .unwrap();
    assert_eq!(applied_b.counter, 2);

    // ---- author one converges: pull, files untouched but content advanced ----
    let pulled_a = ws_a.pull(&remote, false).unwrap();
    assert_eq!(pulled_a.counter, 2);
    // The edited policy keeps its identity: same alias, same id, so nothing
    // new materializes as a file (the author's file stays the author's).
    assert!(
        pulled_a.materialized.is_empty(),
        "{:?}",
        pulled_a.materialized
    );
    // The author's file, though, now holds the other author's content. A
    // checkpoint at counter 2 over a tree still holding counter 1 is how the
    // next apply reverts a commit nobody asked it to touch.
    // It lands in *their* file, `billing.cedar` — the identity is the policy
    // id, not the name the other author happens to keep it under.
    assert_eq!(
        pulled_a.updated,
        vec!["cedar/billing.cedar".to_owned()],
        "the remote's change has to land in the file the author holds it in"
    );
    let landed = String::from_utf8(store_a.read("cedar/billing.cedar").unwrap().unwrap()).unwrap();
    assert!(
        landed.contains("Action::\"list\""),
        "author one's file did not advance: {landed}"
    );
    // And so the tree agrees with the checkpoint: nothing to apply.
    let (_, converged) = ws_a.plan().unwrap();
    assert!(
        converged.actions.is_empty(),
        "a converged workspace plans nothing: {converged:?}"
    );

    // History shows both commits.
    let history = ws_a.history().unwrap();
    assert_eq!(history.len(), 2);

    // A second pull is a clean no-op at the same counter.
    let same = ws_a.pull(&remote, false).unwrap();
    assert_eq!(same.counter, 2);
    assert_eq!(same.fetched, 0);
}

/// Checking out another ledger drops the checkpoint the previous one left behind.
///
/// The checkpoint is kept per ref and every ledger's default ref is `main`, so before this the two
/// ledgers shared one file. A workspace bound to a ledger at counter 1 and re-bound to an empty one
/// reported counter 1, planned nothing, and an `apply` returned the stale checkpoint as a success —
/// with nothing published.
#[test]
fn checking_out_another_ledger_does_not_keep_the_previous_ledgers_checkpoint() {
    let source = EngineRemote::new("rebind-source");
    let empty = EngineRemote::for_ledger("rebind-empty", LedgerId::from_bytes([0xc4; 16]));

    let dir = scratch("rebind");
    let store = FsStore::new(&dir);
    let ws = Workspace::open(&store);
    ws.init("acme-authz", &["cedar", "rego"]).unwrap();
    store
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let mut config = ws.config().unwrap();
    config.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    ws.save_config(&config).unwrap();

    // Bound to the first ledger and applied: counter 1, and a checkpoint that says so.
    let _ = ws.checkout(&source, "origin", "platform", "acme", "source", "main");
    assert_eq!(
        ws.apply(&source, "alice@acme.com", "first")
            .unwrap()
            .counter,
        1
    );
    assert_eq!(ws.status().unwrap().checkpoint.unwrap().counter, 1);

    // Re-bound to an empty ledger, from a clean tree. An empty ledger is an empty workspace: the
    // manifest and the partitions go, nothing of the first ledger's is carried over to be
    // published under the wrong name, and `init` gives the workspace a shape again without
    // touching the binding.
    let switched = ws
        .checkout(&empty, "origin", "platform", "acme", "empty", "main")
        .unwrap();
    assert!(
        switched
            .removed
            .iter()
            .any(|path| path == "cedar/billing.cedar"),
        "the switch says what it removed: {switched:?}"
    );
    assert!(!store.exists("cedar/billing.cedar"));
    assert!(!store.exists("rego/routes.rego"));
    assert!(!store.exists("manifest.yml"));
    assert!(!store.exists("cedar"));
    ws.init("acme-authz", &["cedar", "rego"]).unwrap();
    assert!(store.exists("manifest.yml"));
    let status = ws.status().unwrap();
    assert_eq!(
        status.ledger.as_ref().unwrap().ledger_id,
        Some(LedgerId::from_bytes([0xc4; 16]))
    );
    assert!(
        status.checkpoint.is_none(),
        "the previous ledger's checkpoint must not survive the rebinding: {:?}",
        status.checkpoint
    );
    // No policy is pending on the empty ledger, and the manifest `init` wrote is: with no head
    // the base is empty, and the first `apply` publishes it (BUG-0009, DEC-0003).
    let (_, plan) = ws.plan().unwrap();
    assert!(
        plan.actions.is_empty() && plan.manifest_changed,
        "an emptied tree has only its new manifest pending on the empty ledger: {plan:?}"
    );

    // Written for the empty ledger, the apply publishes — for real, and only that.
    store
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    let applied = ws
        .apply(&empty, "alice@acme.com", "first on the empty ledger")
        .unwrap();
    assert_eq!(applied.counter, 1);
    assert!(
        applied.uploaded > 0,
        "an apply to an empty ledger uploads its closure"
    );
    assert_eq!(
        empty.get_ref("main").unwrap().map(|answer| answer.counter),
        Some(1),
        "the empty ledger now has a head"
    );
    assert_eq!(
        source.get_ref("main").unwrap().map(|answer| answer.counter),
        Some(1),
        "and the ledger left behind was not touched"
    );
}

/// A checkout never carries work from one ledger into another: with a policy not yet applied to
/// the tracked ledger, checking out another one is refused, the binding does not move, and the
/// file is still there for the author to `apply` or remove.
#[test]
fn a_checkout_refuses_to_carry_unapplied_work_into_another_ledger() {
    let source = EngineRemote::new("carry-source");
    let other = EngineRemote::for_ledger("carry-other", LedgerId::from_bytes([0xc5; 16]));
    let dir = scratch("carry");
    let store = FsStore::new(&dir);
    let ws = Workspace::open(&store);
    ws.init("acme-authz", &["cedar", "rego"]).unwrap();
    store
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let mut config = ws.config().unwrap();
    config.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    ws.save_config(&config).unwrap();
    let _ = ws.checkout(&source, "origin", "platform", "acme", "source", "main");
    ws.apply(&source, "alice@acme.com", "first").unwrap();

    // One more policy, not applied.
    store
        .write(
            "cedar/extra.cedar",
            "@alias(\"extra\")\npermit (principal, action == Action::\"write\", resource);\n"
                .as_bytes(),
        )
        .unwrap();
    let refused = ws
        .checkout(&other, "origin", "platform", "acme", "other", "main")
        .expect_err("unapplied work does not travel");
    assert!(
        refused.message.contains("not applied") && refused.message.contains("1 to create"),
        "{}",
        refused.message
    );
    assert!(
        refused
            .message
            .contains("origin/tenants/platform/profile/native/zones/acme/ledgers/source"),
        "the refusal names what the tree still tracks: {}",
        refused.message
    );
    let status = ws.status().unwrap();
    assert_eq!(
        status.ledger.as_ref().unwrap().ledger_id,
        Some(LedgerId::from_bytes([0xc3; 16])),
        "the binding did not move"
    );
    assert!(store.exists("cedar/extra.cedar"), "and nothing was lost");
    assert_eq!(status.checkpoint.unwrap().counter, 1);
}

/// On a clean tree, checking out another ledger replaces the tree with that ledger's — the
/// manifest and the partitions — and leaves what `.permguardignore` names alone.
#[test]
fn a_clean_checkout_replaces_the_tree_with_the_other_ledgers() {
    let source = EngineRemote::new("replace-source");
    let other = EngineRemote::for_ledger("replace-other", LedgerId::from_bytes([0xc5; 16]));

    // The other ledger, published by another author.
    let dir_b = scratch("replace-author-b");
    let store_b = FsStore::new(&dir_b);
    let ws_b = Workspace::open(&store_b);
    ws_b.init("other-authz", &["cedar", "rego"]).unwrap();
    store_b
        .write(
            "cedar/other.cedar",
            "@alias(\"other-ro\")\npermit (principal, action == Action::\"read\", resource);\n"
                .as_bytes(),
        )
        .unwrap();
    store_b
        .write(
            "rego/other.rego",
            "# METADATA\n# custom:\n#   alias: other-routes\npackage other.routes\n\nimport \
             rego.v1\n\ndefault allow := false\n\nallow if input.action.name == \"list\"\n"
                .as_bytes(),
        )
        .unwrap();
    let mut config_b = ws_b.config().unwrap();
    config_b.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    ws_b.save_config(&config_b).unwrap();
    let _ = ws_b.checkout(&other, "origin", "platform", "acme", "other", "main");
    assert_eq!(
        ws_b.apply(&other, "bob@acme.com", "first").unwrap().counter,
        1
    );

    // This author: on the source ledger, clean, with a folder the ledger never knew.
    let dir = scratch("replace");
    let store = FsStore::new(&dir);
    let ws = Workspace::open(&store);
    ws.init("acme-authz", &["cedar", "rego"]).unwrap();
    store
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let ignores = String::from_utf8(store.read(".permguardignore").unwrap().unwrap()).unwrap();
    store
        .write(".permguardignore", format!("{ignores}notes/\n").as_bytes())
        .unwrap();
    store.write("notes/keep.md", b"mine\n").unwrap();
    // What the Finder left behind is not the ledger's either, and goes with the partition.
    store.write("cedar/.DS_Store", b"").unwrap();
    let mut config = ws.config().unwrap();
    config.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    ws.save_config(&config).unwrap();
    let _ = ws.checkout(&source, "origin", "platform", "acme", "source", "main");
    ws.apply(&source, "alice@acme.com", "first").unwrap();

    let switched = ws
        .checkout(&other, "origin", "platform", "acme", "other", "main")
        .unwrap();
    assert_eq!(switched.counter, 1, "the other ledger's head: {switched:?}");
    assert!(
        !store.exists("cedar/billing.cedar"),
        "the source's policy is gone"
    );
    assert!(!store.exists("rego/routes.rego"));
    // Materialised under their canonical names, whatever the other author called the files.
    let holds = |partition: &str, alias: &str| {
        store.list(partition).unwrap().iter().any(|(name, _)| {
            let bytes = store
                .read(&format!("{partition}/{name}"))
                .unwrap()
                .unwrap_or_default();
            String::from_utf8_lossy(&bytes).contains(alias)
        })
    };
    assert!(
        holds("cedar", "other-ro"),
        "the other ledger's Cedar policy is here"
    );
    assert!(holds("rego", "other-routes"), "and its Rego module");
    assert!(
        store.exists("manifest.yml"),
        "the manifest is the other ledger's"
    );
    assert!(
        store.exists("notes/keep.md"),
        "what is ignored is not the ledger's to remove"
    );
    assert!(
        !store.exists("cedar/.DS_Store"),
        "what the operating system dropped goes with the partition"
    );
    let status = ws.status().unwrap();
    assert_eq!(
        status.ledger.as_ref().unwrap().ledger_id,
        Some(LedgerId::from_bytes([0xc5; 16]))
    );
    assert_eq!(status.checkpoint.unwrap().counter, 1);
    let (_, plan) = ws.plan().unwrap();
    assert!(
        plan.is_empty(),
        "the tree is exactly the other ledger: {plan:?}"
    );
}

/// Both authors change the same policy: the pull refuses instead of
/// advancing the checkpoint over content the tree does not hold, and names
/// the object so the author can read the version they have to reconcile with.
#[test]
fn a_pull_does_not_advance_over_a_conflict() {
    let remote = EngineRemote::new("conflict");

    // Author one publishes the base.
    let store_a = FsStore::new(scratch("conflict-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );

    // Author two clones it.
    let store_b = FsStore::new(scratch("conflict-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();

    // Both edit the same policy, differently. Author one gets there first.
    store_a
        .write(
            "cedar/billing.cedar",
            CEDAR
                .replace("Action::\"read\"", "Action::\"list\"")
                .as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "list").unwrap().counter,
        2
    );
    store_b
        .write(
            "cedar/billing-ro.cedar",
            CEDAR
                .replace("Action::\"read\"", "Action::\"purge\"")
                .as_bytes(),
        )
        .unwrap();

    // Author two is refused the push, told to pull — and the pull refuses
    // too, rather than quietly making the next apply a revert.
    assert!(ws_b.apply(&remote, "b@acme.com", "purge").is_err());
    let refused = ws_b.pull(&remote, false).unwrap_err().to_string();
    assert!(
        refused.contains("cedar/billing-ro.cedar") && refused.contains("objects cat"),
        "the refusal has to name the file and how to read theirs: {refused}"
    );

    // Nothing moved: the checkpoint still says 1, so the apply still refuses
    // and author one's commit cannot be lost.
    assert_eq!(ws_b.status().unwrap().checkpoint.unwrap().counter, 1);
    assert!(ws_b.apply(&remote, "b@acme.com", "purge").is_err());
    let held = String::from_utf8(store_b.read("cedar/billing-ro.cedar").unwrap().unwrap()).unwrap();
    assert!(
        held.contains("Action::\"purge\""),
        "the tree was not touched"
    );

    // Reconciled by hand, `--resolved` lets it through, and the apply lands
    // on top of author one's commit instead of replacing it.
    ws_b.pull(&remote, true).unwrap();
    assert_eq!(ws_b.status().unwrap().checkpoint.unwrap().counter, 2);
    assert_eq!(
        ws_b.apply(&remote, "b@acme.com", "purge").unwrap().counter,
        3
    );
}

/// An un-aliased policy: its id is its text.
const UNALIASED: &str = "permit (\n    principal == User::\"alice\",\n    action == Action::\"read\",\n    resource\n);\n";

/// The Cedar policy files of `store`, by name.
fn cedar_files(store: &FsStore) -> Vec<String> {
    store
        .list("cedar")
        .unwrap()
        .into_iter()
        .filter(|(name, is_dir)| !is_dir && name.ends_with(".cedar"))
        .map(|(name, _)| name)
        .collect()
}

/// BUG-0233: two authors edit one un-aliased policy in place. The second's pull refuses, naming
/// its file, and writes nothing, rather than writing the first's version beside it so the next
/// apply holds both; folded into the remote's version, one policy remains. A remote edit of a
/// policy this workspace did not touch still lands.
#[test]
fn an_unaliased_policy_changed_on_both_sides_is_a_conflict() {
    let remote = EngineRemote::new("unaliased");

    let store_a = FsStore::new(scratch("unaliased-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/alice.cedar", UNALIASED.as_bytes())
        .unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );

    let store_b = FsStore::new(scratch("unaliased-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();
    let files = cedar_files(&store_b);
    assert_eq!(files.len(), 1, "{files:?}");
    let held = format!("cedar/{}", files[0]);

    // Both edit it in place; author one applies first.
    store_a
        .write(
            "cedar/alice.cedar",
            UNALIASED.replace("\"read\"", "\"write\"").as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "write").unwrap().counter,
        2
    );
    store_b
        .write(&held, UNALIASED.replace("\"read\"", "\"list\"").as_bytes())
        .unwrap();
    assert!(ws_b.apply(&remote, "b@acme.com", "list").is_err());

    let refused = ws_b.pull(&remote, false).unwrap_err().to_string();
    assert!(
        refused.contains(&held) && refused.contains("changed here and on the remote"),
        "{refused}"
    );
    assert_eq!(cedar_files(&store_b), files, "no file was written");
    assert_eq!(ws_b.status().unwrap().checkpoint.unwrap().counter, 1);

    // Reconciled as the refusal says: the remote's version written beside, the change folded
    // into it, this file deleted. The ledger then holds one policy for alice.
    ws_b.pull(&remote, true).unwrap();
    let written: Vec<String> = cedar_files(&store_b)
        .into_iter()
        .filter(|name| format!("cedar/{name}") != held)
        .collect();
    assert_eq!(
        written.len(),
        1,
        "the remote's version, beside: {written:?}"
    );
    store_b.remove(&held).unwrap();
    store_b
        .write(
            &format!("cedar/{}", written[0]),
            UNALIASED.replace("\"read\"", "\"list\"").as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_b.apply(&remote, "b@acme.com", "list").unwrap().counter,
        3
    );
    let store_c = FsStore::new(scratch("unaliased-c"));
    let ws_c = bind(&store_c);
    std::fs::remove_file(store_c.root().join("manifest.yml")).unwrap();
    ws_c.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();
    assert_eq!(cedar_files(&store_c).len(), 1, "one policy for alice");

    // A remote edit of a policy this workspace left alone lands without a conflict.
    store_a
        .write(
            "cedar/alice.cedar",
            UNALIASED.replace("\"read\"", "\"list\"").as_bytes(),
        )
        .unwrap();
    ws_a.pull(&remote, false).unwrap();
    let ours = cedar_files(&store_a);
    assert_eq!(ours.len(), 1, "{ours:?}");
    store_a
        .write(
            &format!("cedar/{}", ours[0]),
            UNALIASED.replace("\"read\"", "\"delete\"").as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "delete").unwrap().counter,
        4
    );
    ws_c.pull(&remote, false)
        .expect("an untouched policy the remote edited lands");
    let landed = cedar_files(&store_c);
    assert_eq!(landed.len(), 1, "{landed:?}");
    let text = String::from_utf8(
        store_c
            .read(&format!("cedar/{}", landed[0]))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(text.contains("\"delete\""), "{text}");
}

/// The Cedar file of `store` whose text holds `needle`, as a path.
fn cedar_file_holding(store: &FsStore, needle: &str) -> Option<String> {
    cedar_files(store)
        .into_iter()
        .map(|name| format!("cedar/{name}"))
        .find(|path| {
            String::from_utf8(store.read(path).unwrap().unwrap())
                .unwrap()
                .contains(needle)
        })
}

/// BUG-0363: an un-aliased policy deleted here and edited on the remote. Its new text is a new
/// id, so the remote's edit reads as a removal and an addition: the pull refuses, naming the file,
/// and writes nothing; `--resolved` keeps the deletion, which the next apply sends. A deletion
/// beside an unrelated remote addition is still kept.
#[test]
fn an_unaliased_policy_deleted_here_and_edited_there_is_a_conflict() {
    let remote = EngineRemote::new("unaliased-deleted");
    let carol = "permit (principal == User::\"carol\", action, resource);\n";
    let bob = "@alias(\"bob\")\npermit (principal == User::\"bob\", action, resource);\n";

    let store_a = FsStore::new(scratch("unaliased-deleted-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/alice.cedar", UNALIASED.as_bytes())
        .unwrap();
    store_a
        .write("cedar/carol.cedar", carol.as_bytes())
        .unwrap();
    store_a.write("cedar/bob.cedar", bob.as_bytes()).unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );

    let store_b = FsStore::new(scratch("unaliased-deleted-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();
    let alice = cedar_file_holding(&store_b, "alice").unwrap();

    // Author one narrows alice; author two revokes it.
    store_a
        .write(
            "cedar/alice.cedar",
            UNALIASED.replace("\"read\"", "\"write\"").as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "narrow").unwrap().counter,
        2
    );
    store_b.remove(&alice).unwrap();
    let before = cedar_files(&store_b);

    let refused = ws_b.pull(&remote, false).unwrap_err().to_string();
    assert!(
        refused.contains(&alice) && refused.contains("deleted here, and the remote removed it"),
        "{refused}"
    );
    assert_eq!(cedar_files(&store_b), before, "no file was written");
    assert_eq!(ws_b.status().unwrap().checkpoint.unwrap().counter, 1);

    // `--resolved` keeps the deletion: the remote's version is not written, and the plan sends
    // its removal.
    ws_b.pull(&remote, true).unwrap();
    assert_eq!(ws_b.status().unwrap().checkpoint.unwrap().counter, 2);
    assert_eq!(cedar_file_holding(&store_b, "alice"), None);
    let (_, plan) = ws_b.plan().unwrap();
    assert!(
        matches!(
            plan.actions.as_slice(),
            [permguard_cli::engine::workspace::PlanAction::Delete { .. }]
        ),
        "{:?}",
        plan.actions
    );
    assert_eq!(
        ws_b.apply(&remote, "b@acme.com", "revoke").unwrap().counter,
        3
    );
    let store_c = FsStore::new(scratch("unaliased-deleted-c"));
    let ws_c = bind(&store_c);
    std::fs::remove_file(store_c.root().join("manifest.yml")).unwrap();
    ws_c.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();
    assert_eq!(
        cedar_file_holding(&store_c, "alice"),
        None,
        "the revocation landed"
    );

    // A deletion beside an unrelated remote addition in the same folder is kept, and the
    // addition lands.
    ws_a.pull(&remote, false).unwrap();
    store_a
        .write(
            "cedar/dave.cedar",
            carol.replace("carol", "dave").as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "dave").unwrap().counter,
        4
    );
    store_b
        .remove(&cedar_file_holding(&store_b, "carol").unwrap())
        .unwrap();
    ws_b.pull(&remote, false)
        .expect("a remote addition beside a deletion lands");
    assert!(cedar_file_holding(&store_b, "dave").is_some());
    assert_eq!(cedar_file_holding(&store_b, "carol"), None);
    let (_, plan) = ws_b.plan().unwrap();
    assert!(
        matches!(
            plan.actions.as_slice(),
            [permguard_cli::engine::workspace::PlanAction::Delete { .. }]
        ),
        "{:?}",
        plan.actions
    );
}

/// BUG-0364: a policy another author publishes at a path this workspace's `.permguardignore`
/// hides is refused by the pull, naming the path and the entry, `--resolved` or not: landed, the
/// build would never read it, and the next apply would delete it from the ledger.
#[test]
fn a_pull_refuses_a_policy_the_workspace_ignore_file_hides() {
    let remote = EngineRemote::new("ignored-draft");
    let alice = "@alias(\"alice\")\npermit (principal == User::\"alice\", action, resource);\n";
    let carol = "@alias(\"carol\")\nforbid (principal == User::\"carol\", action, resource);\n";

    let store_a = FsStore::new(scratch("ignored-draft-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/alice.cedar", alice.as_bytes())
        .unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );

    let store_b = FsStore::new(scratch("ignored-draft-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();
    let ignores = String::from_utf8(store_b.read(".permguardignore").unwrap().unwrap()).unwrap();
    store_b
        .write(
            ".permguardignore",
            format!("{ignores}/cedar/drafts/\n").as_bytes(),
        )
        .unwrap();

    store_a
        .write("cedar/drafts/carol.cedar", carol.as_bytes())
        .unwrap();
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "forbid carol")
            .unwrap()
            .counter,
        2
    );

    for resolved in [false, true] {
        let refused = ws_b.pull(&remote, resolved).unwrap_err().to_string();
        assert!(
            refused.contains("`cedar/drafts/carol.cedar`")
                && refused.contains("entry `/cedar/drafts/` hides"),
            "{refused}"
        );
        assert!(
            !store_b.exists("cedar/drafts/carol.cedar"),
            "nothing was written"
        );
        assert_eq!(ws_b.status().unwrap().checkpoint.unwrap().counter, 1);
    }

    // The entry removed, the forbid lands and nothing is pending.
    store_b
        .write(".permguardignore", ignores.as_bytes())
        .unwrap();
    ws_b.pull(&remote, false).unwrap();
    assert!(store_b.exists("cedar/drafts/carol.cedar"));
    let (_, plan) = ws_b.plan().unwrap();
    assert!(plan.is_empty(), "{:?}", plan.actions);
}

/// One Cedar file, two policies.
const DOCUMENTS: &str = r#"// Who may do what on documents.

@alias("document-readers")
permit (
    principal in Group::"finance",
    action == Action::"read",
    resource
);

@alias("document-owners")
permit (
    principal,
    action == Action::"write",
    resource
) when { resource.owner == principal };
"#;

/// A workspace bound to the test remote. The store outlives the borrow.
fn bind(store: &FsStore) -> Workspace<'_> {
    let ws = Workspace::open(store);
    ws.init("acme-authz", &["cedar", "rego"]).unwrap();
    let mut config = ws.config().unwrap();
    config.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    ws.save_config(&config).unwrap();
    ws
}

/// The file on disk, as text.
fn text(store: &FsStore, path: &str) -> String {
    String::from_utf8(store.read(path).unwrap().unwrap()).unwrap()
}

/// One file, two policies, and the remote moves one of them: the pull
/// advances that policy inside the file and keeps the other, instead of
/// rewriting the file as the one policy the remote sent — which is how the
/// next apply would delete the other policy from the ledger.
#[test]
fn a_pull_advances_one_policy_of_a_file_and_keeps_the_rest() {
    let remote = EngineRemote::new("two-in-one");

    // Author one publishes both policies from one file.
    let store_a = FsStore::new(scratch("two-in-one-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/documents.cedar", DOCUMENTS.as_bytes())
        .unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );

    // Author two clones: a clone writes one file per policy.
    let store_b = FsStore::new(scratch("two-in-one-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    let cloned = ws_b
        .checkout(
            &remote,
            "origin",
            "platform",
            "delivery",
            "main-ledger",
            "main",
        )
        .unwrap();
    for file in [
        "cedar/document-readers.cedar",
        "cedar/document-owners.cedar",
    ] {
        assert!(
            cloned.materialized.iter().any(|path| path == file),
            "{file} not cloned: {:?}",
            cloned.materialized
        );
    }

    // Author two changes the readers and commits.
    let readers = text(&store_b, "cedar/document-readers.cedar");
    store_b
        .write(
            "cedar/document-readers.cedar",
            readers
                .replace("Action::\"read\"", "Action::\"list\"")
                .as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_b.apply(&remote, "b@acme.com", "readers may list")
            .unwrap()
            .counter,
        2
    );

    // Author one pulls: the readers advance inside the file, the owners and
    // the file's own text stay.
    let pulled = ws_a.pull(&remote, false).unwrap();
    assert_eq!(pulled.counter, 2);
    assert!(pulled.materialized.is_empty(), "{:?}", pulled.materialized);
    assert_eq!(pulled.updated, vec!["cedar/documents.cedar".to_owned()]);
    assert!(pulled.removed.is_empty(), "{:?}", pulled.removed);
    let documents = text(&store_a, "cedar/documents.cedar");
    assert!(
        documents.contains("Action::\"list\""),
        "the readers did not advance: {documents}"
    );
    assert!(
        documents.contains("document-owners") && documents.contains("resource.owner == principal"),
        "the owners were lost: {documents}"
    );
    assert!(
        documents.starts_with("// Who may do what on documents."),
        "the file's own text was lost: {documents}"
    );
    let (_, plan) = ws_a.plan().unwrap();
    assert!(
        plan.actions.is_empty(),
        "a converged workspace plans nothing: {plan:?}"
    );

    // Author two drops the owners: the file keeps the readers.
    std::fs::remove_file(store_b.root().join("cedar/document-owners.cedar")).unwrap();
    assert_eq!(
        ws_b.apply(&remote, "b@acme.com", "no more owners")
            .unwrap()
            .counter,
        3
    );
    let pulled = ws_a.pull(&remote, false).unwrap();
    assert_eq!(pulled.updated, vec!["cedar/documents.cedar".to_owned()]);
    assert!(pulled.removed.is_empty(), "{:?}", pulled.removed);
    let documents = text(&store_a, "cedar/documents.cedar");
    assert!(
        documents.contains("Action::\"list\"") && !documents.contains("document-owners"),
        "{documents}"
    );
    let (_, plan) = ws_a.plan().unwrap();
    assert!(plan.actions.is_empty(), "{plan:?}");

    // And the readers: nothing left in the file, so the file goes.
    std::fs::remove_file(store_b.root().join("cedar/document-readers.cedar")).unwrap();
    assert_eq!(
        ws_b.apply(&remote, "b@acme.com", "no more documents")
            .unwrap()
            .counter,
        4
    );
    let pulled = ws_a.pull(&remote, false).unwrap();
    assert!(pulled.updated.is_empty(), "{:?}", pulled.updated);
    assert_eq!(pulled.removed, vec!["cedar/documents.cedar".to_owned()]);
    assert!(!store_a.exists("cedar/documents.cedar"));
    let (_, plan) = ws_a.plan().unwrap();
    assert!(plan.actions.is_empty(), "{plan:?}");
}

/// BUG-0238, DEC-0031: in a workspace a Windows checkout wrote, CRLF, a remote edit to a policy
/// and to a schema lands with `pull`: the file is compared as the build reads it and written in its
/// own line endings; a real local edit of the same policy is still a conflict.
#[test]
fn a_pull_lands_a_remote_edit_in_a_crlf_workspace() {
    const SCHEMA: &str = "entity Group;\nentity User in [Group];\nentity Document { owner: User };\naction read, write appliesTo { principal: [User], resource: [Document] };\n";
    let remote = EngineRemote::new("crlf-pull");
    let crlf = |text: &str| text.replace('\n', "\r\n");
    let all_crlf = |text: &str| {
        text.match_indices('\n')
            .all(|(at, _)| at > 0 && text.as_bytes()[at - 1] == b'\r')
    };

    let store_a = FsStore::new(scratch("crlf-pull-a"));
    let ws_a = bind(&store_a);
    let manifest = text(&store_a, "manifest.yml").replace(
        "cedar: { runtime: cedar, schema: false }",
        "cedar: { runtime: cedar, schema: true }",
    );
    store_a.write("manifest.yml", manifest.as_bytes()).unwrap();
    store_a
        .write("cedar/documents.cedar", crlf(DOCUMENTS).as_bytes())
        .unwrap();
    store_a
        .write("cedar/model.cedarschema", crlf(SCHEMA).as_bytes())
        .unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );

    // Author two, on Linux, edits the readers and the schema.
    let store_b = FsStore::new(scratch("crlf-pull-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();
    let readers = text(&store_b, "cedar/document-readers.cedar");
    store_b
        .write(
            "cedar/document-readers.cedar",
            readers
                .replace("Action::\"read\"", "Action::\"list\"")
                .as_bytes(),
        )
        .unwrap();
    let schema = text(&store_b, "cedar/model.cedarschema");
    store_b
        .write(
            "cedar/model.cedarschema",
            schema
                .replace("action read, write", "action read, write, list")
                .as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_b.apply(&remote, "b@acme.com", "readers may list")
            .unwrap()
            .counter,
        2
    );

    // Author one pulls into the CRLF files.
    let pulled = ws_a.pull(&remote, false).unwrap();
    assert_eq!(pulled.counter, 2);
    let documents = text(&store_a, "cedar/documents.cedar");
    assert!(documents.contains("Action::\"list\""), "{documents}");
    assert!(documents.contains("document-owners"), "{documents}");
    assert!(
        all_crlf(&documents),
        "the file keeps its line endings: {documents:?}"
    );
    let model = text(&store_a, "cedar/model.cedarschema");
    assert!(model.contains("read, write, list"), "{model}");
    assert!(all_crlf(&model), "{model:?}");
    let (_, plan) = ws_a.plan().unwrap();
    assert!(
        plan.actions.is_empty(),
        "a converged workspace plans nothing: {plan:?}"
    );

    // A real local edit of the policy the remote also moved is still the author's to reconcile.
    store_a
        .write(
            "cedar/documents.cedar",
            documents
                .replace("Group::\"finance\"", "Group::\"audit\"")
                .as_bytes(),
        )
        .unwrap();
    let readers = text(&store_b, "cedar/document-readers.cedar");
    store_b
        .write(
            "cedar/document-readers.cedar",
            readers
                .replace("Group::\"finance\"", "Group::\"ops\"")
                .as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_b.apply(&remote, "b@acme.com", "ops read")
            .unwrap()
            .counter,
        3
    );
    let refused = ws_a.pull(&remote, false).unwrap_err().to_string();
    assert!(refused.contains("cedar/documents.cedar"), "{refused}");
}

/// BUG-0298, DEC-0031: a comment stays with the policy it was written for: a note on a policy's
/// `;` line travels with that policy through `apply` and `clone`, the file's last comment is
/// written back, a single-policy file round-trips byte for byte, and `plan` attributes an edit of
/// a note to the policy it belongs to.
#[test]
fn a_comment_travels_with_its_policy_through_apply_and_clone() {
    const REFUNDS: &str = "// Refunds are approved by finance.\n@alias(\"refunds\")\npermit (principal in Group::\"finance\", action == Action::\"refund\", resource); // TEMP: until the Q4 review\n// end of file: reviewed by security\n";
    const PAIR: &str = "@alias(\"alice-reads\")\npermit (principal == User::\"alice\", action == Action::\"read\", resource); // TEMP: remove after 2026-12 audit\n\n@alias(\"bob-deny\")\nforbid (principal == User::\"bob\", action, resource);\n// end of file: reviewed by security\n";
    let remote = EngineRemote::new("comments");

    let store_a = FsStore::new(scratch("comments-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/refunds.cedar", REFUNDS.as_bytes())
        .unwrap();
    store_a.write("cedar/pair.cedar", PAIR.as_bytes()).unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    ws_a.apply(&remote, "a@acme.com", "base").unwrap();

    let store_b = FsStore::new(scratch("comments-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();
    assert_eq!(
        text(&store_b, "cedar/refunds.cedar"),
        REFUNDS,
        "a one-policy file round-trips"
    );
    let alice = text(&store_b, "cedar/alice-reads.cedar");
    let bob = text(&store_b, "cedar/bob-deny.cedar");
    assert!(
        alice.contains("// TEMP: remove after 2026-12 audit"),
        "{alice}"
    );
    assert!(!bob.contains("TEMP"), "{bob}");
    assert!(
        bob.contains("// end of file: reviewed by security"),
        "{bob}"
    );

    // An edit of the note is an update of the policy it is written on, and of no other.
    store_a
        .write(
            "cedar/pair.cedar",
            PAIR.replace("2026-12 audit", "2027-01 audit").as_bytes(),
        )
        .unwrap();
    let (_, plan) = ws_a.plan().unwrap();
    let updated: Vec<Option<String>> = plan
        .actions
        .iter()
        .map(|action| match action {
            permguard_cli::engine::workspace::PlanAction::Update(policy) => policy.alias.clone(),
            other => panic!("only an update: {other:?}"),
        })
        .collect();
    assert_eq!(updated, vec![Some("alice-reads".to_owned())]);
    // An edit of the file's last comment is a change, of the last policy.
    store_a.write("cedar/pair.cedar", PAIR.as_bytes()).unwrap();
    store_a
        .write(
            "cedar/pair.cedar",
            PAIR.replace("reviewed by security", "reviewed by audit")
                .as_bytes(),
        )
        .unwrap();
    let (_, plan) = ws_a.plan().unwrap();
    assert_eq!(plan.actions.len(), 1, "{plan:?}");
    assert!(
        matches!(&plan.actions[0], permguard_cli::engine::workspace::PlanAction::Update(policy) if policy.alias.as_deref() == Some("bob-deny")),
        "{plan:?}"
    );
}

/// A tree that does not build cannot say what the author changed, so the pull
/// refuses rather than advance the checkpoint over it: once the tree builds
/// again, an apply against that checkpoint would revert the remote's commit.
#[test]
fn a_pull_refuses_a_tree_it_cannot_read() {
    let remote = EngineRemote::new("unbuildable");

    let store_a = FsStore::new(scratch("unbuildable-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );

    let store_b = FsStore::new(scratch("unbuildable-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();
    store_b
        .write(
            "cedar/billing-ro.cedar",
            CEDAR
                .replace("Action::\"read\"", "Action::\"list\"")
                .as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_b.apply(&remote, "b@acme.com", "list").unwrap().counter,
        2
    );

    // Author one is mid-edit, and the file does not parse.
    store_a
        .write(
            "cedar/billing.cedar",
            b"@alias(\"billing-ro\")\npermit (principal, action, resource) when { 1 + };\n",
        )
        .unwrap();
    let refused = ws_a.pull(&remote, false).unwrap_err().to_string();
    assert!(refused.contains("does not build"), "{refused}");
    assert_eq!(ws_a.status().unwrap().checkpoint.unwrap().counter, 1);
    // Nor does `--resolved` get past it: there is nothing reconciled to accept.
    assert!(ws_a.pull(&remote, true).is_err());
    assert_eq!(ws_a.status().unwrap().checkpoint.unwrap().counter, 1);

    // The file fixed, the pull lands the remote's change in it.
    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    let pulled = ws_a.pull(&remote, false).unwrap();
    assert_eq!(pulled.counter, 2);
    assert_eq!(pulled.updated, vec!["cedar/billing.cedar".to_owned()]);
    assert!(text(&store_a, "cedar/billing.cedar").contains("Action::\"list\""));
}

/// A store whose one path refuses every write, as a read-only file on Windows does.
struct RefusesOne<'a> {
    inner: &'a FsStore,
    refused: &'static str,
}

impl Store for RefusesOne<'_> {
    fn read(&self, path: &str) -> Result<Option<Vec<u8>>, String> {
        self.inner.read(path)
    }
    fn write(&self, path: &str, bytes: &[u8]) -> Result<(), String> {
        if path == self.refused {
            return Err(format!("`{path}`: Access is denied. (os error 5)"));
        }
        self.inner.write(path, bytes)
    }
    fn exists(&self, path: &str) -> bool {
        self.inner.exists(path)
    }
    fn list(&self, path: &str) -> Result<Vec<(String, bool)>, String> {
        self.inner.list(path)
    }
    fn links(&self, path: &str) -> Result<Vec<String>, String> {
        self.inner.links(path)
    }
    fn create_exclusive(&self, path: &str, bytes: &[u8]) -> Result<bool, String> {
        self.inner.create_exclusive(path, bytes)
    }
    fn remove(&self, path: &str) -> Result<(), String> {
        self.inner.remove(path)
    }
    fn publish(
        &self,
        path: &str,
        bytes: &[u8],
        same: &dyn Fn(&[u8]) -> bool,
    ) -> Result<bool, String> {
        self.inner.publish(path, bytes, same)
    }
}

/// BUG-0429: a pull whose write fails part way leaves the working tree as it found it: the files
/// written before the failure are taken back, the checkpoint stays, and `plan` offers nothing of
/// the remote's as the author's own; the same pull, the cause removed, lands whole.
#[test]
fn a_pull_that_cannot_finish_leaves_the_tree_as_it_was() {
    let remote = EngineRemote::new("pull-rollback");

    let store_a = FsStore::new(scratch("pull-rollback-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );

    let store_b = FsStore::new(scratch("pull-rollback-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();

    // The remote adds two policies and changes one: the pull writes three files.
    for (path, alias) in [
        ("cedar/alpha.cedar", "alpha"),
        ("cedar/omega.cedar", "omega"),
    ] {
        store_a
            .write(path, CEDAR.replace("billing-ro", alias).as_bytes())
            .unwrap();
    }
    let changed = CEDAR.replace("Action::\"read\"", "Action::\"list\"");
    store_a
        .write("cedar/billing.cedar", changed.as_bytes())
        .unwrap();
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "more").unwrap().counter,
        2
    );

    // A checkout names each file after its policy's alias.
    let before = text(&store_b, "cedar/billing-ro.cedar");
    let refusing = RefusesOne {
        inner: &store_b,
        refused: "cedar/omega.cedar",
    };
    let refused = Workspace::open(&refusing)
        .pull(&remote, false)
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("Access is denied") && refused.contains("as it was"),
        "{refused}"
    );
    assert!(!store_b.exists("cedar/alpha.cedar"), "taken back");
    assert!(!store_b.exists("cedar/omega.cedar"));
    assert_eq!(text(&store_b, "cedar/billing-ro.cedar"), before, "put back");
    assert_eq!(ws_b.status().unwrap().checkpoint.unwrap().counter, 1);
    let (_, plan) = ws_b.plan().unwrap();
    assert!(
        plan.is_empty(),
        "nothing of the remote's is the author's: {plan:?}"
    );

    let pulled = ws_b.pull(&remote, false).unwrap();
    assert_eq!(pulled.counter, 2);
    assert_ne!(
        text(&store_b, "cedar/billing-ro.cedar"),
        before,
        "the change landed"
    );
    assert!(store_b.exists("cedar/alpha.cedar") && store_b.exists("cedar/omega.cedar"));
}

/// The remote adds a policy whose file name this workspace already uses for
/// another policy: the pull refuses, because writing would clobber the
/// author's file, and skipping would let the next apply delete the remote's
/// policy from the ledger.
#[test]
fn a_pull_does_not_advance_over_a_name_it_cannot_write() {
    let remote = EngineRemote::new("name-taken");

    let store_a = FsStore::new(scratch("name-taken-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );

    // Author two adds `audit`, whose file is cedar/audit.cedar.
    let store_b = FsStore::new(scratch("name-taken-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();
    store_b
        .write(
            "cedar/audit.cedar",
            CEDAR.replace("billing-ro", "audit").as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_b.apply(&remote, "b@acme.com", "audit").unwrap().counter,
        2
    );

    // Author one already keeps a different policy under that name, unapplied.
    let local = CEDAR
        .replace("billing-ro", "audit-local")
        .replace("Action::\"read\"", "Action::\"write\"");
    store_a
        .write("cedar/audit.cedar", local.as_bytes())
        .unwrap();
    let refused = ws_a.pull(&remote, false).unwrap_err().to_string();
    assert!(
        refused.contains("cedar/audit.cedar") && refused.contains("objects cat"),
        "the refusal has to name the file and how to read theirs: {refused}"
    );
    assert_eq!(ws_a.status().unwrap().checkpoint.unwrap().counter, 1);
    assert_eq!(
        text(&store_a, "cedar/audit.cedar"),
        local,
        "the author's file was touched"
    );

    // Moved aside, the remote's policy lands under its own name, and the
    // author's is what is left to apply.
    store_a
        .write("cedar/audit-local.cedar", local.as_bytes())
        .unwrap();
    store_a.remove("cedar/audit.cedar").unwrap();
    let pulled = ws_a.pull(&remote, false).unwrap();
    assert_eq!(pulled.counter, 2);
    assert_eq!(pulled.materialized, vec!["cedar/audit.cedar".to_owned()]);
    let (_, plan) = ws_a.plan().unwrap();
    assert_eq!(plan.actions.len(), 1, "{plan:?}");
}

#[test]
fn duplicates_are_ambiguity() {
    let dir = scratch("dups");
    let store = FsStore::new(&dir);
    let ws = Workspace::open(&store);
    ws.init("dups", &["cedar"]).unwrap();

    // The same alias in two files: rejected, both paths named.
    store.write("cedar/a.cedar", CEDAR.as_bytes()).unwrap();
    store.write("cedar/b.cedar", CEDAR.as_bytes()).unwrap();
    let refused = ws.refresh().unwrap_err().to_string();
    assert!(
        refused.contains("cedar/a.cedar") && refused.contains("cedar/b.cedar"),
        "{refused}"
    );
}

/// A Windows checkout writes CRLF where git stores LF (6-contract-ledger-notp, Policy identity):
/// the same policies and schema with either line ending build the same snapshot, ids, digests and
/// root, so a team on Linux, macOS and Windows shares one identity per policy.
#[test]
fn a_windows_checkout_builds_the_snapshot_a_linux_one_does() {
    let build = |tag: &str, crlf: bool| {
        let dir = scratch(tag);
        let store = FsStore::new(&dir);
        let ws = Workspace::open(&store);
        ws.init("eol", &["cedar", "rego"]).unwrap();
        let manifest = String::from_utf8(store.read("manifest.yml").unwrap().unwrap()).unwrap();
        let manifest = manifest.replace(
            "cedar: { runtime: cedar, schema: false }",
            "cedar: { runtime: cedar, schema: true }",
        );
        store.write("manifest.yml", manifest.as_bytes()).unwrap();
        let written = |text: &str| {
            if crlf {
                text.replace('\n', "\r\n")
            } else {
                text.to_owned()
            }
        };
        // No alias: the id is derived from the bytes, which is what the line endings could change.
        let unnamed = "permit (\n    principal in Group::\"finance\",\n    action == Action::\"read\",\n    resource\n);\n";
        store
            .write("cedar/billing.cedar", written(unnamed).as_bytes())
            .unwrap();
        store
            .write(
                "cedar/model.cedarschema",
                written("entity Group;\nentity User in [Group];\nentity Document;\naction read appliesTo { principal: [User], resource: [Document] };\n").as_bytes(),
            )
            .unwrap();
        store
            .write("rego/routes.rego", written(REGO).as_bytes())
            .unwrap();
        ws.refresh().unwrap()
    };
    let linux = build("eol-lf", false);
    let windows = build("eol-crlf", true);
    let identities = |snapshot: &permguard_cli::engine::workspace::Snapshot| {
        let mut ids: Vec<(String, String, String)> = snapshot
            .policies
            .iter()
            .map(|p| (p.source.clone(), p.id.clone(), p.digest.to_string()))
            .collect();
        ids.sort();
        ids
    };
    assert_eq!(identities(&windows), identities(&linux));
    assert_eq!(windows.root, linux.root);
    assert_eq!(windows.manifest, linux.manifest);
    assert!(
        windows
            .objects
            .values()
            .all(|bytes| !bytes.windows(2).any(|pair| pair == b"\r\n")),
        "no stored object carries a CRLF"
    );
}

#[test]
fn both_manifest_extensions_reject() {
    let dir = scratch("two-manifests");
    let store = FsStore::new(&dir);
    let ws = Workspace::open(&store);
    ws.init("two", &["cedar"]).unwrap();
    let manifest = store.read("manifest.yml").unwrap().unwrap();
    store.write("manifest.yaml", &manifest).unwrap();
    assert!(ws.refresh().unwrap_err().to_string().contains("ambiguity"));
}

/// Nested folders round-trip: a Rego package tree three levels deep builds
/// into subtrees, pushes, and a fresh clone rebuilds the exact directories.
/// And a Cedar schema: exactly one per partition — two reject, both sides.
#[test]
fn nested_folders_and_schemas() {
    let remote = EngineRemote::new("nested");

    let dir = scratch("nested-author");
    let store = FsStore::new(&dir);
    let ws = Workspace::open(&store);
    ws.init("nested", &["cedar", "rego"]).unwrap();

    // Cedar with its schema (schema: true in the manifest).
    let manifest = String::from_utf8(store.read("manifest.yml").unwrap().unwrap()).unwrap();
    let manifest = manifest.replace(
        "cedar: { runtime: cedar, schema: false }",
        "cedar: { runtime: cedar, schema: true }",
    );
    store.write("manifest.yml", manifest.as_bytes()).unwrap();
    store
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    // The schema has to cover what the policy says — `validate` runs the same
    // set-level check the server and the data plane run, so a policy naming an
    // entity the schema does not know fails right here.
    store
        .write(
            "cedar/model.cedarschema",
            b"entity Group;\nentity User in [Group];\nentity Document;\naction read appliesTo { principal: [User], resource: [Document] };\n",
        )
        .unwrap();

    // Rego, three folders deep — the package tree people actually keep.
    store
        .write("rego/gateway/http/routes.rego", REGO.as_bytes())
        .unwrap();

    let snapshot = ws.refresh().unwrap();
    assert_eq!(snapshot.policies.len(), 2);
    assert!(
        snapshot
            .policies
            .iter()
            .any(|p| p.source == "rego/gateway/http/routes.rego"),
        "{:?}",
        snapshot.policies
    );

    // An empty ref is fine at bind: the ledger is bound, with nothing to pull.
    ws.checkout(&remote, "origin", "platform", "z", "l", "main")
        .expect("an empty ledger is bound");
    let mut config = ws.config().unwrap();
    config.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    ws.save_config(&config).unwrap();
    let applied = ws.apply(&remote, "a", "nested").unwrap();
    assert_eq!(applied.counter, 1);

    // A second schema in the same partition: refused client-side…
    store
        .write("cedar/second.cedarschema", b"entity Extra;\n")
        .unwrap();
    let refused = ws.refresh().unwrap_err().to_string();
    assert!(refused.contains("at most one"), "{refused}");
    std::fs::remove_file(dir.join("cedar/second.cedarschema")).unwrap();

    // Rego has a schema of its own now — JSON Schema, describing the document a request hands the
    // partition — and the same three rules hold for it as for Cedar's.
    let with_schema = manifest.replace(
        "rego: { runtime: rego, schema: false }",
        "rego: { runtime: rego, schema: true }",
    );
    store.write("manifest.yml", with_schema.as_bytes()).unwrap();
    // Declared and absent: refused.
    let refused = ws.refresh().unwrap_err().to_string();
    assert!(refused.contains("hold none"), "{refused}");
    // Declared and present, exactly one: accepted.
    store
        .write(
            "rego/gateway/model.regoschema",
            br#"{"type": "object", "properties": {"teams": {"type": "array"}}}"#,
        )
        .unwrap();
    let with_rego_schema = ws.refresh().unwrap();
    assert_eq!(
        with_rego_schema.policies.len(),
        2,
        "the schema is not a policy"
    );
    // Two: refused, the same ambiguity rule Cedar's schema has.
    store
        .write("rego/other.regoschema", br#"{"type": "object"}"#)
        .unwrap();
    let refused = ws.refresh().unwrap_err().to_string();
    assert!(refused.contains("at most one"), "{refused}");
    std::fs::remove_file(dir.join("rego/other.regoschema")).unwrap();
    // Present while the manifest declares none: refused.
    store.write("manifest.yml", manifest.as_bytes()).unwrap();
    let refused = ws.refresh().unwrap_err().to_string();
    assert!(
        refused.contains("does not declare") || refused.contains("declares"),
        "{refused}"
    );
    std::fs::remove_file(dir.join("rego/gateway/model.regoschema")).unwrap();
    // Back to what was applied, so the clone below has something to match.
    assert_eq!(ws.refresh().unwrap().root, snapshot.root);

    // A fresh clone rebuilds the folder structure exactly.
    let dir_b = scratch("nested-clone");
    let store_b = FsStore::new(&dir_b);
    let ws_b = Workspace::open(&store_b);
    let mut config = permguard_cli::engine::workspace::config::WorkspaceConfig::new();
    config.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    ws_b.save_config(&config).unwrap();
    let pulled = ws_b
        .checkout(&remote, "origin", "platform", "z", "l", "main")
        .unwrap();
    assert!(
        pulled
            .materialized
            .iter()
            .any(|path| path == "rego/gateway/http/gateway-routes.rego"),
        "{:?}",
        pulled.materialized
    );
    assert!(
        pulled
            .materialized
            .iter()
            .any(|path| path == "cedar/model.cedarschema")
    );
    // And the rebuilt clone refreshes to the same root.
    let snapshot_b = ws_b.refresh().unwrap();
    assert_eq!(
        snapshot_b.root, snapshot.root,
        "the clone rebuilds the same snapshot"
    );
}

/// The shipped Dogwood example, applied to a control plane.
///
/// # Why this test and not another unit check
///
/// A Dogwood partition is a *bundle*: a policy, a required action schema and an optional event
/// schema, each stored under its own registered media type. Three places have to agree about what
/// that bundle is — the CLI that builds it, the control plane that accepts the push, the data
/// plane that loads it — and they used to agree in only two. The control plane judged a
/// partition's contents by the legacy pair (`policy_media_type`, `schema_media_type`), and
/// `schema_media_type` is `None` for a runtime with several artifacts by its own contract, so
/// every Dogwood artifact read as content belonging to no language.
///
/// The failure was not a wrong error message: it was a commit the CLI validates, builds and signs,
/// refused by the only server that could store it. So the test is the whole path rather than a
/// call to the gate.
#[test]
fn a_dogwood_bundle_the_cli_builds_is_accepted_by_the_control_plane() {
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/dogwood-session-access")
        .canonicalize()
        .expect("the shipped example is where the repository keeps it");

    let remote = EngineRemote::new("dogwood");
    let dir = scratch("dogwood-author");
    let store = FsStore::new(&dir);
    let workspace = Workspace::open(&store);
    // The example's own manifest and its own bundle: a test that authored a smaller one would be
    // proving something about the test rather than about what ships.
    for file in [
        "manifest.yml",
        "governance/read-after-login.dw",
        "governance/schema.cedarschema",
        "governance/events.dwschema",
    ] {
        let bytes = std::fs::read(example.join(file)).expect("the example carries it");
        store.write(file, &bytes).unwrap();
    }
    // `init` adopts the example's manifest, as it adopts any manifest already there: it never
    // writes a Dogwood manifest of its own (BUG-0234).
    workspace.init("session-access", &["dogwood"]).unwrap();

    let mut config = workspace.config().unwrap();
    config.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    workspace.save_config(&config).unwrap();
    let checkout = workspace.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "session-ledger",
        "main",
    );
    assert_eq!(checkout.expect("an empty ledger is bound").counter, 0);

    // The CLI validates the bundle locally...
    let (_, plan) = workspace.plan().expect("the Dogwood workspace validates");
    assert_eq!(plan.actions.len(), 1, "one policy: {:?}", plan.actions);

    // ...and the control plane accepts exactly what it built.
    let applied = workspace
        .apply(&remote, "alice@acme.com", "session access")
        .expect("the control plane accepts the Dogwood bundle the CLI signed");
    assert_eq!(applied.counter, 1);
    assert!(
        applied.uploaded >= 5,
        "the policy, both schemas, the trees, the manifest and the commit travelled: {}",
        applied.uploaded
    );

    // And it is the same snapshot on both sides: a re-apply has nothing to say.
    let again = workspace.apply(&remote, "alice@acme.com", "noop").unwrap();
    assert_eq!(again.counter, 1);
    assert_eq!(again.uploaded, 0);
}

/// A plane that has not enabled Dogwood refuses the push, rather than storing it.
///
/// Refusing at ingest is the whole point of the gate: a ledger accepted here would be mirrored to
/// every data plane and refused at each of their load gates instead — fail-closed, but the error
/// would belong to planes that did nothing wrong, long after the push that caused it succeeded.
#[test]
fn a_plane_that_has_not_enabled_dogwood_refuses_the_push() {
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/dogwood-session-access")
        .canonicalize()
        .expect("the shipped example is where the repository keeps it");

    let remote = EngineRemote::without_dogwood("dogwood-off");
    let dir = scratch("dogwood-off-author");
    let store = FsStore::new(&dir);
    let workspace = Workspace::open(&store);
    for file in [
        "manifest.yml",
        "governance/read-after-login.dw",
        "governance/schema.cedarschema",
        "governance/events.dwschema",
    ] {
        let bytes = std::fs::read(example.join(file)).expect("the example carries it");
        store.write(file, &bytes).unwrap();
    }
    // `init` adopts the example's manifest, as it adopts any manifest already there: it never
    // writes a Dogwood manifest of its own (BUG-0234).
    workspace.init("session-access", &["dogwood"]).unwrap();

    let mut config = workspace.config().unwrap();
    config.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    workspace.save_config(&config).unwrap();
    let _ = workspace.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "session-ledger",
        "main",
    );

    // The CLI still validates it: the build carries the language either way. What differs is
    // whether *this deployment* will serve it.
    workspace.plan().expect("the workspace itself is valid");

    let refused = workspace
        .apply(&remote, "alice@acme.com", "session access")
        .expect_err("a plane that has not enabled Dogwood must refuse the push");
    let message = refused.to_string();
    assert!(
        message.contains("experimental.dogwood.enabled"),
        "the refusal names the setting that would allow it: {message}"
    );
}

/// `clone` is a new workspace bound to the ledger and pulled whole: the remote named `origin` at
/// the URL given, the ignore file `init` writes, every policy materialised, and a binding a later
/// pull finds through `tracked`.
#[test]
fn a_clone_is_a_workspace_bound_to_its_ledger_and_pulled() {
    use permguard_cli::engine::workspace::clone::{CLONING, ORIGIN, clone};

    let remote = EngineRemote::new("clone");
    let dir_a = scratch("clone-author");
    let store_a = FsStore::new(&dir_a);
    let ws_a = Workspace::open(&store_a);
    ws_a.init("acme-authz", &["cedar"]).unwrap();
    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    let mut config = ws_a.config().unwrap();
    config.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    ws_a.save_config(&config).unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "alice@acme.com", "first")
            .unwrap()
            .counter,
        1
    );

    // BUG-0373: a clone stopped before it could undo itself leaves its marker, and the same clone
    // is refused saying how to run it again, nothing removed for the operator.
    let stopped = scratch("clone-stopped").join("main-ledger");
    std::fs::create_dir_all(stopped.join(".permguard")).unwrap();
    std::fs::write(stopped.join(CLONING), b"").unwrap();
    std::fs::write(stopped.join(".permguardignore"), b"").unwrap();
    let refused = clone(
        &stopped,
        test_origin(),
        "platform",
        "delivery",
        "main-ledger",
        &remote,
    )
    .unwrap_err()
    .to_string();
    assert!(
        refused.contains("stopped before it finished") && refused.contains("remove the folder"),
        "{refused}"
    );
    assert!(
        stopped.join(".permguardignore").is_file(),
        "nothing removed"
    );
    std::fs::remove_dir_all(&stopped).unwrap();
    assert_eq!(
        clone(
            &stopped,
            test_origin(),
            "platform",
            "delivery",
            "main-ledger",
            &remote
        )
        .unwrap()
        .counter,
        1
    );

    let target = scratch("clone-target").join("main-ledger");
    let pulled = clone(
        &target,
        test_origin(),
        "platform",
        "delivery",
        "main-ledger",
        &remote,
    )
    .unwrap();
    assert_eq!(pulled.counter, 1);
    assert!(
        !target.join(CLONING).exists(),
        "a finished clone leaves no marker"
    );
    assert!(
        pulled
            .materialized
            .iter()
            .any(|path| path == "manifest.yml")
    );
    assert!(
        pulled
            .materialized
            .iter()
            .any(|path| path.starts_with("cedar/billing-ro"))
    );
    assert!(target.join(".permguardignore").is_file());

    let store_b = FsStore::new(&target);
    let tracked = Workspace::open(&store_b).tracked().unwrap();
    assert_eq!(tracked.remote, ORIGIN);
    assert_eq!(
        tracked.origin.and_then(|origin| origin.url).as_deref(),
        Some("test://")
    );
    assert_eq!(
        tracked.ids,
        Some((remote.identity.zone_id, remote.identity.ledger_id))
    );

    // A second clone into the same folder is refused, and the first is left as it was.
    let refused = clone(
        &target,
        test_origin(),
        "platform",
        "delivery",
        "main-ledger",
        &remote,
    )
    .unwrap_err();
    assert!(refused.to_string().contains("is not empty"), "{refused}");
    assert!(target.join("manifest.yml").is_file());
}

/// A remote nothing answers at: every call fails as a closed port does.
struct Unreachable;

impl Remote for Unreachable {
    fn resolve(&self, _zone: &str, _ledger: &str) -> Result<(ZoneId, LedgerId), String> {
        Err("nothing is listening".into())
    }
    fn keyring(&self) -> Result<Vec<u8>, String> {
        Err("nothing is listening".into())
    }
    fn get_ref(&self, _ref: &str) -> Result<Option<RefAnswer>, String> {
        Err("nothing is listening".into())
    }
    fn negotiate_push(
        &self,
        _request: &NegotiatePushRequest,
    ) -> Result<NegotiatePushResponse, String> {
        Err("nothing is listening".into())
    }
    fn upload(&self, _request: &UploadObjectsRequest) -> Result<UploadObjectsResponse, String> {
        Err("nothing is listening".into())
    }
    fn commit_push(&self, _request: &CommitPushRequest) -> Result<CommitPushResponse, String> {
        Err("nothing is listening".into())
    }
    fn negotiate_pull(
        &self,
        _request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse, String> {
        Err("nothing is listening".into())
    }
    fn fetch(&self, _request: &FetchObjectsRequest) -> Result<FetchObjectsResponse, String> {
        Err("nothing is listening".into())
    }
}

/// BUG-0068: a clone that fails leaves the destination as it found it, so the same clone runs
/// again; a destination that is not empty is refused and nothing in it is touched.
#[test]
fn a_failed_clone_leaves_its_destination_as_it_found_it() {
    use permguard_cli::engine::workspace::clone::clone;

    // A folder the clone would create is not left behind.
    let root = scratch("clone-failed");
    let target = root.join("main-ledger");
    clone(
        &target,
        test_origin(),
        "platform",
        "delivery",
        "main-ledger",
        &Unreachable,
    )
    .unwrap_err();
    assert!(!target.exists(), "the folder it created is removed");

    // A nested destination creates its parents, and a failure removes them all; a parent that
    // was there stays.
    let nested = root.join("n1").join("a").join("b");
    clone(
        &nested,
        test_origin(),
        "platform",
        "delivery",
        "main-ledger",
        &Unreachable,
    )
    .unwrap_err();
    assert!(
        !root.join("n1").exists(),
        "every folder it created is removed"
    );
    assert!(root.is_dir(), "and what was there stays");
    std::fs::create_dir_all(root.join("n2")).unwrap();
    clone(
        &root.join("n2").join("a").join("b"),
        test_origin(),
        "platform",
        "delivery",
        "main-ledger",
        &Unreachable,
    )
    .unwrap_err();
    assert!(root.join("n2").is_dir(), "a parent that was there stays");
    assert!(
        !root.join("n2").join("a").exists(),
        "only what it made goes"
    );

    // An empty folder that was there stays, empty.
    std::fs::create_dir_all(&target).unwrap();
    clone(
        &target,
        test_origin(),
        "platform",
        "delivery",
        "main-ledger",
        &Unreachable,
    )
    .unwrap_err();
    assert!(target.is_dir());
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0, "left empty");

    // A folder holding the author's files is refused, and they stay.
    let held = root.join("held");
    std::fs::create_dir_all(&held).unwrap();
    std::fs::write(held.join("notes.txt"), "mine").unwrap();
    let refused = clone(
        &held,
        test_origin(),
        "platform",
        "delivery",
        "main-ledger",
        &Unreachable,
    )
    .unwrap_err();
    assert!(refused.to_string().contains("is not empty"), "{refused}");
    assert_eq!(
        std::fs::read_to_string(held.join("notes.txt")).unwrap(),
        "mine"
    );

    // Once the remote answers, the same clone succeeds into the same folder.
    let remote = EngineRemote::new("clone-retry");
    let pulled = clone(
        &target,
        test_origin(),
        "platform",
        "delivery",
        "main-ledger",
        &remote,
    )
    .unwrap();
    assert_eq!(pulled.counter, 0);
}

/// BUG-0213: a clone of a ledger with no history holds the manifest `init` writes, so its first
/// `apply` creates that history, with no `init` in between.
#[test]
fn a_clone_of_an_empty_ledger_applies_its_first_policy() {
    use permguard_cli::engine::workspace::clone::clone;

    let remote = EngineRemote::new("clone-empty");
    let target = scratch("clone-empty").join("main-ledger");
    let pulled = clone(
        &target,
        test_origin(),
        "platform",
        "delivery",
        "main-ledger",
        &remote,
    )
    .unwrap();
    assert_eq!(pulled.counter, 0);
    assert!(
        target.join("manifest.yml").is_file(),
        "the manifest `init` writes"
    );
    let store = FsStore::new(&target);
    store
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    let workspace = Workspace::open(&store);
    assert_eq!(
        workspace
            .apply(&remote, "alice@acme.com", "first")
            .unwrap()
            .counter,
        1
    );
}

/// The policy files of `partition`, as the tree holds them.
fn files_of(store: &FsStore, partition: &str) -> Vec<String> {
    store
        .list(partition)
        .unwrap()
        .into_iter()
        .filter(|(name, is_dir)| !is_dir && name.ends_with(".cedar"))
        .map(|(name, _)| format!("{partition}/{name}"))
        .collect()
}

/// BUG-0026, DEC-0003: a policy deleted here is a pending deletion a pull keeps, whatever else
/// it brings; deleted here and changed there is a conflict that writes nothing.
#[test]
fn a_pull_keeps_a_local_deletion_and_refuses_one_the_remote_changed() {
    let remote = EngineRemote::new("local-delete");
    let store_a = FsStore::new(scratch("local-delete-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );

    let store_b = FsStore::new(scratch("local-delete-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();
    let deleted = files_of(&store_b, "cedar");
    assert_eq!(deleted.len(), 1, "{deleted:?}");
    store_b.remove(&deleted[0]).unwrap();

    // An unrelated remote change: the pull lands it and keeps the deletion pending.
    store_a
        .write(
            "rego/routes.rego",
            REGO.replace("allow", "allowed").as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "rego").unwrap().counter,
        2
    );
    ws_b.pull(&remote, false).unwrap();
    assert!(files_of(&store_b, "cedar").is_empty(), "never written back");
    let (_, plan) = ws_b.plan().unwrap();
    let deletes = plan
        .actions
        .iter()
        .filter(|action| {
            matches!(
                action,
                permguard_cli::engine::workspace::PlanAction::Delete { .. }
            )
        })
        .count();
    assert_eq!(deletes, 1, "the deletion is still what apply sends");

    // The remote changes the policy this workspace deleted: a conflict, and nothing moves.
    store_a
        .write(
            "cedar/billing.cedar",
            CEDAR
                .replace("Action::\"read\"", "Action::\"list\"")
                .as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "list").unwrap().counter,
        3
    );
    let refused = ws_b.pull(&remote, false).unwrap_err().to_string();
    assert!(refused.contains("deleted here"), "{refused}");
    assert_eq!(ws_b.status().unwrap().checkpoint.unwrap().counter, 2);
    assert!(files_of(&store_b, "cedar").is_empty());
}

/// BUG-0017, DEC-0003: a manifest unchanged here takes the remote's change, and a plan is then
/// empty; one changed on both sides is a conflict naming it, and the checkpoint stays.
#[test]
fn a_pull_lands_a_remote_manifest_change_and_refuses_one_changed_on_both_sides() {
    let remote = EngineRemote::new("manifest-merge");
    let store_a = FsStore::new(scratch("manifest-merge-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );

    let store_b = FsStore::new(scratch("manifest-merge-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();

    let add_profile = |store: &FsStore, name: &str| {
        let manifest = text(store, "manifest.yml");
        let added = manifest.replacen(
            "profiles:\n",
            &format!(
                "profiles:\n  {name}: {{ type: permguard.api.pdp.native.v1, partitions: [cedar] }}\n"
            ),
            1,
        );
        assert_ne!(added, manifest, "the profile is added");
        store.write("manifest.yml", added.as_bytes()).unwrap();
    };
    add_profile(&store_a, "readonly");
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "readonly")
            .unwrap()
            .counter,
        2
    );

    ws_b.pull(&remote, false).unwrap();
    assert!(text(&store_b, "manifest.yml").contains("readonly"));
    assert!(ws_b.plan().unwrap().1.is_empty(), "nothing to publish back");

    add_profile(&store_a, "auditors");
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "auditors")
            .unwrap()
            .counter,
        3
    );
    add_profile(&store_b, "operators");
    let refused = ws_b.pull(&remote, false).unwrap_err().to_string();
    assert!(refused.contains("manifest.yml"), "{refused}");
    assert_eq!(ws_b.status().unwrap().checkpoint.unwrap().counter, 2);
    assert!(text(&store_b, "manifest.yml").contains("operators"));
}

/// BUG-0009, BUG-0049, DEC-0003: with no tracked head the manifest is pending; an empty folder is
/// no part of the snapshot, so a workspace with one publishes what one without it does, and a
/// clone of it plans nothing.
#[test]
fn the_manifest_is_pending_before_the_first_head_and_an_empty_folder_is_nothing() {
    let remote = EngineRemote::new("empty-folder");
    let store_a = FsStore::new(scratch("empty-folder-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    assert!(
        ws_a.plan().unwrap().1.manifest_changed,
        "nothing tracked: the manifest is pending"
    );
    let without = ws_a.refresh().unwrap().root;
    std::fs::create_dir_all(store_a.root().join("cedar/drafts")).unwrap();
    assert_eq!(
        ws_a.refresh().unwrap().root,
        without,
        "an empty folder is nothing"
    );

    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );
    assert!(ws_a.plan().unwrap().1.is_empty());

    let store_b = FsStore::new(scratch("empty-folder-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();
    assert!(ws_b.plan().unwrap().1.is_empty(), "a clone plans nothing");
}

/// BUG-0204: a checkout of a ref the ledger does not hold yet says so, not that the ledger is
/// empty, and an apply from it reports the ref it moved.
#[test]
fn a_new_ref_is_not_an_empty_ledger_and_apply_reports_the_ref_it_moved() {
    let remote = EngineRemote::new("new-ref");
    let store_a = FsStore::new(scratch("new-ref-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    let applied = ws_a.apply(&remote, "a@acme.com", "base").unwrap();
    assert_eq!((applied.r#ref.as_str(), applied.counter), ("main", 1));

    let store_b = FsStore::new(scratch("new-ref-b"));
    let ws_b = bind(&store_b);
    let bound = ws_b
        .checkout(
            &remote,
            "origin",
            "platform",
            "delivery",
            "main-ledger",
            "dev",
        )
        .unwrap();
    assert_eq!(bound.counter, 0);
    assert_eq!(bound.missing_ref.as_deref(), Some("dev"));
    store_b
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    let applied = ws_b.apply(&remote, "b@acme.com", "dev").unwrap();
    assert_eq!(applied.r#ref, "dev");
}

/// BUG-0006: `verify` tells a ledger that is gone from a ref that is missing. A ledger recreated
/// under the tracked names is another ledger, and says so; the tracked ledger without the ref says
/// the ref is missing.
#[test]
fn verify_tells_a_ledger_that_is_gone_from_a_missing_ref() {
    let remote = EngineRemote::new("verify-gone");
    let store = FsStore::new(scratch("verify-gone"));
    let ws = bind(&store);
    store
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    let _ = ws.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(ws.apply(&remote, "a@acme.com", "base").unwrap().counter, 1);
    ws.verify(&remote).unwrap();

    // The ledger deleted, and a new one created under the same names: another id.
    let recreated_id = LedgerId::from_bytes([0xc6; 16]);
    let recreated = EngineRemote::for_ledger("verify-recreated", recreated_id);
    let refused = ws.verify(&recreated).unwrap_err().to_string();
    assert!(
        refused.contains("no longer exists") && refused.contains(&recreated_id.to_string()),
        "{refused}"
    );

    // The tracked ledger itself, without the ref: the ref is what is missing.
    let unpushed = EngineRemote::new("verify-unpushed");
    let refused = ws.verify(&unpushed).unwrap_err().to_string();
    assert!(refused.contains("has no ref `main`"), "{refused}");
}

/// BUG-0135: verifying a workspace one commit behind walks its own head, never the remote's it
/// does not hold, and the outcome carries both heads and counters.
#[test]
fn verify_walks_the_local_head_of_a_workspace_one_commit_behind() {
    let remote = EngineRemote::new("verify-behind");
    let store_a = FsStore::new(scratch("verify-behind-a"));
    let ws_a = bind(&store_a);
    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    let _ = ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "base").unwrap().counter,
        1
    );

    let store_b = FsStore::new(scratch("verify-behind-b"));
    let ws_b = bind(&store_b);
    std::fs::remove_file(store_b.root().join("manifest.yml")).unwrap();
    ws_b.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .unwrap();
    let local_head = ws_b.status().unwrap().checkpoint.unwrap().head;

    store_a
        .write(
            "cedar/billing.cedar",
            CEDAR
                .replace("Action::\"read\"", "Action::\"list\"")
                .as_bytes(),
        )
        .unwrap();
    assert_eq!(
        ws_a.apply(&remote, "a@acme.com", "list").unwrap().counter,
        2
    );

    let verified = ws_b.verify(&remote).unwrap();
    assert_eq!(verified.counter, 2);
    assert_eq!(verified.local_counter, Some(1));
    assert_eq!(verified.local_head.as_deref(), Some(local_head.as_str()));
    assert_ne!(
        verified.head, local_head,
        "the remote head is not the one walked"
    );
}

/// A remote that commits the first push it is asked to and loses the answer, as a dropped
/// connection does after the server committed.
struct LosesFirstAnswer<'a> {
    inner: &'a EngineRemote,
    lost: std::cell::Cell<bool>,
}

impl Remote for LosesFirstAnswer<'_> {
    fn resolve(&self, zone: &str, ledger: &str) -> Result<(ZoneId, LedgerId), String> {
        self.inner.resolve(zone, ledger)
    }
    fn keyring(&self) -> Result<Vec<u8>, String> {
        self.inner.keyring()
    }
    fn get_ref(&self, r#ref: &str) -> Result<Option<RefAnswer>, String> {
        self.inner.get_ref(r#ref)
    }
    fn negotiate_push(
        &self,
        request: &NegotiatePushRequest,
    ) -> Result<NegotiatePushResponse, String> {
        self.inner.negotiate_push(request)
    }
    fn upload(&self, request: &UploadObjectsRequest) -> Result<UploadObjectsResponse, String> {
        self.inner.upload(request)
    }
    fn commit_push(&self, request: &CommitPushRequest) -> Result<CommitPushResponse, String> {
        let answer = self.inner.commit_push(request);
        if !self.lost.replace(true) {
            answer?;
            return Err("the connection was reset".to_owned());
        }
        answer
    }
    fn negotiate_pull(
        &self,
        request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse, String> {
        self.inner.negotiate_pull(request)
    }
    fn fetch(&self, request: &FetchObjectsRequest) -> Result<FetchObjectsResponse, String> {
        self.inner.fetch(request)
    }
}

/// BUG-0136: a retry of an apply whose answer was lost is the same request, however much later it
/// comes: it is answered with the head the first one committed, never "someone applied before you".
#[test]
fn a_retried_apply_after_a_lost_answer_is_the_same_request() {
    let engine = EngineRemote::new("lost-answer");
    let remote = LosesFirstAnswer {
        inner: &engine,
        lost: std::cell::Cell::new(false),
    };
    let store = FsStore::new(scratch("lost-answer"));
    let ws = bind(&store);
    store
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    let _ = ws.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    );

    let lost = ws
        .apply(&remote, "a@acme.com", "base")
        .unwrap_err()
        .to_string();
    assert!(lost.contains("reset"), "{lost}");
    assert_eq!(
        engine.get_ref("main").unwrap().map(|held| held.counter),
        Some(1)
    );

    // Past the second the first commit was stamped in.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let retried = ws.apply(&remote, "a@acme.com", "base").unwrap();
    assert_eq!(retried.counter, 1, "the first commit, not a second one");
    assert_eq!(
        Some(retried.head.clone()),
        engine.get_ref("main").unwrap().map(|held| held.head)
    );
    assert!(ws.plan().unwrap().1.is_empty());
}

/// BUG-0111: a checkout refused because the head holds a partition this workspace's manifest does
/// not declare leaves `.permguard/config` and `HEAD` as they were: no binding is saved.
#[test]
fn a_refused_checkout_saves_no_binding() {
    let remote = EngineRemote::new("checkout-refused");

    // The ledger holds Cedar and Rego.
    let dir_a = scratch("checkout-refused-a");
    let store_a = FsStore::new(&dir_a);
    let ws_a = Workspace::open(&store_a);
    ws_a.init("acme-authz", &["cedar", "rego"]).unwrap();
    store_a
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    store_a.write("rego/routes.rego", REGO.as_bytes()).unwrap();
    ws_a.checkout(
        &remote,
        "origin",
        "platform",
        "delivery",
        "main-ledger",
        "main",
    )
    .expect("an empty ledger is bound");
    ws_a.apply(&remote, "a", "both languages").unwrap();

    // A Cedar-only workspace cannot take it: refused, and nothing of the binding is kept.
    let dir_b = scratch("checkout-refused-b");
    let store_b = FsStore::new(&dir_b);
    let ws_b = Workspace::open(&store_b);
    ws_b.init("cedar-only", &["cedar"]).unwrap();
    let config_before = std::fs::read(dir_b.join(".permguard/config")).unwrap();
    let head_before = std::fs::read(dir_b.join(".permguard/HEAD")).ok();
    let refused = ws_b
        .checkout(
            &remote,
            "okr",
            "platform",
            "delivery",
            "main-ledger",
            "main",
        )
        .unwrap_err()
        .to_string();
    assert!(refused.contains("`rego`"), "{refused}");
    assert_eq!(
        std::fs::read(dir_b.join(".permguard/config")).unwrap(),
        config_before,
        "the configuration is unchanged"
    );
    assert_eq!(
        std::fs::read(dir_b.join(".permguard/HEAD")).ok(),
        head_before,
        "and so is the ref"
    );
    assert!(ws_b.config().unwrap().ledger.is_none(), "nothing is bound");
}

/// BUG-0185: a re-homed ledger holds the source's objects and keeps its head as a root, and no
/// ref names it. A checkout starts from that head, its history the source's; the first apply,
/// even of an unchanged tree, continues it and creates the ref; `history` shows the source's
/// commits behind it. A push that names a head no re-home kept is still refused.
#[test]
fn a_rehomed_ledger_is_checked_out_at_its_imported_head_and_continued() {
    let source = EngineRemote::new("rehome-source");
    let dir = scratch("rehome-source-ws");
    let store = FsStore::new(&dir);
    let ws = Workspace::open(&store);
    ws.init("acme-authz", &["cedar"]).unwrap();
    store
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    let mut config = ws.config().unwrap();
    config.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    ws.save_config(&config).unwrap();
    let _ = ws.checkout(&source, "origin", "platform", "acme", "source", "main");
    ws.apply(&source, "alice@acme.com", "first").unwrap();
    store
        .write(
            "cedar/extra.cedar",
            "@alias(\"extra\")\npermit (principal, action == Action::\"write\", resource);\n"
                .as_bytes(),
        )
        .unwrap();
    let imported = ws.apply(&source, "alice@acme.com", "second").unwrap().head;

    // The re-home: every object landed in a new ledger, its head kept as a root, no ref.
    let mut rehomed = EngineRemote::for_ledger("rehome-target", LedgerId::from_bytes([0xc7; 16]));
    for object in source.store.list_objects().unwrap() {
        let bytes = source.store.get_object(&object.digest).unwrap().unwrap();
        rehomed.store.publish_object(&bytes).unwrap();
    }
    let head = permguard_objects::Digest::parse(&imported).unwrap();
    rehomed
        .store
        .keep_roots(std::slice::from_ref(&head))
        .unwrap();
    // A pull naming a head no re-home kept is the ref's absence, as before.
    let unknown = rehomed.negotiate_pull(&NegotiatePullRequest {
        r#ref: "main".into(),
        at: Some(permguard_objects::Digest::compute(b"elsewhere")),
        have: Vec::new(),
        checkpoint: None,
    });
    assert!(unknown.is_err(), "{unknown:?}");
    rehomed.imported = Some(("main".to_owned(), imported.clone()));

    let target = scratch("rehome-target-ws");
    let target_store = FsStore::new(&target);
    let target_ws = Workspace::open(&target_store);
    // An empty workspace, as `clone` makes one.
    let mut config = permguard_cli::engine::workspace::config::WorkspaceConfig::new();
    config.remotes.insert(
        "origin".into(),
        permguard_cli::engine::workspace::config::RemoteConfig {
            identifier:
                "permguard://cluster.local/global/local-region/platform/control-plane/default"
                    .into(),
            url: Some("test://".into()),
            tls_ca_file: None,
            identity: None,
        },
    );
    target_ws.save_config(&config).unwrap();
    let pulled = target_ws
        .checkout(&rehomed, "origin", "platform", "acme", "rehomed", "main")
        .unwrap();
    assert_eq!(
        pulled.head, imported,
        "the checkout starts at the imported head"
    );
    assert_eq!(pulled.counter, 0);
    let materialized = cedar_files(&target_store).join("\n");
    assert!(
        materialized.contains("billing-ro") && materialized.contains("extra"),
        "both policies are materialized: {materialized}"
    );
    let messages = |ws: &Workspace<'_>| {
        ws.history()
            .unwrap()
            .into_iter()
            .map(|(_, commit)| commit.message)
            .collect::<Vec<_>>()
    };
    assert_eq!(messages(&target_ws), vec!["second", "first"]);
    assert!(rehomed.get_ref("main").unwrap().is_none(), "no ref yet");

    // The first apply, of the unchanged tree, continues the imported head and creates the ref.
    let applied = target_ws
        .apply(&rehomed, "bob@acme.com", "re-homed")
        .unwrap();
    assert_eq!(applied.counter, 1);
    let answered = rehomed.get_ref("main").unwrap().expect("the ref exists");
    assert_eq!(answered.head, applied.head);
    assert_eq!(messages(&target_ws), vec!["re-homed", "second", "first"]);
    // And the next one is an ordinary fast-forward.
    target_store
        .write(
            "cedar/more.cedar",
            "@alias(\"more\")\npermit (principal, action == Action::\"list\", resource);\n"
                .as_bytes(),
        )
        .unwrap();
    let next = target_ws.apply(&rehomed, "bob@acme.com", "more").unwrap();
    assert_eq!(next.counter, 2);
    assert_eq!(
        messages(&target_ws),
        vec!["more", "re-homed", "second", "first"]
    );
}

/// A policy a release before BUG-0427 accepted: its alias is a name Windows reserves for a device.
const DEVICE: &str = r#"@alias("lpt9")
permit (principal == User::"printer", action == Action::"read", resource);
"#;

/// Moves `remote`'s `main` to a successor of its head that also holds [`DEVICE`], aliased `lpt9`
/// and named `cedar/lpt9.cedar`, as a Linux checkout of a release before the alias check applied
/// it (BUG-0427). Today `validate`, `apply` and the Control Plane at push refuse that alias, so the
/// head is built and its ref moved through the store's test path, as such a ledger holds it.
fn apply_device_alias_as_an_earlier_release(remote: &EngineRemote) {
    use permguard_objects::object::{Blob, Commit, Kind, Object, TreeEntry};
    use permguard_objects::policy_id::{
        ANNOTATION_POLICY_ALIAS, ANNOTATION_POLICY_ID, ANNOTATION_POLICY_KIND, derive_policy_id,
    };

    let object = |digest: &permguard_objects::digest::Digest| {
        permguard_objects::object::decode(
            &remote
                .store
                .get_object(digest)
                .expect("reads")
                .expect("held"),
        )
        .expect("decodes")
    };
    let publish = |bytes: Vec<u8>| remote.store.publish_object(&bytes).expect("published").0;
    let current = remote
        .store
        .read_ref("main")
        .expect("reads")
        .expect("the ledger has a head");
    let Object::Commit(head) = object(&current.head) else {
        panic!("the head is a commit");
    };
    let Object::Tree(mut root) = object(&head.tree) else {
        panic!("the root is a tree");
    };
    let cedar = root
        .entries
        .iter_mut()
        .find(|entry| entry.name == "cedar" && entry.kind == Kind::Tree)
        .expect("the cedar partition");
    let Object::Tree(mut partition) = object(&cedar.digest) else {
        panic!("the partition is a tree");
    };
    let held = partition.entries.first().expect("a policy").clone();
    let blob = Blob {
        media_type: match object(&held.digest) {
            Object::Blob(blob) => blob.media_type,
            _ => panic!("a policy is a blob"),
        },
        data: DEVICE.trim_end().as_bytes().to_vec(),
    };
    let mut annotations = std::collections::BTreeMap::new();
    annotations.insert(
        ANNOTATION_POLICY_ID.to_owned(),
        derive_policy_id(&blob.data),
    );
    annotations.insert(ANNOTATION_POLICY_ALIAS.to_owned(), "lpt9".to_owned());
    annotations.insert(
        ANNOTATION_POLICY_KIND.to_owned(),
        held.annotations
            .get(ANNOTATION_POLICY_KIND)
            .cloned()
            .expect("a policy's kind"),
    );
    partition.entries.push(TreeEntry {
        kind: Kind::Blob,
        digest: publish(blob.encode().expect("encodes")),
        name: "lpt9.cedar".to_owned(),
        annotations,
    });
    partition
        .entries
        .sort_by(|one, other| one.name.cmp(&other.name));
    cedar.digest = publish(partition.encode().expect("encodes"));
    let commit = Commit {
        tree: publish(root.encode().expect("encodes")),
        manifest: head.manifest.clone(),
        predecessors: vec![current.head.clone()],
        author: "linux@acme.com".to_owned(),
        author_at: head.author_at + 1,
        message: "aliases".to_owned(),
    };
    let new_head = publish(commit.encode().expect("encodes"));
    permguard_control_plane::store::testing::update_ref(
        &remote.mutations,
        &remote.store,
        "main",
        Some(&ExpectedRef {
            counter: current.counter,
            digest: current.ref_digest().expect("a ref digest"),
        }),
        &new_head,
    )
    .expect("the ref moves");
}

/// BUG-0427 AC3: a ledger holding a policy aliased `lpt9`, applied on Linux by a release that
/// still accepted the alias, is cloned and pulled through the workspace's own materialization.
/// On Windows, the platform it runs on or, elsewhere, the one the workspace is told it is, the
/// clone and the pull are refused naming the ledger, the file and its alias, exit `65` with
/// `name_unportable`, and nothing is written: no clone folder, no file, the checkpoint where it
/// was. Off Windows, the platform's own clone and pull hold the file.
#[test]
fn a_ledger_holding_an_alias_windows_reads_as_a_device_is_refused_on_windows_alone() {
    let remote = EngineRemote::new("device-alias");
    let author = scratch("device-author");
    let author_store = FsStore::new(&author);
    let author_ws = Workspace::open(&author_store);
    author_ws.init("acme-authz", &["cedar"]).unwrap();
    author_store
        .write("cedar/billing.cedar", CEDAR.as_bytes())
        .unwrap();
    let bind = |ws: &Workspace<'_>| {
        let mut config = ws.config().unwrap();
        config.remotes.insert(
            "origin".into(),
            permguard_cli::engine::workspace::config::RemoteConfig {
                identifier:
                    "permguard://cluster.local/global/local-region/platform/control-plane/default"
                        .into(),
                url: Some("test://".into()),
                tls_ca_file: None,
                identity: None,
            },
        );
        ws.save_config(&config).unwrap();
        ws.checkout(
            &remote,
            "origin",
            "platform",
            "delivery",
            "main-ledger",
            "main",
        )
        .unwrap()
    };
    bind(&author_ws);
    assert_eq!(
        author_ws
            .apply(&remote, "alice@acme.com", "first")
            .unwrap()
            .counter,
        1
    );
    // The platform under test: Windows itself, or Windows as the workspace is told it is.
    fn windows(ws: Workspace<'_>) -> Workspace<'_> {
        if cfg!(windows) {
            ws
        } else {
            ws.on_windows(true)
        }
    }

    // A Windows workspace that tracked the ledger before the alias landed.
    let tracking = scratch("device-windows");
    let tracking_store = FsStore::new(&tracking);
    let tracking_ws = windows(Workspace::open(&tracking_store));
    // A workspace before its first checkout: initialized, the manifest the ledger's to give.
    let empty = |ws: &Workspace<'_>, dir: &std::path::Path| {
        ws.init("acme-authz", &["cedar"]).unwrap();
        std::fs::remove_file(dir.join("manifest.yml")).unwrap();
    };
    empty(&tracking_ws, &tracking);
    assert_eq!(bind(&tracking_ws).counter, 1);
    let native = scratch("device-native");
    let native_store = FsStore::new(&native);
    let native_ws = Workspace::open(&native_store);
    empty(&native_ws, &native);
    assert_eq!(bind(&native_ws).counter, 1);

    apply_device_alias_as_an_earlier_release(&remote);

    let refused_as_the_ledgers = |refused: permguard_cli::engine::workspace::WorkspaceError| {
        assert!(refused.unportable, "{refused:?}");
        assert_eq!(
            permguard_cli::shell::workspace_refusal(&refused),
            Some((65, "name_unportable".to_owned())),
            "{refused:?}"
        );
        for named in [
            "`delivery/main-ledger`",
            "`cedar/lpt9.cedar`",
            "the alias `lpt9`",
            "nothing was written",
        ] {
            assert!(
                refused.message.contains(named),
                "{named}: {}",
                refused.message
            );
        }
    };
    for resolved in [false, true] {
        refused_as_the_ledgers(tracking_ws.pull(&remote, resolved).expect_err("refused"));
        // Listed, never asked by path: on Windows a device name resolves to the device.
        let mut held: Vec<String> = std::fs::read_dir(tracking.join("cedar"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        held.sort();
        assert_eq!(
            held,
            [".gitkeep", "billing-ro.cedar"],
            "nothing was written"
        );
        let checkpoint =
            permguard_cli::engine::workspace::config::read_checkpoint(&tracking_store, "main")
                .unwrap()
                .expect("a checkpoint");
        assert_eq!(checkpoint.counter, 1, "the checkpoint stays where it was");
    }
    let clone_parent = scratch("device-clone");
    let cloned = clone_parent.join("main-ledger");
    let refused = permguard_cli::engine::workspace::clone::clone_on(
        &cloned,
        test_origin(),
        "platform",
        "delivery",
        "main-ledger",
        &remote,
        true,
    )
    .expect_err("refused");
    refused_as_the_ledgers(refused);
    assert!(!cloned.exists(), "a refused clone leaves no folder behind");

    // Off Windows the platform's own pull and clone hold the file, as before.
    if !cfg!(windows) {
        let pulled = native_ws.pull(&remote, false).expect("pulled");
        assert_eq!(pulled.counter, 2);
        assert!(native.join("cedar").join("lpt9.cedar").exists());
        let pulled = permguard_cli::engine::workspace::clone::clone(
            &cloned,
            test_origin(),
            "platform",
            "delivery",
            "main-ledger",
            &remote,
        )
        .expect("cloned");
        assert_eq!(pulled.counter, 2);
        assert_eq!(
            std::fs::read_to_string(cloned.join("cedar").join("lpt9.cedar")).unwrap(),
            DEVICE
        );
    }
}

/// The remote a clone records as `origin`: the development Control Plane, at the test's remote.
fn test_origin() -> permguard_cli::engine::workspace::config::RemoteConfig {
    permguard_cli::engine::workspace::config::RemoteConfig {
        identifier: "permguard://cluster.local/global/local-region/platform/control-plane/default"
            .into(),
        url: Some("test://".into()),
        tls_ca_file: None,
        identity: None,
    }
}
