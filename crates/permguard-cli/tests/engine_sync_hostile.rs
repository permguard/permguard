// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The transfer lifecycle against a server that misbehaves.
//!
//! The e2e suite proves the honest flow; this one proves the defenses. Every
//! test wraps the real in-process engine in a remote that lies in exactly one
//! way — an object nobody asked for, a withheld object, a head signed by a
//! foreign key, a replayed older head — and asserts two things: the refusal,
//! and that **the checkpoint did not move**. A defense that rejects but
//! advances state anyway is no defense.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;

use permguard_cli::engine::remote::{RefAnswer, Remote};
use permguard_cli::engine::{FsStore, Store as _, Workspace};
use permguard_control_plane::engine::{Engine, EngineError, EngineLimits, LedgerIdentity};
use permguard_control_plane::store::FileObjectStore;
use permguard_core::identifier::{HostId, LedgerId, ZoneId};
use permguard_notp::{
    CommitPushRequest, CommitPushResponse, FetchObjectsRequest, FetchObjectsResponse,
    NegotiatePullRequest, NegotiatePullResponse, NegotiatePushRequest, NegotiatePushResponse,
    UploadObjectsRequest, UploadObjectsResponse,
};
use permguard_objects::object::Blob;
use permguard_objects::statement::SignedHead;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};

/// The zone and the ledger the plane of these tests serves, by their ids.
const ZONE: ZoneId = ZoneId::from_bytes([0xb1; 16]);
const LEDGER: LedgerId = LedgerId::from_bytes([0xc3; 16]);

// ---- the honest half: the same in-process engine the e2e suite drives ----

struct EngineRemote {
    store: FileObjectStore,
    key: Ed25519KeyPair,
    /// The mutation transaction its ref updates run in (WP-7.12).
    mutations: permguard_host::composition::MutationHandle,
}

impl EngineRemote {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pg-ws-hostile-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Self {
            store: FileObjectStore::new(dir.join("ledger")),
            mutations: permguard_control_plane::store::testing::offline_ref_mutations(
                &dir.join("volume"),
            )
            .expect("a mutation transaction opens"),
            key: Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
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
            identity: LedgerIdentity {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone_id: ZONE,
                ledger_id: LEDGER,
            },
            limits: EngineLimits {
                max_batch_bytes: 8 * 1024 * 1024,
                max_batch_objects: 1000,
                max_push_objects: 10_000,
                max_push_bytes: 64 * 1024 * 1024,
                ledger_quota_bytes: 256 * 1024 * 1024,
            },
            // A test has no deployment to consult: what the build carries is what it sees.
            enabled: permguard_languages::registry::Enabled::everything(),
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

impl Remote for EngineRemote {
    fn resolve(&self, _zone: &str, _ledger: &str) -> Result<(ZoneId, LedgerId), String> {
        Ok((ZONE, LEDGER))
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

/// `key` published as the one key of the `control.attest` set, under its thumbprint.
fn published(key: &Ed25519KeyPair) -> Vec<u8> {
    let kid = kid_of(key);
    let x = base64_url(key.public_key().as_ref());
    format!(
        r#"{{"keys":[{{"kid":"{kid}","kty":"OKP","crv":"Ed25519","x":"{x}","alg":"EdDSA","use":"sig"}}]}}"#
    )
    .into_bytes()
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

// ---- the lies, one per wrapper ----

/// How the wrapped remote misbehaves — exactly one lie at a time.
enum Lie {
    /// `fetch` slips one extra object into the batch that nobody asked for.
    SmuggleObject,
    /// `fetch` withholds every object: the closure can never complete.
    WithholdObjects,
    /// Head statements are signed by a key the ring never published.
    ForeignSigner(Ed25519KeyPair),
    /// The answers name a ref state other than the one their honest statement signs.
    MisreportRefState,
}

struct HostileRemote {
    honest: EngineRemote,
    lie: Lie,
}

impl HostileRemote {
    fn misreport(
        &self,
        honest: permguard_objects::digest::Digest,
    ) -> permguard_objects::digest::Digest {
        match self.lie {
            Lie::MisreportRefState => permguard_objects::digest::Digest::compute(b"another state"),
            _ => honest,
        }
    }

    fn resign(&self, statement_bytes: &[u8]) -> Vec<u8> {
        // Decode the honest statement, re-sign it with the foreign key under
        // the published kid — the impersonation a stolen ring name enables.
        let Lie::ForeignSigner(key) = &self.lie else {
            return statement_bytes.to_vec();
        };
        let honest = SignedHead::decode(statement_bytes)
            .expect("the honest statement parses")
            .statement_unverified()
            .expect("the honest statement decodes");
        SignedHead::sign(&honest, key, kid_of(&self.honest.key).as_bytes())
            .expect("the forgery signs")
            .encode()
            .expect("it encodes")
    }
}

impl Remote for HostileRemote {
    fn resolve(&self, zone: &str, ledger: &str) -> Result<(ZoneId, LedgerId), String> {
        self.honest.resolve(zone, ledger)
    }

    fn keyring(&self) -> Result<Vec<u8>, String> {
        self.honest.keyring()
    }

    fn get_ref(&self, r#ref: &str) -> Result<Option<RefAnswer>, String> {
        Ok(self.honest.get_ref(r#ref)?.map(|answer| RefAnswer {
            statement: self.resign(&answer.statement),
            ..answer
        }))
    }

    fn negotiate_push(
        &self,
        request: &NegotiatePushRequest,
    ) -> Result<NegotiatePushResponse, String> {
        self.honest.negotiate_push(request)
    }

    fn upload(&self, request: &UploadObjectsRequest) -> Result<UploadObjectsResponse, String> {
        self.honest.upload(request)
    }

    fn commit_push(&self, request: &CommitPushRequest) -> Result<CommitPushResponse, String> {
        let answer = self.honest.commit_push(request)?;
        Ok(CommitPushResponse {
            statement: self.resign(&answer.statement),
            ref_digest: self.misreport(answer.ref_digest),
            ..answer
        })
    }

    fn negotiate_pull(
        &self,
        request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse, String> {
        let answer = self.honest.negotiate_pull(request)?;
        Ok(NegotiatePullResponse {
            statement: self.resign(&answer.statement),
            ref_digest: self.misreport(answer.ref_digest),
            ..answer
        })
    }

    fn fetch(&self, request: &FetchObjectsRequest) -> Result<FetchObjectsResponse, String> {
        match &self.lie {
            Lie::WithholdObjects => Ok(FetchObjectsResponse {
                objects: Vec::new(),
                compression: None,
                expiry: 0,
            }),
            Lie::SmuggleObject => {
                let mut answer = self.honest.fetch(request)?;
                let smuggled = Blob {
                    media_type: "application/vnd.permguard.policy.cedar".into(),
                    data: b"permit(principal, action, resource); // smuggled".to_vec(),
                }
                .encode()
                .expect("the smuggled blob encodes");
                answer.objects.push(smuggled);
                Ok(answer)
            }
            Lie::ForeignSigner(_) | Lie::MisreportRefState => self.honest.fetch(request),
        }
    }
}

// ---- fixtures ----

const CEDAR: &str =
    "@alias(\"readers\")\npermit(principal, action == Action::\"read\", resource);\n";

fn scratch(tag: &str) -> PathBuf {
    // Keyed by thread too: the tests run in parallel inside one process.
    let dir = std::env::temp_dir().join(format!(
        "pg-ws-hostile-ws-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// An authored workspace, checked out and applied against the honest remote:
/// the state every attack starts from.
fn seeded(tag: &str, remote: &EngineRemote) -> (FsStore, u64) {
    let store = FsStore::new(scratch(tag));
    let ws = Workspace::open(&store);
    ws.init("hostile-lab", &["cedar"]).unwrap();
    store.write("cedar/rules.cedar", CEDAR.as_bytes()).unwrap();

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
    let _ = ws.checkout(
        remote,
        "origin",
        "platform",
        &ZONE.to_string(),
        &LEDGER.to_string(),
        "main",
    );
    let applied = ws.apply(remote, "tester", "seed").unwrap();
    (store, applied.counter)
}

fn checkpoint_of(store: &FsStore) -> permguard_cli::engine::workspace::config::Checkpoint {
    permguard_cli::engine::workspace::config::read_checkpoint(store, "main")
        .unwrap()
        .expect("a checkpoint exists after the seed apply")
}

/// A second author's edit lands on the remote, so a pull has work to do.
fn advance_remote(remote: &EngineRemote) {
    let (store_b, _) = seeded("advancer", remote);
    // (scratch is thread-keyed, so parallel tests never share this clone)
    let ws_b = Workspace::open(&store_b);
    store_b
        .write(
            "cedar/more.cedar",
            "@alias(\"writers\")\npermit(principal, action == Action::\"write\", resource);\n"
                .as_bytes(),
        )
        .unwrap();
    ws_b.pull(remote, false).unwrap();
    ws_b.apply(remote, "tester-b", "advance").unwrap();
}

// ---- the attacks ----

/// WP-7.1: an answer whose ref state is not the one its genuine statement signs moves nothing,
/// on the pull and on the apply.
#[test]
fn a_ref_state_the_statement_does_not_sign_is_refused_and_the_checkpoint_stays() {
    let honest = EngineRemote::new("misreport");
    let (store, _) = seeded("misreport", &honest);
    advance_remote(&honest);
    let before = checkpoint_of(&store);
    let hostile = HostileRemote {
        honest,
        lie: Lie::MisreportRefState,
    };
    let ws = Workspace::open(&store);

    let error = ws
        .pull(&hostile, false)
        .expect_err("a misreported state must be refused");
    assert!(
        error.message.contains("not the one its statement signs"),
        "{}",
        error.message
    );
    assert_eq!(checkpoint_of(&store), before, "the pull moves nothing");

    // The apply: brought up to date honestly, then an edit whose commit answer lies.
    ws.pull(&hostile.honest, false).unwrap();
    let synced = checkpoint_of(&store);
    store
        .write(
            "cedar/rules.cedar",
            "@alias(\"readers\")\npermit(principal, action == Action::\"list\", resource);\n"
                .as_bytes(),
        )
        .unwrap();
    let error = ws
        .apply(&hostile, "tester", "lie")
        .expect_err("a misreported commit answer must be refused");
    assert!(
        error.message.contains("not the one its statement signs"),
        "{}",
        error.message
    );
    assert_eq!(checkpoint_of(&store), synced, "the apply moves nothing");
}

/// BUG-0481: a ref store moved behind the plane to an older head at a higher counter, its cached
/// statement dropped so the plane signs it as it would a first state, is refused by a pull that
/// holds a newer head: history only moves forward, whatever the counter says.
#[test]
fn a_newer_head_that_does_not_descend_from_the_one_held_is_refused() {
    use permguard_control_plane::store::LedgerStore as _;

    let remote = EngineRemote::new("rewound");
    let (store, _) = seeded("rewound", &remote);
    let first = remote.store.read_ref("main").unwrap().unwrap();
    advance_remote(&remote);
    let ws = Workspace::open(&store);
    ws.pull(&remote, false).unwrap();
    let held = checkpoint_of(&store);
    let current = remote.store.read_ref("main").unwrap().unwrap();
    assert_eq!(held.head, current.head.to_string());

    let ledger = remote.store.root().to_path_buf();
    std::fs::write(
        ledger.join("refs").join("main"),
        format!(
            "{{\"version\":1,\"head\":\"{}\",\"counter\":{},\"previous\":\"{}\"}}\n",
            first.head,
            current.counter + 1,
            current.ref_digest().unwrap()
        ),
    )
    .unwrap();
    std::fs::remove_file(ledger.join("signatures").join("main")).unwrap();

    let error = ws
        .pull(&remote, false)
        .expect_err("an older head is not an advance");
    assert!(
        error.message.contains("does not descend"),
        "{}",
        error.message
    );
    assert_eq!(checkpoint_of(&store), held, "the pull moves nothing");
}

/// BUG-0431: an object held here and damaged at rest, one byte flipped, is fetched again from the
/// remote, which still holds it, and the pull goes on; before, every pull failed on it for good.
#[test]
fn a_damaged_local_object_is_fetched_again_and_the_pull_goes_on() {
    let remote = EngineRemote::new("damaged");
    let (store, _) = seeded("damaged", &remote);
    let held = checkpoint_of(&store);
    advance_remote(&remote);
    let hex = held.head.trim_start_matches("sha256:").to_owned();
    let path = store
        .root()
        .join(permguard_cli::engine::workspace::inventory::OBJECTS_DIR)
        .join(&hex[..2])
        .join(&hex[2..]);
    let mut bytes = std::fs::read(&path).expect("the head held is stored");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&path, &bytes).expect("damaged");

    Workspace::open(&store)
        .pull(&remote, false)
        .expect("the damaged object is fetched again");
    assert_ne!(checkpoint_of(&store).head, held.head, "the pull advanced");
    assert_ne!(
        std::fs::read(&path).expect("stored again"),
        bytes,
        "the object is whole again"
    );
}

#[test]
fn an_object_nobody_asked_for_is_refused_and_the_checkpoint_stays() {
    let honest = EngineRemote::new("smuggle");
    let (store, _) = seeded("smuggle", &honest);
    advance_remote(&honest);
    let before = checkpoint_of(&store);

    let hostile = HostileRemote {
        honest,
        lie: Lie::SmuggleObject,
    };
    let error = Workspace::open(&store)
        .pull(&hostile, false)
        .expect_err("a smuggled object must be refused");

    assert!(error.message.contains("not asked for"), "{}", error.message);
    assert_eq!(
        checkpoint_of(&store),
        before,
        "the checkpoint must not move"
    );
}

#[test]
fn a_withheld_closure_is_refused_and_the_checkpoint_stays() {
    let honest = EngineRemote::new("withhold");
    let (store, _) = seeded("withhold", &honest);
    advance_remote(&honest);
    let before = checkpoint_of(&store);

    let hostile = HostileRemote {
        honest,
        lie: Lie::WithholdObjects,
    };
    let error = Workspace::open(&store)
        .pull(&hostile, false)
        .expect_err("an incomplete closure must be refused");

    // A fetch answered in part is asked again (BUG-0443): a server that answers nothing asked
    // is refused there, before the closure is walked.
    assert!(
        error.message.contains("answered none of the"),
        "{}",
        error.message
    );
    assert_eq!(
        checkpoint_of(&store),
        before,
        "the checkpoint must not move"
    );
}

#[test]
fn a_head_signed_by_a_foreign_key_is_refused_everywhere_it_appears() {
    let honest = EngineRemote::new("foreign");
    let (store, _) = seeded("foreign", &honest);
    advance_remote(&honest);
    let before = checkpoint_of(&store);

    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let hostile = HostileRemote {
        honest,
        lie: Lie::ForeignSigner(Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()),
    };
    let ws = Workspace::open(&store);

    // The pull path refuses before anything advances.
    let error = ws
        .pull(&hostile, false)
        .expect_err("a forged head must be refused");
    assert!(
        error.message.contains("does not verify"),
        "{}",
        error.message
    );
    assert_eq!(
        checkpoint_of(&store),
        before,
        "the checkpoint must not move"
    );

    // And verify says the same thing about the advertised ref.
    let error = ws
        .verify(&hostile)
        .expect_err("verify must refuse the forgery too");
    assert!(
        error.message.contains("does not verify"),
        "{}",
        error.message
    );
    // TC-1: a verification that ran and did not pass, which the command answers with exit 2.
    assert!(error.unverified, "the forgery is a failed verification");
}

#[test]
fn a_forged_commit_acknowledgement_never_advances_the_checkpoint() {
    // The push half of the same defense: the server accepts the commit but
    // answers with a statement the ring cannot vouch for — the apply fails
    // *after* the CAS, and the local checkpoint still refuses to move.
    let honest = EngineRemote::new("forged-ack");
    let (store, _) = seeded("forged-ack", &honest);
    let before = checkpoint_of(&store);

    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let hostile = HostileRemote {
        honest,
        lie: Lie::ForeignSigner(Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()),
    };
    let ws = Workspace::open(&store);
    store
        .write(
            "cedar/extra.cedar",
            "@alias(\"extra\")\npermit(principal, action == Action::\"list\", resource);\n"
                .as_bytes(),
        )
        .unwrap();

    let error = ws
        .apply(&hostile, "tester", "forged")
        .expect_err("a forged acknowledgement must be refused");
    assert!(
        error.message.contains("does not verify"),
        "{}",
        error.message
    );
    assert_eq!(
        checkpoint_of(&store),
        before,
        "the checkpoint must not move"
    );
}

#[test]
fn without_a_tracked_ledger_the_syncing_commands_say_what_to_do() {
    let remote = EngineRemote::new("untracked");
    let store = FsStore::new(scratch("untracked"));
    let ws = Workspace::open(&store);
    ws.init("untracked", &["cedar"]).unwrap();

    for error in [
        ws.pull(&remote, false)
            .expect_err("pull needs a tracked ledger"),
        ws.apply(&remote, "t", "m")
            .expect_err("apply needs a tracked ledger"),
        ws.verify(&remote)
            .expect_err("verify needs a tracked ledger"),
    ] {
        assert!(
            error.message.contains("permguard checkout"),
            "{}",
            error.message
        );
        // A verification that could not run is a usage error, never a failed one (TC-1).
        assert!(!error.unverified, "{}", error.message);
    }
}

#[test]
fn a_corrupt_local_checkpoint_stops_the_sync_instead_of_trusting_it() {
    let honest = EngineRemote::new("corrupt-cp");
    let (store, _) = seeded("corrupt-cp", &honest);

    store
        .write(
            ".permguard/refs/main",
            br#"{"head":"not-a-digest","counter":1}"#,
        )
        .unwrap();

    let error = Workspace::open(&store)
        .pull(&honest, false)
        .expect_err("a corrupt checkpoint must stop the pull");
    assert!(
        error.message.to_lowercase().contains("checkpoint"),
        "{}",
        error.message
    );
}

// ---- the pinned Host identity (iteration 06, D9) ----

/// What `verify_anchor` answers for `remote`'s own `control.attest` set: its authority, epoch 1,
/// the set's digest and the set itself.
fn anchor_of(remote: &EngineRemote, epoch: u64) -> permguard_client::verify::Anchor {
    let jwks = published(&remote.key);
    permguard_client::verify::Anchor {
        host_id: HostId::from_bytes([0x11; 16]),
        first_fingerprint: "sha256:pinned".to_owned(),
        fingerprint: "sha256:pinned".to_owned(),
        epoch,
        key_set_digest: permguard_client::verify::key_set_digest_of(&jwks, epoch)
            .expect("the test set digests"),
        jwks,
    }
}

/// D9: through the pin, the honest remote still pulls; a server that took over the endpoint
/// with keys of its own, its key ring serving them, is refused before anything moves, because
/// the key ring read is the one the pinned identity attested, never the one the server serves.
#[test]
fn a_server_signing_with_keys_of_its_own_is_refused_through_the_pin() {
    let honest = EngineRemote::new("pinned-honest");
    let (store, _) = seeded("pinned-honest", &honest);
    advance_remote(&honest);
    let anchor = anchor_of(&honest, 1);

    // The impostor holds a ledger of the same name, every head signed with its own key.
    let impostor = EngineRemote::new("pinned-impostor");
    let _ = seeded("pinned-impostor", &impostor);
    advance_remote(&impostor);
    let impostor = permguard_client::anchored::Anchored::new(impostor, anchor.clone());
    let before = checkpoint_of(&store);
    let ws = Workspace::open(&store);
    let error = ws
        .pull(&impostor, false)
        .expect_err("a head signed with the impostor's keys must be refused");
    assert!(
        error.message.contains("the ring has no key"),
        "{}",
        error.message
    );
    assert_eq!(
        checkpoint_of(&store),
        before,
        "the checkpoint must not move"
    );

    let pinned = permguard_client::anchored::Anchored::new(honest, anchor);
    ws.pull(&pinned, false)
        .expect("the honest remote pulls through the pin");
    assert!(
        checkpoint_of(&store).counter > before.counter,
        "the honest pull advances the checkpoint"
    );
}

/// D9: a pull through the pin is bound to the ring the pinned identity attested; a head signed
/// under another epoch of it is refused before anything is fetched.
#[test]
fn a_head_signed_under_a_ring_the_pin_does_not_name_is_refused() {
    let honest = EngineRemote::new("pinned-epoch");
    let (store, _) = seeded("pinned-epoch", &honest);
    advance_remote(&honest);
    let before = checkpoint_of(&store);

    let pinned = permguard_client::anchored::Anchored::new(honest, anchor_of_epoch_two());
    let error = Workspace::open(&store)
        .pull(&pinned, false)
        .expect_err("a head signed under epoch 1 is refused when the pin names epoch 2");
    assert!(!error.message.is_empty());
    assert_eq!(
        checkpoint_of(&store),
        before,
        "the checkpoint must not move"
    );
}

/// The honest test key's set, as an anchor naming epoch 2 of it.
fn anchor_of_epoch_two() -> permguard_client::verify::Anchor {
    let other = EngineRemote::new("epoch-two");
    anchor_of(&other, 2)
}

/// BUG-0431: an object of the closure gone from the store is fetched again the same way.
#[test]
fn a_missing_local_object_is_fetched_again_and_the_pull_goes_on() {
    let remote = EngineRemote::new("missing");
    let (store, _) = seeded("missing", &remote);
    let held = checkpoint_of(&store);
    advance_remote(&remote);
    let hex = held.head.trim_start_matches("sha256:").to_owned();
    let path = store
        .root()
        .join(permguard_cli::engine::workspace::inventory::OBJECTS_DIR)
        .join(&hex[..2])
        .join(&hex[2..]);
    std::fs::remove_file(&path).expect("removed");

    Workspace::open(&store)
        .pull(&remote, false)
        .expect("the missing object is fetched again");
    assert_ne!(checkpoint_of(&store).head, held.head, "the pull advanced");
    assert!(path.exists(), "the object is held again");
}
