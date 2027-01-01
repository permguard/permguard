// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A mirror's remote over a `policy.mirror` task session (WP-7.2a).
//!
//! ```text
//! round ─▶ MemberTasks::open(task)        the member opens; the lease is verified and kept
//!       ─▶ list_ledgers                          what the task's resource covers, by id
//!       ─▶ per ledger: TaskRemote                the same pull, verification and checkpoint as
//!            negotiate_pull, key_ring, fetch      over a URL, its reads carried on the session
//! ```
//!
//! The session is authenticated by the membership: the coordinator its proof proved, the lease
//! bound to the connection. Nothing here names a URL, a TLS root or a statement key.

use std::sync::Arc;

use permguard_core::identifier::{HostId, LedgerId, ZoneId};
use permguard_host::tasks::member::{MemberSession, MemberTask};
use permguard_mirror::remote::{RefAnswer, Remote};
use permguard_notp::{
    CommitPushRequest, CommitPushResponse, FetchObjectsRequest, FetchObjectsResponse,
    GetRefRequest, GetRefResponse, LedgerIds, ListLedgersAnswer, ListLedgersRequest,
    MAX_LISTED_LEDGERS, MirrorOperation, MirrorRequest, NegotiatePullRequest,
    NegotiatePullResponse, NegotiatePushRequest, NegotiatePushResponse, UploadObjectsRequest,
    UploadObjectsResponse,
};

/// One open session, shared by the ledgers a round mirrors over it: one message, one answer, in
/// order.
pub type Shared = Arc<tokio::sync::Mutex<Box<dyn MemberSession>>>;

/// Why a task's ledgers were not listed this round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlisted {
    pub detail: String,
    /// The coordinator's code, when it answered and refused (BUG-0434, BUG-0435): it is up, and
    /// said no, which is not a coordinator that did not answer.
    pub refused: Option<String>,
}

impl From<String> for Unlisted {
    fn from(detail: String) -> Self {
        Self {
            detail,
            refused: None,
        }
    }
}

impl std::fmt::Display for Unlisted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

/// The code of `refusal` when the coordinator gave it: a refusal raised on this side, its
/// connection lost or no session to send on, is `unavailable` and names none.
pub fn refused_by_coordinator(
    refusal: &permguard_host::tasks::member::MemberRefusal,
) -> Option<String> {
    (refusal.code != permguard_core::codes::common::UNAVAILABLE).then(|| refusal.code.clone())
}

/// The ledgers `task`'s resource covers, as the coordinator lists them over `session`, a page at
/// a time (BUG-0446, BUG-0448), and, when the member names the ledgers it `held` under the task,
/// those among them the coordinator deleted (BUG-0192), named across the pages in parts a request
/// carries.
///
/// A coordinator that predates the question refuses its body: it is asked again without one, and
/// its answer names no deletion. One that predates paging refuses `after`: its listing stays the
/// pages it gave, not complete, and the deletions it named.
pub async fn list(
    session: &Shared,
    task: &MemberTask,
    held: &[LedgerIds],
    round: &permguard_notp::Round,
) -> Result<ListLedgersAnswer, Unlisted> {
    let ask = |body: Vec<u8>| async move {
        let message = MirrorRequest {
            operation: MirrorOperation::ListLedgers,
            zone: String::new(),
            ledger: String::new(),
            body,
        }
        .encode()
        .map_err(|error| Unlisted::from(format!("encoding the listing: {error}")))?;
        let answer = session
            .lock()
            .await
            .call(message)
            .await
            .map_err(|refusal| Unlisted {
                refused: refused_by_coordinator(&refusal),
                detail: format!("listing the ledgers of task `{}`: {refusal}", task.task_id),
            })?;
        ListLedgersAnswer::decode(&answer)
            .map_err(|error| Unlisted::from(format!("the listing: {error}")))
    };
    let mut parts = held_parts(held, task.max_body_bytes).into_iter();
    let mut whole = ListLedgersAnswer {
        ledgers: Vec::new(),
        complete: false,
        deleted: (!held.is_empty()).then(Vec::new),
        fences: None,
    };
    let mut after: Option<LedgerIds> = None;
    let mut first = true;
    loop {
        let part = parts.next();
        let paging = after.is_some();
        // The round's first listing carries what the replica reports (Tenants).
        let reporting = std::mem::take(&mut first);
        let page = {
            let body = ListLedgersRequest {
                held: part.clone().unwrap_or_default(),
                after: after.clone(),
                round: reporting.then(|| round.clone()),
            }
            .encode()
            .map_err(|error| Unlisted::from(format!("encoding the listing: {error}")))?;
            match ask(body).await {
                Ok(page) => page,
                Err(error) if paging => {
                    tracing::warn!(
                        event.name = "sync.listing_unpaged",
                        component = "sync",
                        task = task.task_id.as_str(),
                        listed = whole.ledgers.len(),
                        error = %error,
                        "the coordinator refused the next page of its listing: the ledgers past \
                         the ones it named are not mirrored, nor reaped"
                    );
                    return Ok(whole);
                }
                Err(error) => {
                    tracing::debug!(
                        event.name = "sync.listing_without_deletions",
                        component = "sync",
                        task = task.task_id.as_str(),
                        error = %error,
                        "the coordinator refused a listing that names the mirrored ledgers: \
                         asked again without them, its deletions are not known this round"
                    );
                    whole.deleted = None;
                    parts = Vec::new().into_iter();
                    ask(Vec::new()).await?
                }
            }
        };
        if reporting {
            whole.fences.clone_from(&page.fences);
        }
        match (&mut whole.deleted, page.deleted) {
            (Some(deleted), Some(found)) => deleted.extend(found),
            (deleted, None) if part.is_some() => *deleted = None,
            _ => {}
        }
        if !whole.complete {
            // A page that does not start past the cursor comes from a coordinator that does not
            // page, whatever it says: the listing stays what it gave.
            if let (Some(after), Some(first)) = (&after, page.ledgers.first())
                && (first.zone_id, first.ledger_id) <= (after.zone_id, after.ledger_id)
            {
                tracing::warn!(
                    event.name = "sync.listing_unpaged",
                    component = "sync",
                    task = task.task_id.as_str(),
                    listed = whole.ledgers.len(),
                    "the coordinator answered the next page of its listing from its start: the \
                     ledgers past the ones it named are not mirrored, nor reaped"
                );
                return Ok(whole);
            }
            if !page.complete && page.ledgers.is_empty() {
                return Err(Unlisted::from(format!(
                    "listing the ledgers of task `{}`: the coordinator said its listing goes on \
                     and named no ledger",
                    task.task_id
                )));
            }
            whole.complete = page.complete;
            whole.ledgers.extend(page.ledgers);
            after = whole.ledgers.last().map(|last| LedgerIds {
                zone_id: last.zone_id,
                ledger_id: last.ledger_id,
            });
        }
        if whole.complete && parts.len() == 0 {
            return Ok(whole);
        }
    }
}

/// `held`, sorted and each once, in parts one listing request carries: at most
/// [`MAX_LISTED_LEDGERS`] and half what the task lets a message carry, so the deletions a page
/// answers leave room for its ledgers.
fn held_parts(held: &[LedgerIds], max_body_bytes: u64) -> Vec<Vec<LedgerIds>> {
    let mut held = held.to_vec();
    held.sort();
    held.dedup();
    let budget = usize::try_from(max_body_bytes)
        .unwrap_or(usize::MAX)
        .min(permguard_host::tasks::MAX_BODY_BYTES)
        / 2;
    let mut parts: Vec<Vec<LedgerIds>> = Vec::new();
    let mut taken = 0usize;
    for ids in held {
        // The ids, their map and labels, and the longest heads their texts take.
        let bytes = ids.zone_id.to_string().len() + ids.ledger_id.to_string().len() + 13;
        match parts.last_mut() {
            Some(part) if part.len() < MAX_LISTED_LEDGERS && taken + bytes <= budget => {
                taken += bytes;
                part.push(ids);
            }
            _ => {
                taken = bytes;
                parts.push(vec![ids]);
            }
        }
    }
    parts
}

pub use super::state::RING_BINDING;

/// Pulls one ledger over its task session (WP-7.2b), the shared pull bound to the membership: the ring never goes back nor forks at one epoch, checked before anything is
/// fetched; the statement verifies under the coordinator's `control.attest` keys only, names the
/// task's coordinator as its authority and that set's epoch and key-set digest. The switch, the binding
/// with it, is the caller's, through the mirror's journal (WP-7.2c).
///
/// `reanchor` when the membership was re-anchored since the mirror was last verified: the
/// coordinator was restored from a snapshot, and its head is taken in place of the checkpoint,
/// which names a history the coordinator lost (BUG-0445). Also when the checkpoint does not parse
/// and no journal holds a state: the mirror is pulled as one never verified, still bound to the
/// coordinator and its set (BUG-0431).
pub fn verified_pull(
    store: &dyn permguard_mirror::store::Store,
    tracked: &permguard_mirror::pull::TrackedRef,
    remote: &TaskRemote,
    ring: &permguard_host::tasks::member::VerifiedRing,
    coordinator: HostId,
    reanchor: bool,
) -> Result<permguard_mirror::pull::VerifiedHead, String> {
    use permguard_mirror::pull;

    let expected = pull::Expected {
        authority_host_id: coordinator,
        ring_epoch: ring.epoch,
        key_set_digest: permguard_objects::digest::Digest::from_raw(ring.key_set_digest),
    };
    if reanchor {
        return pull::fetch_closure_reanchoring(store, "objects", remote, tracked, &expected);
    }
    pull::fetch_closure_expecting(
        store,
        "objects",
        "refs/main",
        remote,
        tracked,
        Some(&expected),
    )
}

/// The reads of one ledger over a task session, for the shared pull.
pub struct TaskRemote {
    session: Shared,
    runtime: tokio::runtime::Handle,
    zone_id: ZoneId,
    ledger_id: LedgerId,
    /// The signed task's bound on a message: a read larger than it is never sent.
    max_body_bytes: u64,
    /// The JWKS document of the coordinator's `control.attest` set (WP-7.2b).
    keys: Vec<u8>,
}

impl TaskRemote {
    /// The reads of `zone_id`/`ledger_id` over `session`, from a blocking thread of `runtime`.
    ///
    /// Each read blocks on `runtime` from the thread the pull runs on: a `spawn_blocking` thread
    /// of the multi-threaded runtime every binary runs, never a runtime worker.
    pub fn new(
        session: Shared,
        runtime: tokio::runtime::Handle,
        zone_id: ZoneId,
        ledger_id: LedgerId,
        max_body_bytes: u64,
        ring: &permguard_host::tasks::member::VerifiedRing,
    ) -> Self {
        // The set's keys as the JWKS document the statement verification reads; a key that is not
        // JSON is left out, and what it signed does not verify.
        let keys: Vec<serde_json::Value> = ring
            .keys
            .iter()
            .filter_map(|key| serde_json::from_str(key).ok())
            .collect();
        Self {
            session,
            runtime,
            zone_id,
            ledger_id,
            max_body_bytes,
            keys: serde_json::to_vec(&serde_json::json!({ "keys": keys })).unwrap_or_default(),
        }
    }

    fn call(&self, operation: MirrorOperation, body: Vec<u8>) -> Result<Vec<u8>, Refused> {
        let message = MirrorRequest {
            operation,
            zone: self.zone_id.to_string(),
            ledger: self.ledger_id.to_string(),
            body,
        }
        .encode()
        .map_err(|error| Refused::other(format!("encoding the read: {error}")))?;
        if u64::try_from(message.len()).unwrap_or(u64::MAX) > self.max_body_bytes {
            return Err(Refused::other(format!(
                "a read of {} bytes is beyond the {} bytes the task allows a message",
                message.len(),
                self.max_body_bytes
            )));
        }
        let session = Arc::clone(&self.session);
        self.runtime
            .block_on(async move { session.lock().await.call(message).await })
            .map_err(|refusal| Refused {
                code: refusal.code.clone(),
                detail: refusal.to_string(),
            })
    }
}

/// A read the session refused, with the coordinator's code when it gave one.
struct Refused {
    code: String,
    detail: String,
}

impl Refused {
    fn other(detail: String) -> Self {
        Self {
            code: String::new(),
            detail,
        }
    }
}

impl Remote for TaskRemote {
    /// The session names ledgers by id only: a name is never resolved here.
    fn resolve(&self, zone: &str, ledger: &str) -> Result<(ZoneId, LedgerId), String> {
        if (ZoneId::parse(zone), LedgerId::parse(ledger))
            == (Some(self.zone_id), Some(self.ledger_id))
        {
            Ok((self.zone_id, self.ledger_id))
        } else {
            Err("a task session names its ledger by id, and only the one it was opened for".into())
        }
    }

    /// The coordinator's `control.attest` keys the session verified (WP-7.2b): never a ring the
    /// coordinator hands over the session, which could name any key it likes.
    fn keyring(&self) -> Result<Vec<u8>, String> {
        Ok(self.keys.clone())
    }

    fn get_ref(&self, r#ref: &str) -> Result<Option<RefAnswer>, String> {
        let body = GetRefRequest {
            r#ref: r#ref.to_owned(),
        }
        .encode()
        .map_err(|error| error.to_string())?;
        match self.call(MirrorOperation::GetRef, body) {
            Ok(answer) => {
                let answer = GetRefResponse::decode(&answer).map_err(|error| error.to_string())?;
                Ok(Some(RefAnswer {
                    head: answer.head.to_string(),
                    counter: answer.counter,
                    statement: answer.statement,
                    ref_digest: answer.ref_digest.to_string(),
                }))
            }
            Err(refused) if refused.code == permguard_core::codes::common::NOT_FOUND => Ok(None),
            Err(refused) => Err(refused.detail),
        }
    }

    fn negotiate_push(&self, _: &NegotiatePushRequest) -> Result<NegotiatePushResponse, String> {
        Err(PULL_ONLY.to_owned())
    }

    fn upload(&self, _: &UploadObjectsRequest) -> Result<UploadObjectsResponse, String> {
        Err(PULL_ONLY.to_owned())
    }

    fn commit_push(&self, _: &CommitPushRequest) -> Result<CommitPushResponse, String> {
        Err(PULL_ONLY.to_owned())
    }

    fn negotiate_pull(
        &self,
        request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse, String> {
        let body = request.encode().map_err(|error| error.to_string())?;
        let answer = self
            .call(MirrorOperation::NegotiatePull, body)
            .map_err(|refused| refused.detail)?;
        NegotiatePullResponse::decode(&answer).map_err(|error| error.to_string())
    }

    fn fetch(&self, request: &FetchObjectsRequest) -> Result<FetchObjectsResponse, String> {
        let body = request.encode().map_err(|error| error.to_string())?;
        let answer = self
            .call(MirrorOperation::FetchObjects, body)
            .map_err(|refused| refused.detail)?;
        FetchObjectsResponse::decode(&answer).map_err(|error| error.to_string())
    }
}

/// What a push over a mirror's session is refused with: `policy.mirror` reads.
const PULL_ONLY: &str = "a policy.mirror task session only reads";

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Mutex;

    use base64::Engine as _;
    use permguard_host::tasks::member::{MemberRefusal, VerifiedRing};
    use permguard_mirror::pull::TrackedRef;
    use permguard_mirror::store::Store as _;
    use permguard_objects::digest::Digest;
    use permguard_objects::object::{Blob, Commit, Object, Tree};
    use permguard_objects::statement::{HeadStatement, SignedHead};
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    use super::*;

    type Answer = Box<dyn Fn(&MirrorRequest) -> Result<Vec<u8>, MemberRefusal> + Send>;

    /// A session answering from a script, keeping every message it carried.
    struct Scripted {
        carried: Arc<Mutex<Vec<MirrorRequest>>>,
        answer: Answer,
    }

    impl MemberSession for Scripted {
        fn report(
            &mut self,
            _resources: Vec<permguard_host::tasks::progress::ProgressResource>,
        ) -> permguard_core::BoxFuture<'_, Result<(), MemberRefusal>> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn ring(&self) -> Option<VerifiedRing> {
            None
        }

        fn call(
            &mut self,
            body: Vec<u8>,
        ) -> permguard_core::BoxFuture<'_, Result<Vec<u8>, MemberRefusal>> {
            let request = MirrorRequest::decode(&body).expect("a mirror message");
            let answered = (self.answer)(&request);
            self.carried.lock().expect("the log").push(request);
            Box::pin(std::future::ready(answered))
        }
    }

    fn keypair(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("a key")
    }

    fn jwk(kid: &str, key: &Ed25519KeyPair) -> String {
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.public_key().as_ref());
        format!(
            r#"{{"kid":"{kid}","kty":"OKP","crv":"Ed25519","x":"{x}","alg":"EdDSA","use":"sig"}}"#
        )
    }

    const COORDINATOR: HostId = HostId::from_bytes([0x11; 16]);

    /// The `kid` `key` is published under in the `control.attest` ring.
    fn kid_of(key: &Ed25519KeyPair) -> String {
        permguard_objects::crypto::thumbprint::kid(
            "0198f2aa-0000-7000-8000-000000000001.control.attest",
            &permguard_objects::crypto::thumbprint::jwk_thumbprint(
                permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
                key.public_key().as_ref(),
            )
            .expect("a thumbprint"),
        )
    }

    /// The membership's pin: `key` at epoch 2, the set it digests to.
    fn pinned(key: &Ed25519KeyPair) -> VerifiedRing {
        let published = jwk(&kid_of(key), key);
        let set = format!(r#"{{"keys":[{published}]}}"#);
        VerifiedRing {
            epoch: 2,
            key_set_digest: *permguard_mirror::verify::key_set_digest_of(set.as_bytes(), 2)
                .expect("the pinned set digests")
                .raw(),
            binding: b"the binding".to_vec(),
            keys: vec![published],
        }
    }

    /// A one-commit closure: its objects and its head.
    fn closure() -> (Vec<Vec<u8>>, Digest) {
        closure_of("first")
    }

    /// [`closure`], its commit message `message`: another message, another head.
    fn closure_of(message: &str) -> (Vec<Vec<u8>>, Digest) {
        let manifest = Blob {
            media_type: "application/vnd.permguard.policy.cedar".into(),
            data: b"permit(principal, action, resource);".to_vec(),
        }
        .encode()
        .expect("a blob");
        let tree = Tree {
            entries: Vec::new(),
        }
        .encode()
        .expect("a tree");
        let commit = Commit {
            tree: Digest::compute(&tree),
            manifest: Digest::compute(&manifest),
            predecessors: Vec::new(),
            author: "test".into(),
            author_at: 1_700_000_000,
            message: message.into(),
        }
        .encode()
        .expect("a commit");
        let head = Digest::compute(&commit);
        (vec![commit, tree, manifest], head)
    }

    const ZONE: ZoneId = ZoneId::from_bytes([0x5a; 16]);
    const LEDGER: LedgerId = LedgerId::from_bytes([0x1e; 16]);

    /// The statement of `head` as the coordinator would sign it, every binding field given.
    fn statement(head: &Digest, authority: HostId, epoch: u64, set: &Digest) -> HeadStatement {
        HeadStatement {
            zone: ZONE.to_string(),
            ledger: LEDGER.to_string(),
            r#ref: "main".into(),
            digest: head.clone(),
            counter: 1,
            signed_at: 1_700_000_000,
            authority_host_id: authority,
            ref_digest: Digest::compute(b"ref state"),
            ring_epoch: epoch,
            key_set_digest: set.clone(),
        }
    }

    /// A session that negotiates `signed` and serves `objects`, never anything else.
    fn serving(signed: Vec<u8>, statement: HeadStatement, objects: Vec<Vec<u8>>) -> Answer {
        Box::new(move |request: &MirrorRequest| {
            let encoded = match request.operation {
                MirrorOperation::NegotiatePull => NegotiatePullResponse {
                    head: statement.digest.clone(),
                    counter: statement.counter,
                    statement: signed.clone(),
                    missing: objects.iter().map(|bytes| Digest::compute(bytes)).collect(),
                    max_batch_bytes: 1 << 20,
                    max_batch_objects: 64,
                    compression: None,
                    transfer_id: [7; 16],
                    ref_digest: statement.ref_digest.clone(),
                    expiry: 60,
                }
                .encode(),
                MirrorOperation::FetchObjects => {
                    let asked = FetchObjectsRequest::decode(&request.body).expect("a fetch");
                    FetchObjectsResponse {
                        objects: objects
                            .iter()
                            .filter(|bytes| asked.digests.contains(&Digest::compute(bytes)))
                            .cloned()
                            .collect(),
                        compression: None,
                        expiry: 60,
                    }
                    .encode()
                }
                other => panic!("a task pull never asks {other:?}"),
            };
            Ok(encoded.expect("it encodes"))
        })
    }

    fn answer_basic(request: &MirrorRequest) -> Result<Vec<u8>, MemberRefusal> {
        let encoded = match request.operation {
            MirrorOperation::GetRef => {
                let asked = GetRefRequest::decode(&request.body).expect("a ref read");
                if asked.r#ref != "main" {
                    return Err(MemberRefusal {
                        code: permguard_core::codes::common::NOT_FOUND.to_owned(),
                        reason: "no such ref".to_owned(),
                    });
                }
                GetRefResponse {
                    head: Digest::compute(b"head"),
                    counter: 3,
                    statement: vec![1, 2, 3],
                    ref_digest: Digest::compute(b"ref"),
                }
                .encode()
            }
            MirrorOperation::NegotiatePull => NegotiatePullResponse {
                head: Digest::compute(b"head"),
                counter: 3,
                statement: vec![1, 2, 3],
                missing: vec![Digest::compute(b"head")],
                max_batch_bytes: 1024,
                max_batch_objects: 8,
                compression: None,
                transfer_id: [7; 16],
                ref_digest: Digest::compute(b"ref"),
                expiry: 60,
            }
            .encode(),
            MirrorOperation::FetchObjects => FetchObjectsResponse {
                objects: vec![b"object".to_vec()],
                compression: None,
                expiry: 60,
            }
            .encode(),
            MirrorOperation::KeyRing => panic!("a task mirror never asks the session for keys"),
            MirrorOperation::ListLedgers => ListLedgersAnswer {
                fences: None,
                ledgers: Vec::new(),
                complete: true,
                deleted: None,
            }
            .encode(),
        };
        Ok(encoded.expect("it encodes"))
    }

    fn remote_with(
        max_body_bytes: u64,
        ring: &VerifiedRing,
        answer: Answer,
    ) -> (TaskRemote, Arc<Mutex<Vec<MirrorRequest>>>) {
        let carried = Arc::new(Mutex::new(Vec::new()));
        let session: Shared = Arc::new(tokio::sync::Mutex::new(Box::new(Scripted {
            carried: Arc::clone(&carried),
            answer,
        })));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        let handle = runtime.handle().clone();
        // The runtime outlives the remote: this test drives it from its own thread.
        std::mem::forget(runtime);
        (
            TaskRemote::new(session, handle, ZONE, LEDGER, max_body_bytes, ring),
            carried,
        )
    }

    fn remote(max_body_bytes: u64) -> (TaskRemote, Arc<Mutex<Vec<MirrorRequest>>>) {
        remote_with(max_body_bytes, &pinned(&keypair(1)), Box::new(answer_basic))
    }

    /// WP-7.2a: every read names its ledger by id and travels as its own operation; an absent ref
    /// is an absent ref, and a mirror's session never pushes. WP-7.2b: the keys are the pinned
    /// set, never asked of the session.
    #[test]
    fn each_read_travels_as_its_operation_and_names_its_ledger() {
        let (remote, carried) = remote(1 << 20);

        let advertised = remote.get_ref("main").expect("read").expect("a ref");
        assert_eq!(advertised.counter, 3);
        assert!(
            remote.get_ref("other").expect("read").is_none(),
            "not found is absent"
        );
        let negotiated = remote
            .negotiate_pull(&NegotiatePullRequest {
                r#ref: "main".into(),
                at: None,
                have: Vec::new(),
                checkpoint: None,
            })
            .expect("negotiated");
        assert_eq!(negotiated.missing, vec![Digest::compute(b"head")]);
        let fetched = remote
            .fetch(&FetchObjectsRequest {
                digests: vec![Digest::compute(b"head")],
                accept_compression: None,
                transfer_id: [7; 16],
            })
            .expect("fetched");
        assert_eq!(fetched.objects, vec![b"object".to_vec()]);
        let keys: serde_json::Value =
            serde_json::from_slice(&remote.keyring().expect("the ring")).expect("a JWKS");
        assert_eq!(
            keys["keys"][0]["kid"],
            serde_json::json!(kid_of(&keypair(1)))
        );

        let carried = carried.lock().expect("the log").clone();
        assert_eq!(
            carried
                .iter()
                .map(|request| request.operation)
                .collect::<Vec<_>>(),
            vec![
                MirrorOperation::GetRef,
                MirrorOperation::GetRef,
                MirrorOperation::NegotiatePull,
                MirrorOperation::FetchObjects,
            ],
            "the keys never travelled"
        );
        assert!(
            carried
                .iter()
                .all(|request| (request.zone.as_str(), request.ledger.as_str())
                    == (ZONE.to_string().as_str(), LEDGER.to_string().as_str())),
            "{carried:?}"
        );

        assert!(
            remote
                .resolve(&ZONE.to_string(), &LEDGER.to_string())
                .is_ok()
        );
        assert!(
            remote.resolve("acme", "main").is_err(),
            "names are not resolved"
        );
        assert!(
            remote
                .commit_push(&CommitPushRequest {
                    r#ref: "main".to_owned(),
                    transfer_id: [1; 16],
                    new_head: Digest::compute(b"head"),
                    expected_ref: None,
                    request_id: "r".to_owned(),
                })
                .is_err(),
            "a mirror never pushes"
        );
    }

    /// WP-7.2a: a read exactly as large as the signed task allows a message is sent; one byte
    /// more is never sent.
    #[test]
    fn a_read_is_sent_up_to_the_task_bound_and_never_past_it() {
        let exact = MirrorRequest {
            operation: MirrorOperation::GetRef,
            zone: ZONE.to_string(),
            ledger: LEDGER.to_string(),
            body: GetRefRequest {
                r#ref: "main".into(),
            }
            .encode()
            .expect("it encodes"),
        }
        .encode()
        .expect("it encodes")
        .len() as u64;
        let (at, carried) = remote(exact);
        at.get_ref("main").expect("at the bound").expect("a ref");
        assert_eq!(carried.lock().expect("the log").len(), 1);
        let (below, carried) = remote(exact - 1);
        let refused = below.get_ref("main").expect_err("one byte past the bound");
        assert!(refused.contains("the task allows"), "{refused}");
        assert!(
            carried.lock().expect("the log").is_empty(),
            "nothing went out"
        );
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pg-task-pull-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory");
        dir
    }

    fn tracked() -> TrackedRef {
        TrackedRef {
            zone_id: ZONE,
            ledger_id: LEDGER,
            r#ref: "main".into(),
        }
    }

    /// BUG-0443: a coordinator that answers each fetch in part, as it does within a task answer's
    /// bound, is asked the rest again until the closure is whole; one that answers nothing asked
    /// is refused rather than asked forever.
    #[test]
    fn a_fetch_answered_in_part_asks_the_rest_again() {
        let key = keypair(1);
        let ring = pinned(&key);
        let (objects, head) = closure();
        let set = Digest::from_raw(ring.key_set_digest);
        let statement = statement(&head, COORDINATOR, ring.epoch, &set);
        let signed = SignedHead::sign(&statement, &key, kid_of(&key).as_bytes())
            .expect("signed")
            .encode()
            .expect("encoded");
        let one_at_a_time = |answered: usize| -> Answer {
            let whole = serving(signed.clone(), statement.clone(), objects.clone());
            Box::new(move |request: &MirrorRequest| {
                let encoded = whole(request)?;
                if request.operation != MirrorOperation::FetchObjects {
                    return Ok(encoded);
                }
                let mut answer = FetchObjectsResponse::decode(&encoded).expect("a fetch answer");
                answer.objects.truncate(answered);
                Ok(answer.encode().expect("it encodes"))
            })
        };

        let (remote, carried) = remote_with(1 << 20, &ring, one_at_a_time(1));
        let store = permguard_mirror::FsStore::new(scratch("in-part"));
        let verified = verified_pull(&store, &tracked(), &remote, &ring, COORDINATOR, false)
            .expect("the closure comes whole");
        assert_eq!(verified.fetched, objects.len());
        let fetches = carried
            .lock()
            .expect("the log")
            .iter()
            .filter(|request| request.operation == MirrorOperation::FetchObjects)
            .count();
        assert_eq!(fetches, objects.len(), "one object an answer");

        let (remote, _) = remote_with(1 << 20, &ring, one_at_a_time(0));
        let store = permguard_mirror::FsStore::new(scratch("none-of-it"));
        let refused = verified_pull(&store, &tracked(), &remote, &ring, COORDINATOR, false)
            .expect_err("nothing asked came");
        assert!(refused.contains("answered none of the"), "{refused}");
    }

    /// WP-7.2b: a statement signed under the pinned set, naming the task's coordinator and the
    /// pin's epoch and set, pulls the closure and keeps the binding.
    #[test]
    fn a_statement_under_the_pinned_set_and_its_coordinator_pulls() {
        let key = keypair(1);
        let ring = pinned(&key);
        let (objects, head) = closure();
        let set = Digest::from_raw(ring.key_set_digest);
        let statement = statement(&head, COORDINATOR, ring.epoch, &set);
        let signed = SignedHead::sign(&statement, &key, kid_of(&key).as_bytes())
            .expect("signed")
            .encode()
            .expect("encoded");
        let signed_bytes = signed.clone();
        let (remote, _) = remote_with(1 << 20, &ring, serving(signed, statement, objects.clone()));
        let root = scratch("pinned");
        let store = permguard_mirror::FsStore::new(&root);

        let verified = verified_pull(&store, &tracked(), &remote, &ring, COORDINATOR, false)
            .expect("verified");
        assert_eq!(verified.head, head);
        assert_eq!(
            verified.statement, signed_bytes,
            "the exact statement it verified"
        );
        let mut closure: Vec<Digest> = objects.iter().map(|bytes| Digest::compute(bytes)).collect();
        closure.sort();
        assert_eq!(
            verified.closure, closure,
            "every object of the closure, sorted"
        );
    }

    /// WP-7.2b: whatever the session would say of keys, a statement is refused when it is signed
    /// by a key the membership does not pin, names another authority, or names another epoch or
    /// set than the pin; nothing is kept of it.
    #[test]
    fn a_statement_outside_the_pin_or_its_coordinator_is_refused() {
        let key = keypair(1);
        let stranger = keypair(9);
        let ring = pinned(&key);
        let (objects, head) = closure();
        let set = Digest::from_raw(ring.key_set_digest);
        let cases: [(&str, &Ed25519KeyPair, HeadStatement, &str); 4] = [
            (
                "a key the membership does not pin",
                &stranger,
                statement(&head, COORDINATOR, ring.epoch, &set),
                "",
            ),
            (
                "another authority",
                &key,
                statement(&head, HostId::from_bytes([0x22; 16]), ring.epoch, &set),
                "another authority",
            ),
            (
                "another epoch",
                &key,
                statement(&head, COORDINATOR, ring.epoch + 1, &set),
                "`control.attest` set",
            ),
            (
                "another set",
                &key,
                statement(&head, COORDINATOR, ring.epoch, &Digest::compute(b"other")),
                "`control.attest` set",
            ),
        ];
        for (case, signer, statement, says) in cases {
            let signed = SignedHead::sign(&statement, signer, kid_of(&key).as_bytes())
                .expect("signed")
                .encode()
                .expect("encoded");
            let (remote, carried) =
                remote_with(1 << 20, &ring, serving(signed, statement, objects.clone()));
            let root = scratch(&case.replace(' ', "-"));
            let store = permguard_mirror::FsStore::new(&root);
            let refused = verified_pull(&store, &tracked(), &remote, &ring, COORDINATOR, false)
                .expect_err(case);
            assert!(refused.contains(says), "{case}: {refused}");
            // Refused before a byte of policy crossed: no fetch, no object, no binding.
            assert!(
                carried
                    .lock()
                    .expect("the log")
                    .iter()
                    .all(|request| request.operation != MirrorOperation::FetchObjects),
                "{case}: nothing was fetched"
            );
            assert!(!root.join("objects").exists(), "{case}: no object landed");
            assert!(
                store.read(RING_BINDING).expect("reads").is_none(),
                "{case}: nothing is kept"
            );
        }
    }

    /// WP-7.2b: a pin below the epoch a mirror was verified under, or another set at that epoch,
    /// is refused before anything is asked of the session.
    #[test]
    fn a_ring_rollback_or_fork_is_refused_before_anything_is_fetched() {
        let key = keypair(1);
        let ring = pinned(&key);
        for (case, epoch, set) in [
            (
                "rollback",
                ring.epoch + 1,
                Digest::from_raw(ring.key_set_digest),
            ),
            ("equivocation", ring.epoch, Digest::compute(b"another set")),
        ] {
            let root = scratch(case);
            let store = permguard_mirror::FsStore::new(&root);
            permguard_mirror::checkpoint::write(
                &store,
                "refs/main",
                &permguard_mirror::checkpoint::Checkpoint {
                    head: Digest::compute(b"held").to_string(),
                    counter: 1,
                    ring_epoch: Some(epoch),
                    key_set_digest: Some(set.to_string()),
                    ..Default::default()
                },
            )
            .expect("held");
            let (remote, carried) = remote_with(
                1 << 20,
                &ring,
                Box::new(|_: &MirrorRequest| panic!("nothing is asked")),
            );
            let refused = verified_pull(&store, &tracked(), &remote, &ring, COORDINATOR, false)
                .expect_err(case);
            assert!(refused.contains(case), "{case}: {refused}");
            assert!(carried.lock().expect("the log").is_empty(), "{case}");
        }
    }

    /// The member side of one `policy.mirror` task whose session lists `ledger-id` and serves
    /// `answer`, under `ring`.
    struct OneTask {
        ring: VerifiedRing,
        answer: std::sync::Arc<Mutex<Answer>>,
        reported: Reported,
        /// The epoch of the membership's manifest in force: the task's revision.
        revision: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    struct Answering {
        ring: VerifiedRing,
        answer: std::sync::Arc<Mutex<Answer>>,
        reported: Reported,
    }

    /// Every progress report the sessions carried (WP-7.2d).
    type Reported =
        std::sync::Arc<Mutex<Vec<Vec<permguard_host::tasks::progress::ProgressResource>>>>;

    impl MemberSession for Answering {
        fn report(
            &mut self,
            resources: Vec<permguard_host::tasks::progress::ProgressResource>,
        ) -> permguard_core::BoxFuture<'_, Result<(), MemberRefusal>> {
            self.reported.lock().expect("the log").push(resources);
            Box::pin(std::future::ready(Ok(())))
        }

        fn ring(&self) -> Option<VerifiedRing> {
            Some(self.ring.clone())
        }

        fn call(
            &mut self,
            body: Vec<u8>,
        ) -> permguard_core::BoxFuture<'_, Result<Vec<u8>, MemberRefusal>> {
            let request = MirrorRequest::decode(&body).expect("a mirror message");
            let answered = if request.operation == MirrorOperation::ListLedgers {
                Ok(ListLedgersAnswer {
                    fences: None,
                    ledgers: vec![permguard_notp::ListedLedger {
                        tenant: permguard_core::identifier::Tenant::Platform,
                        zone_id: ZONE,
                        zone_name: "acme".into(),
                        ledger_id: LEDGER,
                        ledger_name: "main-ledger".into(),
                    }],
                    complete: true,
                    deleted: None,
                }
                .encode()
                .expect("it encodes"))
            } else {
                (self.answer.lock().expect("the script"))(&request)
            };
            Box::pin(std::future::ready(answered))
        }
    }

    impl permguard_host::tasks::member::MemberTasks for OneTask {
        fn watch<'a>(
            &'a self,
            _task: &'a permguard_host::tasks::member::MemberTask,
            _positions: Vec<(String, u64)>,
        ) -> permguard_core::BoxFuture<
            'a,
            Result<
                Box<dyn permguard_host::tasks::member::MemberWatch>,
                permguard_host::tasks::member::MemberRefusal,
            >,
        > {
            Box::pin(std::future::ready(Err(
                permguard_host::tasks::member::MemberRefusal {
                    code: "unavailable".to_owned(),
                    reason: "this stand-in watches nothing".to_owned(),
                },
            )))
        }

        fn tasks(&self) -> Vec<permguard_host::tasks::member::MemberTask> {
            vec![permguard_host::tasks::member::MemberTask {
                membership_id: [1; 16],
                task_id: "mirror".into(),
                coordinator: COORDINATOR,
                revision: self.revision.load(std::sync::atomic::Ordering::SeqCst),
                resource: "plane/control".into(),
                required: true,
                max_body_bytes: 1 << 20,
                max_concurrency: 4,
                max_rate_per_minute: 600,
            }]
        }

        fn open<'a>(
            &'a self,
            _task: &'a permguard_host::tasks::member::MemberTask,
        ) -> permguard_core::BoxFuture<'a, Result<Box<dyn MemberSession>, MemberRefusal>> {
            Box::pin(std::future::ready(Ok(Box::new(Answering {
                ring: self.ring.clone(),
                answer: std::sync::Arc::clone(&self.answer),
                reported: std::sync::Arc::clone(&self.reported),
            })
                as Box<dyn MemberSession>)))
        }
    }

    /// WP-7.2c: a round over a task pulls a verified head and switches the mirror through its
    /// journal: one item naming the task's revision, the coordinator, the head, the ring and the
    /// closure, with the exact statement and binding as its views; a second round over the same
    /// head appends nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_round_over_a_task_switches_the_mirror_through_its_journal() {
        let key = keypair(1);
        let ring = pinned(&key);
        let (objects, head) = closure();
        let set = Digest::from_raw(ring.key_set_digest);
        let statement = statement(&head, COORDINATOR, ring.epoch, &set);
        let signed = SignedHead::sign(&statement, &key, kid_of(&key).as_bytes())
            .expect("signed")
            .encode()
            .expect("encoded");
        let answer = std::sync::Arc::new(Mutex::new(serving(
            signed.clone(),
            statement,
            objects.clone(),
        )));
        let root = scratch("round-journal");
        let reported: Reported = Default::default();
        let context = std::sync::Arc::new(super::super::round::Context {
            cleanup: None,
            expire_after: None,
            runner: &crate::TEST_RUNNER,
            follower: None,
            plane_id: String::new(),
            tasks: Some(std::sync::Arc::new(OneTask {
                ring: ring.clone(),
                answer: std::sync::Arc::clone(&answer),
                reported: std::sync::Arc::clone(&reported),
                revision: std::sync::Arc::new(5.into()),
            })),
            selections: Default::default(),
            root: root.clone(),
            decider: None,
            deadline: std::time::Duration::from_secs(30),
            parallelism: 1,
            stale_after: None,
            reap_grace: std::time::Duration::ZERO,
            holds: Default::default(),
            permits: std::sync::Arc::new(tokio::sync::Semaphore::new(2)),
            metrics: permguard_core::Metrics::none(),
        });

        let outcome = super::super::round::run(std::sync::Arc::clone(&context)).await;
        assert_eq!((outcome.failed, outcome.unreachable), (0, 0), "{outcome:?}");
        let mirror = task_mirror(&root).0;
        let state = super::super::state::recover(&mirror)
            .expect("reads")
            .expect("switched");
        assert_eq!(state.revision, 5);
        assert_eq!(state.authority, COORDINATOR);
        // WP-7.2d: the task's progress, on its session, names the mirror as verified.
        assert_eq!(
            *reported.lock().expect("the log"),
            vec![vec![permguard_host::tasks::progress::ProgressResource {
                resource: format!(
                    "plane/control/tenant/platform/profile/native/zone/{ZONE}/ledger/{LEDGER}"
                )
                .to_owned(),
                state: super::super::progress::VERIFIED.to_owned(),
                frontier: Some(state.counter.to_string()),
                checkpoint_digest: Some(head.clone()),
                verified_at: Some(state.verified_at),
                reason: None,
            }]]
        );
        assert_eq!(state.head, head);
        assert_eq!(state.ring_epoch, ring.epoch);
        assert_eq!(state.verified, signed);
        assert_eq!(state.ring_binding, ring.binding);
        let mut digests: Vec<Digest> = objects.iter().map(|bytes| Digest::compute(bytes)).collect();
        digests.sort();
        assert_eq!(
            state.closure_digest,
            super::super::state::closure_digest(&digests)
        );
        assert_eq!(
            std::fs::read(mirror.join(super::super::state::VERIFIED)).expect("a view"),
            signed
        );
        assert_eq!(
            std::fs::read(mirror.join(RING_BINDING)).expect("a view"),
            ring.binding
        );
        assert_eq!(
            std::fs::read(mirror.join(super::super::state::CHECKPOINT)).expect("a view"),
            state.checkpoint().expect("encodes")
        );
        let json = permguard_mirror::checkpoint::read(
            &permguard_mirror::store::FsStore::new(&mirror),
            "refs/main",
        )
        .expect("reads")
        .expect("a view");
        assert_eq!(
            (json.counter, json.head),
            (state.counter, state.head.to_string())
        );

        super::super::round::run(context).await;
        let items = permguard_host_core::storage::sequence::read(
            &permguard_host_core::storage::Dir::open(&mirror).expect("opens"),
            super::super::state::JOURNAL,
            1 << 20,
        )
        .expect("reads")
        .items;
        assert_eq!(items.len(), 1, "the same head again appends nothing");
    }

    /// BUG-0445: a coordinator restored from an older snapshot signs a head below the one the
    /// mirror holds. The mirror is marked diverged and reported so, and stays so over an ordinary
    /// revision of the membership; the coordinator's re-anchor of the membership switches it to the
    /// head signed now, below the checkpoint, and clears the mark.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_mirror_follows_a_restored_coordinator_only_through_its_re_anchor() {
        let key = keypair(1);
        let ring = pinned(&key);
        let set = Digest::from_raw(ring.key_set_digest);
        let signed = |head: &Digest, counter: u64| {
            let mut statement = statement(head, COORDINATOR, ring.epoch, &set);
            statement.counter = counter;
            let signed = SignedHead::sign(&statement, &key, kid_of(&key).as_bytes())
                .expect("signed")
                .encode()
                .expect("encoded");
            (signed, statement)
        };
        let (lost_objects, lost) = closure_of("lost by the restore");
        let (kept_objects, kept) = closure_of("kept by the snapshot");
        let (bytes, statement) = signed(&lost, 2);
        let answer = std::sync::Arc::new(Mutex::new(serving(bytes, statement, lost_objects)));
        let root = scratch("round-reanchor");
        let reported: Reported = Default::default();
        let revision = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(5));
        let context = std::sync::Arc::new(super::super::round::Context {
            cleanup: None,
            expire_after: None,
            runner: &crate::TEST_RUNNER,
            follower: None,
            plane_id: String::new(),
            tasks: Some(std::sync::Arc::new(OneTask {
                ring: ring.clone(),
                answer: std::sync::Arc::clone(&answer),
                reported: std::sync::Arc::clone(&reported),
                revision: std::sync::Arc::clone(&revision),
            })),
            selections: Default::default(),
            root: root.clone(),
            decider: None,
            deadline: std::time::Duration::from_secs(30),
            parallelism: 1,
            stale_after: None,
            reap_grace: std::time::Duration::ZERO,
            holds: Default::default(),
            permits: std::sync::Arc::new(tokio::sync::Semaphore::new(2)),
            metrics: permguard_core::Metrics::none(),
        });
        let mirror = task_mirror(&root).0;
        let held = |mirror: &std::path::Path| {
            let state = super::super::state::recover(mirror)
                .expect("reads")
                .expect("switched");
            let json = permguard_mirror::checkpoint::read(
                &permguard_mirror::store::FsStore::new(mirror),
                "refs/main",
            )
            .expect("reads")
            .expect("a view");
            assert_eq!(
                (json.counter, json.head.as_str()),
                (state.counter, state.head.to_string().as_str()),
                "the views follow the journal"
            );
            (state.head, state.counter, state.revision)
        };
        let last_report = || {
            reported
                .lock()
                .expect("the log")
                .last()
                .and_then(|resources| resources.first().cloned())
                .expect("a report")
        };

        let outcome = super::super::round::run(std::sync::Arc::clone(&context)).await;
        assert_eq!(outcome.failed, 0, "{outcome:?}");
        assert_eq!(held(&mirror), (lost.clone(), 2, 5));

        // The restored coordinator signs the snapshot's head, at a lower counter.
        let (bytes, statement) = signed(&kept, 1);
        *answer.lock().expect("the script") = serving(bytes, statement, kept_objects);
        for epoch in [5, 6] {
            revision.store(epoch, std::sync::atomic::Ordering::SeqCst);
            let outcome = super::super::round::run(std::sync::Arc::clone(&context)).await;
            assert_eq!(outcome.failed, 1, "epoch {epoch}: {outcome:?}");
            assert_eq!(held(&mirror), (lost.clone(), 2, 5), "epoch {epoch}");
            let diverged = permguard_mirror::held::diverged(&mirror).expect("marked diverged");
            assert!(diverged.starts_with("rollback:"), "{diverged}");
            let report = last_report();
            assert_eq!(report.state, super::super::progress::DIVERGED);
            assert_eq!(report.reason.as_deref(), Some(diverged.as_str()));
        }

        // The coordinator's re-anchor of the membership.
        let reanchored = 6 + permguard_host_core::manifest::REANCHOR_EPOCHS;
        revision.store(reanchored, std::sync::atomic::Ordering::SeqCst);
        let outcome = super::super::round::run(std::sync::Arc::clone(&context)).await;
        assert_eq!(outcome.failed, 0, "{outcome:?}");
        assert_eq!(held(&mirror), (kept.clone(), 1, reanchored));
        assert_eq!(permguard_mirror::held::diverged(&mirror), None);
        assert_eq!(last_report().state, super::super::progress::VERIFIED);

        // From the re-anchor on, the checkpoint holds again: the lost head is a rollback.
        let (bytes, statement) = signed(&lost, 2);
        let (lost_objects, _) = closure_of("lost by the restore");
        *answer.lock().expect("the script") = serving(bytes, statement, lost_objects);
        let outcome = super::super::round::run(context).await;
        assert_eq!(outcome.failed, 1, "{outcome:?}");
        assert_eq!(held(&mirror), (kept, 1, reanchored));
        let diverged = permguard_mirror::held::diverged(&mirror).expect("marked diverged");
        assert!(diverged.starts_with("not a descendant:"), "{diverged}");
    }

    /// Reads a mirror as the decision path does: what a round concludes of what it holds.
    struct Reading;

    impl crate::Warm for Reading {
        fn warm(&self, mirror: &permguard_mirror::held::Mirror) -> crate::Warmed {
            let store = permguard_mirror::store::FsStore::new(&mirror.path);
            let checkpoint = match permguard_mirror::checkpoint::read(&store, "refs/main") {
                Ok(Some(checkpoint)) => checkpoint,
                Ok(None) => return crate::Warmed::Empty,
                Err(error) => return crate::Warmed::Damaged(error),
            };
            let head = Digest::parse(&checkpoint.head).expect("a head");
            match permguard_mirror::pull::walk_local(&store, "objects", &head) {
                Ok(_) => crate::Warmed::Ready { compiled: 0 },
                Err(error) => crate::Warmed::Damaged(error),
            }
        }
    }

    /// A round's context over the one task `answer` serves, warmed by [`Reading`].
    fn reading_context(
        root: &std::path::Path,
        ring: &VerifiedRing,
        answer: &std::sync::Arc<Mutex<Answer>>,
    ) -> std::sync::Arc<super::super::round::Context> {
        std::sync::Arc::new(super::super::round::Context {
            cleanup: None,
            expire_after: None,
            runner: &crate::TEST_RUNNER,
            follower: None,
            plane_id: String::new(),
            tasks: Some(std::sync::Arc::new(OneTask {
                ring: ring.clone(),
                answer: std::sync::Arc::clone(answer),
                reported: Default::default(),
                revision: std::sync::Arc::new(5.into()),
            })),
            selections: Default::default(),
            root: root.to_path_buf(),
            decider: Some(std::sync::Arc::new(Reading)),
            deadline: std::time::Duration::from_secs(30),
            parallelism: 1,
            stale_after: None,
            reap_grace: std::time::Duration::ZERO,
            holds: Default::default(),
            permits: std::sync::Arc::new(tokio::sync::Semaphore::new(2)),
            metrics: permguard_core::Metrics::none(),
        })
    }

    /// A Host that holds no task.
    struct NoTask;

    impl permguard_host::tasks::member::MemberTasks for NoTask {
        fn tasks(&self) -> Vec<permguard_host::tasks::member::MemberTask> {
            Vec::new()
        }

        fn open<'a>(
            &'a self,
            _task: &'a permguard_host::tasks::member::MemberTask,
        ) -> permguard_core::BoxFuture<'a, Result<Box<dyn MemberSession>, MemberRefusal>> {
            unreachable!("no task is held")
        }

        fn watch<'a>(
            &'a self,
            _task: &'a permguard_host::tasks::member::MemberTask,
            _positions: Vec<(String, u64)>,
        ) -> permguard_core::BoxFuture<
            'a,
            Result<Box<dyn permguard_host::tasks::member::MemberWatch>, MemberRefusal>,
        > {
            unreachable!("no task is held")
        }
    }

    /// Keeps nothing: what is asserted is what the gauge aggregates.
    #[derive(Debug)]
    struct Discards;

    impl permguard_core::metrics::Recorder for Discards {
        fn record(
            &self,
            _: &permguard_core::metrics::Metric,
            _: &[permguard_core::metrics::Label<'_>],
            _: f64,
        ) {
        }

        fn snapshot(&self) -> Vec<permguard_core::metrics::Sample> {
            Vec::new()
        }
    }

    /// The synchronization names no Plane of its own accord: whoever runs it says under which
    /// component its lines are, what it says with no task and with no fences, and which gauge of
    /// its blocked ledgers a round keeps to the mirrors held.
    #[tokio::test]
    async fn a_round_speaks_as_who_runs_it() {
        #[derive(Clone, Default)]
        struct Captured(std::sync::Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Captured {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("the log").extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logs = Captured::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        // A second dispatcher, alive while this one is: with one alone, tracing caches whether a
        // line is wanted by the default of the thread that reaches it first, another test's.
        let _beside = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let said = || {
            let text = String::from_utf8(std::mem::take(&mut *logs.0.lock().expect("the log")))
                .expect("text");
            text.lines()
                .filter(|line| line.contains("event.name=\"sync."))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let runner = &crate::TEST_RUNNER;
        let component = format!("component=\"{}\"", runner.component);
        let root = scratch("round-runner");
        let ring = pinned(&keypair(1));
        // Every read is refused: the round lists the ledger, is answered no fences, and fails.
        let answer: std::sync::Arc<Mutex<Answer>> =
            std::sync::Arc::new(Mutex::new(Box::new(|_: &MirrorRequest| {
                Err(MemberRefusal {
                    code: "unavailable".to_owned(),
                    reason: "this stand-in serves no ledger".to_owned(),
                })
            })));
        let over = |tasks: Option<
            std::sync::Arc<dyn permguard_host::tasks::member::MemberTasks>,
        >,
                    metrics: &permguard_core::Metrics| {
            let mut context = std::sync::Arc::into_inner(reading_context(&root, &ring, &answer))
                .expect("held here alone");
            if let Some(tasks) = tasks {
                context.tasks = Some(tasks);
            }
            context.metrics = metrics.clone();
            std::sync::Arc::new(context)
        };

        let metrics = permguard_core::Metrics::new(std::sync::Arc::new(Discards));
        let blocked =
            || metrics.aggregated_within(&runner.blocked, permguard_core::Aggregate::Sum, |_| true);
        metrics.set_aggregated(
            &runner.blocked,
            permguard_core::Aggregate::Sum,
            "a ledger no longer held",
            1.0,
        );
        assert_eq!(blocked(), Some(1.0));
        super::super::round::run(over(Some(std::sync::Arc::new(NoTask)), &metrics)).await;
        let lines = said();
        assert!(
            lines.iter().any(|line| line.contains("sync.no_task")
                && line.contains(&component)
                && line.contains(runner.no_task)),
            "{lines:#?}"
        );
        assert_ne!(
            blocked(),
            Some(1.0),
            "a ledger no longer held stops counting"
        );

        super::super::round::run(over(None, &metrics)).await;
        let lines = said();
        assert!(
            lines.iter().any(|line| line.contains("sync.mirror_failed")),
            "{lines:#?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("sync.fences_unconfirmed")
                    && line.contains(runner.no_fences)),
            "{lines:#?}"
        );
        for line in &lines {
            assert!(
                // The fences' lines are the synchronization's own.
                line.contains(&component) || line.contains("component=\"sync\""),
                "{line}"
            );
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// The task's mirror under `root`, and how a round's outcome names it.
    fn task_mirror(root: &std::path::Path) -> (std::path::PathBuf, String) {
        let mirror = super::super::layout::Mirror {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone_id: ZONE,
            ledger_id: LEDGER,
        };
        (mirror.path(root), mirror.label())
    }

    /// The ways a checkpoint is damaged at rest so that it no longer parses.
    fn unparseable(whole: &[u8]) -> [(&'static str, Vec<u8>); 3] {
        [
            ("garbage", b"garbage".to_vec()),
            ("truncated", whole[..whole.len() / 2].to_vec()),
            ("empty", Vec::new()),
        ]
    }

    /// A one-commit closure on top of `parent`: its objects and its head.
    fn descendant_of(parent: &Digest, message: &str) -> (Vec<Vec<u8>>, Digest) {
        let (mut objects, _) = closure_of(message);
        let Ok(Object::Commit(mut commit)) = permguard_objects::object::decode(&objects[0]) else {
            panic!("a commit");
        };
        commit.predecessors = vec![parent.clone()];
        objects[0] = commit.encode().expect("a commit");
        let head = Digest::compute(&objects[0]);
        (objects, head)
    }

    /// BUG-0431: a mirror's checkpoint that does not parse — garbage, truncated, empty — is
    /// written again from the journal at the next round, which then goes on from the state last
    /// verified: a head below it is refused as a rollback and another head at its counter as
    /// equivocation, the mirror kept where it was, and a head that continues it is taken.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_checkpoint_that_does_not_parse_is_repaired_and_lets_no_older_or_forked_head_in() {
        let key = keypair(1);
        let ring = pinned(&key);
        let set = Digest::from_raw(ring.key_set_digest);
        let serve = |head: &Digest, counter: u64, objects: Vec<Vec<u8>>| {
            let mut statement = statement(head, COORDINATOR, ring.epoch, &set);
            statement.counter = counter;
            // The ref state is the head's: another head, another ref digest.
            statement.ref_digest = Digest::compute(format!("{head}@{counter}").as_bytes());
            let signed = SignedHead::sign(&statement, &key, kid_of(&key).as_bytes())
                .expect("signed")
                .encode()
                .expect("encoded");
            serving(signed, statement, objects)
        };
        let (objects, first) = closure();
        let answer = std::sync::Arc::new(Mutex::new(serve(&first, 2, objects)));
        let root = scratch("round-unparseable");
        let context = reading_context(&root, &ring, &answer);
        let (mirror, _) = task_mirror(&root);
        // The view as the round left it, read before anything could write it again.
        let held = |mirror: &std::path::Path| {
            let json = permguard_mirror::checkpoint::read(
                &permguard_mirror::store::FsStore::new(mirror),
                "refs/main",
            )
            .expect("the checkpoint parses")
            .expect("a view");
            let state = super::super::state::peek(mirror)
                .expect("reads")
                .expect("switched");
            assert_eq!(
                (
                    json.counter,
                    json.head.as_str(),
                    json.ring_epoch,
                    json.key_set_digest
                ),
                (
                    state.counter,
                    state.head.to_string().as_str(),
                    Some(ring.epoch),
                    Some(set.to_string())
                ),
                "the view is the journal's"
            );
            (state.head, state.counter)
        };
        let damage =
            |bytes: &[u8]| std::fs::write(mirror.join("refs/main"), bytes).expect("damaged");

        let outcome = super::super::round::run(std::sync::Arc::clone(&context)).await;
        assert_eq!(outcome.failed, 0, "{outcome:?}");
        let (mut head, mut counter) = held(&mirror);
        assert_eq!((&head, counter), (&first, 2));

        let whole = std::fs::read(mirror.join("refs/main")).expect("the checkpoint");
        for (case, bytes) in unparseable(&whole) {
            // An older head: refused, whatever the damaged file said.
            damage(&bytes);
            let (objects, older) = closure_of(&format!("older, {case}"));
            *answer.lock().expect("the script") = serve(&older, counter - 1, objects);
            let outcome = super::super::round::run(std::sync::Arc::clone(&context)).await;
            assert_eq!(outcome.failed, 1, "{case}: {outcome:?}");
            assert_eq!(held(&mirror), (head.clone(), counter), "{case}: kept");
            let diverged = permguard_mirror::held::diverged(&mirror).expect("marked diverged");
            assert!(diverged.starts_with("rollback:"), "{case}: {diverged}");

            // Another head at the counter held: refused.
            damage(&bytes);
            let (objects, fork) = closure_of(&format!("forked, {case}"));
            *answer.lock().expect("the script") = serve(&fork, counter, objects);
            let outcome = super::super::round::run(std::sync::Arc::clone(&context)).await;
            assert_eq!(outcome.failed, 1, "{case}: {outcome:?}");
            assert_eq!(held(&mirror), (head.clone(), counter), "{case}: kept");
            let diverged = permguard_mirror::held::diverged(&mirror).expect("marked diverged");
            assert!(diverged.starts_with("equivocation:"), "{case}: {diverged}");

            // A head that continues the one held: taken, the view whole again.
            damage(&bytes);
            let (objects, next) = descendant_of(&head, &format!("next, {case}"));
            *answer.lock().expect("the script") = serve(&next, counter + 1, objects);
            let outcome = super::super::round::run(std::sync::Arc::clone(&context)).await;
            assert_eq!(outcome.failed, 0, "{case}: {outcome:?}");
            assert!(
                outcome
                    .sources
                    .iter()
                    .all(|source| source.damaged.is_empty()),
                "{case}: {outcome:?}"
            );
            assert_eq!(held(&mirror), (next.clone(), counter + 1), "{case}");
            assert_eq!(permguard_mirror::held::diverged(&mirror), None, "{case}");
            (head, counter) = (next, counter + 1);
        }
    }

    /// BUG-0431: a checkpoint that does not parse beside no journal state names nothing to continue
    /// from: the mirror is pulled as one never verified, still bound to the authority and the set
    /// the session presented. Until a round switches it, it is reported damaged, never served, and
    /// the damaged file is left as it is; the switch replaces it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_checkpoint_that_does_not_parse_with_no_journal_is_pulled_bound_to_the_pin() {
        let key = keypair(1);
        let ring = pinned(&key);
        let set = Digest::from_raw(ring.key_set_digest);
        let (objects, head) = closure();
        let serve = |epoch: u64| {
            let mut statement = statement(&head, COORDINATOR, epoch, &set);
            statement.counter = 4;
            let signed = SignedHead::sign(&statement, &key, kid_of(&key).as_bytes())
                .expect("signed")
                .encode()
                .expect("encoded");
            serving(signed, statement, objects.clone())
        };
        let whole = serde_json::to_vec(&permguard_mirror::checkpoint::Checkpoint {
            head: head.to_string(),
            counter: 4,
            ..Default::default()
        })
        .expect("encodes");
        for (case, bytes) in unparseable(&whole) {
            let root = scratch(&format!("round-unparseable-unjournaled-{case}"));
            let (mirror, label) = task_mirror(&root);
            std::fs::create_dir_all(mirror.join("refs")).expect("the mirror");
            std::fs::write(mirror.join("refs/main"), &bytes).expect("damaged");

            // A statement under another epoch than the pin: refused, the mirror damaged still.
            let answer = std::sync::Arc::new(Mutex::new(serve(ring.epoch + 1)));
            let context = reading_context(&root, &ring, &answer);
            let outcome = super::super::round::run(std::sync::Arc::clone(&context)).await;
            assert_eq!(outcome.failed, 1, "{case}: {outcome:?}");
            assert_eq!(
                outcome
                    .sources
                    .iter()
                    .flat_map(|source| source.damaged.clone())
                    .collect::<Vec<_>>(),
                vec![label.clone()],
                "{case}: named damaged"
            );
            assert_eq!(
                std::fs::read(mirror.join("refs/main")).expect("left"),
                bytes,
                "{case}"
            );
            assert_eq!(
                super::super::state::peek(&mirror).expect("reads"),
                None,
                "{case}: nothing switched"
            );

            // Under the pin: pulled, switched, and the view whole.
            *answer.lock().expect("the script") = serve(ring.epoch);
            let outcome = super::super::round::run(context).await;
            assert_eq!(outcome.failed, 0, "{case}: {outcome:?}");
            assert!(
                outcome
                    .sources
                    .iter()
                    .all(|source| source.damaged.is_empty()),
                "{case}: {outcome:?}"
            );
            let json = permguard_mirror::checkpoint::read(
                &permguard_mirror::store::FsStore::new(&mirror),
                "refs/main",
            )
            .expect("the checkpoint parses")
            .expect("a view");
            assert_eq!((json.counter, json.ring_epoch), (4, Some(ring.epoch)));
            let state = super::super::state::peek(&mirror)
                .expect("reads")
                .expect("switched");
            assert_eq!((state.head.clone(), state.counter), (head.clone(), 4));
        }
    }

    /// [`reading_context`], its pulls abandoned after `deadline`.
    fn reading_context_within(
        root: &std::path::Path,
        ring: &VerifiedRing,
        answer: &std::sync::Arc<Mutex<Answer>>,
        deadline: std::time::Duration,
    ) -> std::sync::Arc<super::super::round::Context> {
        let mut context = std::sync::Arc::try_unwrap(reading_context(root, ring, answer))
            .unwrap_or_else(|_| panic!("one"));
        context.deadline = deadline;
        std::sync::Arc::new(context)
    }

    /// `answer`, every negotiation stalled past a round's deadline.
    fn stalling(answer: Answer) -> Answer {
        Box::new(move |request: &MirrorRequest| {
            if request.operation == MirrorOperation::NegotiatePull {
                std::thread::sleep(std::time::Duration::from_millis(1500));
            }
            answer(request)
        })
    }

    /// BUG-0431: a pull that runs out of its deadline on a damaged mirror — an object no longer
    /// what its digest names, or a checkpoint that does not parse beside no journal state — is
    /// reported damaged, as a pull that failed is, never as a mirror still served; one that runs
    /// out on a whole mirror is not.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pull_that_runs_out_of_its_deadline_on_a_damaged_mirror_reports_it_damaged() {
        let key = keypair(1);
        let ring = pinned(&key);
        let set = Digest::from_raw(ring.key_set_digest);
        let (objects, head) = closure();
        let statement = statement(&head, COORDINATOR, ring.epoch, &set);
        let signed = SignedHead::sign(&statement, &key, kid_of(&key).as_bytes())
            .expect("signed")
            .encode()
            .expect("encoded");
        let whole = || serving(signed.clone(), statement.clone(), objects.clone());
        let deadline = std::time::Duration::from_millis(200);
        let damaged = |outcome: &super::super::round::Outcome| {
            outcome
                .sources
                .iter()
                .flat_map(|source| source.damaged.clone())
                .collect::<Vec<_>>()
        };
        let objects_of = |mirror: &std::path::Path| {
            let mut files = Vec::new();
            for fan in std::fs::read_dir(mirror.join("objects")).expect("the objects") {
                for file in std::fs::read_dir(fan.expect("a fan").path()).expect("a fan") {
                    files.push(file.expect("an object").path());
                }
            }
            files
        };

        for case in [
            "whole",
            "an object damaged",
            "a checkpoint that does not parse",
        ] {
            let root = scratch(&format!("round-timeout-{}", case.replace(' ', "-")));
            let (mirror, label) = task_mirror(&root);
            let answer = std::sync::Arc::new(Mutex::new(whole()));
            match case {
                "a checkpoint that does not parse" => {
                    std::fs::create_dir_all(mirror.join("refs")).expect("the mirror");
                    std::fs::write(mirror.join("refs/main"), b"garbage").expect("damaged");
                }
                _ => {
                    let context = reading_context(&root, &ring, &answer);
                    let outcome = super::super::round::run(context).await;
                    assert_eq!(outcome.failed, 0, "{case}: {outcome:?}");
                }
            }
            if case == "an object damaged" {
                let object = objects_of(&mirror).into_iter().next().expect("an object");
                let mut bytes = std::fs::read(&object).expect("the object");
                let last = bytes.len() - 1;
                bytes[last] ^= 1;
                std::fs::write(&object, bytes).expect("damaged");
            }

            *answer.lock().expect("the script") = stalling(whole());
            let context = reading_context_within(&root, &ring, &answer, deadline);
            let outcome = super::super::round::run(context).await;
            assert_eq!(outcome.failed, 1, "{case}: {outcome:?}");
            let expected = if case == "whole" {
                Vec::new()
            } else {
                vec![label.clone()]
            };
            assert_eq!(damaged(&outcome), expected, "{case}: {outcome:?}");
        }
    }

    /// BUG-0192: a listing names the ledgers the member mirrors and reads back those the
    /// coordinator deleted; a coordinator that predates it refuses the body, and the listing is
    /// asked again without one, naming no deletion.
    #[test]
    fn a_listing_asks_which_mirrored_ledgers_were_deleted_and_falls_back_without() {
        let held = vec![
            LedgerIds {
                zone_id: ZONE,
                ledger_id: LedgerId::from_bytes([2; 16]),
            },
            LedgerIds {
                zone_id: ZONE,
                ledger_id: LedgerId::from_bytes([1; 16]),
            },
        ];
        let task = MemberTask {
            membership_id: [1; 16],
            task_id: "mirror".into(),
            coordinator: HostId::from_bytes([2; 16]),
            revision: 1,
            resource: "plane/control".into(),
            required: true,
            max_body_bytes: 1 << 20,
            max_concurrency: 4,
            max_rate_per_minute: 600,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        for predates in [false, true] {
            let carried = Arc::new(Mutex::new(Vec::new()));
            let answer: Answer = Box::new(move |request: &MirrorRequest| {
                if request.body.is_empty() {
                    return Ok(ListLedgersAnswer {
                        fences: None,
                        ledgers: Vec::new(),
                        complete: true,
                        deleted: None,
                    }
                    .encode()
                    .expect("it encodes"));
                }
                if predates {
                    return Err(MemberRefusal {
                        code: "body_rejected".into(),
                        reason: "the ledgers are listed with an empty zone, ledger and body".into(),
                    });
                }
                let asked = ListLedgersRequest::decode(&request.body).expect("a listing body");
                Ok(ListLedgersAnswer {
                    fences: None,
                    ledgers: Vec::new(),
                    complete: true,
                    deleted: Some(asked.held.into_iter().take(1).collect()),
                }
                .encode()
                .expect("it encodes"))
            });
            let session: Shared = Arc::new(tokio::sync::Mutex::new(Box::new(Scripted {
                carried: Arc::clone(&carried),
                answer,
            })));
            let listing = runtime
                .block_on(list(
                    &session,
                    &task,
                    &held,
                    &permguard_notp::Round::default(),
                ))
                .expect("listed");
            let carried = carried.lock().expect("the log");
            let first = ListLedgersRequest::decode(&carried[0].body).expect("asked with a body");
            assert_eq!(
                first
                    .held
                    .iter()
                    .map(|ids| ids.ledger_id)
                    .collect::<Vec<_>>(),
                vec![LedgerId::from_bytes([1; 16]), LedgerId::from_bytes([2; 16])],
                "sorted"
            );
            if predates {
                assert_eq!(carried.len(), 2, "asked again");
                assert!(carried[1].body.is_empty());
                assert_eq!(listing.deleted, None);
            } else {
                assert_eq!(carried.len(), 1);
                assert_eq!(
                    listing.deleted,
                    Some(vec![LedgerIds {
                        zone_id: ZONE,
                        ledger_id: LedgerId::from_bytes([1; 16]),
                    }])
                );
            }
        }
    }
    /// BUG-0446, BUG-0448: a listing answered in pages is asked page after page from the last
    /// ledger each named, until one says it is complete, with the held ledgers in parts a request
    /// carries; a coordinator that predates paging refuses the next page, and the listing stays
    /// what it gave, not complete.
    #[test]
    fn a_listing_in_pages_is_asked_until_complete_and_held_in_parts() {
        // The ledger's place in the listing is its id's last byte.
        fn ledger(at: usize) -> LedgerId {
            let mut bytes = [0; 16];
            bytes[15] = u8::try_from(at).expect("a small listing");
            LedgerId::from_bytes(bytes)
        }
        let place = |id: LedgerId| usize::from(id.as_bytes()[15]);
        let ids = |at: usize| LedgerIds {
            zone_id: ZONE,
            ledger_id: ledger(at),
        };
        let listed = |at: usize| permguard_notp::ListedLedger {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone_id: ZONE,
            zone_name: "acme".into(),
            ledger_id: ledger(at),
            ledger_name: format!("ledger-{at}"),
        };
        // Held: more than one request carries within a small task bound.
        let held: Vec<LedgerIds> = (0..100).map(ids).collect();
        let task = MemberTask {
            membership_id: [1; 16],
            task_id: "mirror".into(),
            coordinator: HostId::from_bytes([2; 16]),
            revision: 1,
            resource: "plane/control".into(),
            required: true,
            max_body_bytes: 1024,
            max_concurrency: 4,
            max_rate_per_minute: 600,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        for predates_paging in [false, true] {
            let carried = Arc::new(Mutex::new(Vec::new()));
            let answer: Answer = Box::new(move |request: &MirrorRequest| {
                let asked = ListLedgersRequest::decode(&request.body).expect("a listing body");
                if predates_paging && asked.after.is_some() {
                    return Err(MemberRefusal {
                        code: "body_rejected".into(),
                        reason: "a listing: unknown field 2".into(),
                    });
                }
                // Seven ledgers, three a page; every held ledger with an odd id was deleted.
                let from = asked.after.map_or(0, |after| place(after.ledger_id) + 1);
                let page: Vec<_> = (from..7).take(3).map(listed).collect();
                Ok(ListLedgersAnswer {
                    fences: None,
                    complete: from + page.len() >= 7,
                    ledgers: page,
                    deleted: Some(
                        asked
                            .held
                            .into_iter()
                            .filter(|held| place(held.ledger_id) % 2 == 1)
                            .collect(),
                    ),
                }
                .encode()
                .expect("it encodes"))
            });
            let session: Shared = Arc::new(tokio::sync::Mutex::new(Box::new(Scripted {
                carried: Arc::clone(&carried),
                answer,
            })));
            let listing = runtime
                .block_on(list(
                    &session,
                    &task,
                    &held,
                    &permguard_notp::Round::default(),
                ))
                .expect("listed");
            let carried = carried.lock().expect("the log");
            for request in carried.iter() {
                assert!(request.encode().expect("encodes").len() <= 1024);
            }
            if predates_paging {
                assert!(!listing.complete);
                assert_eq!(listing.ledgers, (0..3).map(listed).collect::<Vec<_>>());
                continue;
            }
            assert!(listing.complete);
            assert_eq!(listing.ledgers, (0..7).map(listed).collect::<Vec<_>>());
            let parts = carried
                .iter()
                .map(|request| ListLedgersRequest::decode(&request.body).expect("a body"))
                .collect::<Vec<_>>();
            assert!(
                parts.len() > 3 && parts.iter().all(|part| !part.held.is_empty()),
                "the held ledgers took more requests than the three pages: {}",
                parts.len()
            );
            let mut asked: Vec<_> = parts.iter().flat_map(|part| part.held.clone()).collect();
            asked.sort();
            assert_eq!(asked, held, "every held ledger asked once");
            assert_eq!(
                listing.deleted,
                Some((0..100).filter(|at| at % 2 == 1).map(ids).collect())
            );
        }
    }
}
