// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use permguard_core::encoding::hex;
use permguard_core::identifier::{HostId, Kind, LedgerId, PermguardId, ZoneId};
use permguard_host_core::operations::host::{
    AbortBackup, BackupPrepared, FinalizeBackup, KeyBundleQuery, PrepareBackup,
};
use std::time::Duration;

use permguard_objects::cose::Sign1;

use super::*;
use crate::api::testing::{Recording, actor, admin, reopen_with, scratch};
use crate::operations::backup::{Consistency, SnapshotManifest};
use crate::spaces::rules::PlaneRules;
use crate::spaces::rules::testing::issuing;
use crate::spaces::{Space, SpaceStore as _, Spaces, VolumeSpaces};
use permguard_host_core::ids::PlaneId;

fn code(refusal: &Refusal) -> &str {
    refusal.error().expect("a domain refusal").code()
}

/// The space of an Authority Plane, whose tokens and signing marks are written past the barrier.
const AUTHORITY_SPACE: &str = "0198f2aa-0000-7000-8000-000000000004";
/// The space of a Control Plane, which declares nothing it writes past it.
const CONTROL_SPACE: &str = "0198f2aa-0000-7000-8000-000000000005";

fn spaces() -> Spaces {
    let space = |plane_id: &str, identifier: &str| {
        Space::new(
            PlaneId::parse(plane_id).expect("a plane id"),
            PermguardId::parse(identifier).expect("an identifier"),
        )
        .expect("a space")
    };
    Spaces::from_spaces(vec![
        space(
            AUTHORITY_SPACE,
            "permguard://cluster.local/global/local-region/platform/authority-plane",
        ),
        space(
            CONTROL_SPACE,
            "permguard://cluster.local/global/local-region/platform/control-plane/default",
        ),
    ])
    .expect("the registry")
}

/// The snapshot at `at` verified under the rules `backed` gives the store it was taken by.
fn verified(
    at: &std::path::Path,
    manifest: &[u8],
    bundle_manifest: &[u8],
    items: &[Vec<u8>],
    pin: &str,
) -> Result<backup::Verdict, String> {
    let planes = issuing(Kind::AuthorityPlane);
    backup::verify(at, &planes, manifest, bundle_manifest, items, pin)
}

/// A facade over a fresh volume that keeps its backups, its barriers lasting `lifetime`; the
/// volume's root and its audit trail with it.
fn backed(tag: &str, lifetime: Option<Duration>) -> (HostApi, std::path::PathBuf, Arc<Recording>) {
    let root = scratch(tag);
    let trail = Arc::new(Recording::default());
    let (api, engine, volume) = reopen_with(
        &root,
        vec![HOST_OPERATIONS, crate::keys::ring::testing::DATA_ATTEST],
        Arc::clone(&trail),
    );
    let backups =
        backup::Backups::open(&volume, issuing(Kind::AuthorityPlane)).expect("the backups open");
    let store = VolumeSpaces::new(&volume);
    if store.load().expect("the registry").is_none() {
        store.store(&spaces()).expect("the registry");
    }
    assert!(
        backups
            .cut(permguard_core::time::unix_now())
            .expect("cut")
            .is_empty()
    );
    let backups = match lifetime {
        Some(lifetime) => backups.with_lifetime(lifetime),
        None => backups,
    };
    // The volume stays claimed for the facade's life, as a server's does.
    std::mem::forget(volume);
    (
        api.with_backups(
            Arc::new(backup::OnVolume::new(Arc::new(backups), engine)),
            Some("kms:backups/recovery-1".to_owned()),
            Some("aes-256-gcm".to_owned()),
        ),
        root,
        trail,
    )
}

/// A key's revocation planned: a mutation of the Host, which changes no key.
async fn mutate(
    api: &HostApi,
    request_id: &str,
) -> Result<permguard_host_core::operations::host::Planned, Refusal> {
    let keys = api.ring(HOST_OPERATIONS)?.keys;
    api.plan_key_revoke(
        &admin(),
        HOST_OPERATIONS,
        permguard_host_core::operations::host::PlanKeyRevoke {
            idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
            kid: keys.first().expect("a key").kid.clone(),
            reason: "a drill".to_owned(),
            compromised_at: None,
            expected_epoch: None,
        },
    )
    .await
}

fn manifest_of(prepared: &BackupPrepared) -> (Vec<u8>, SnapshotManifest) {
    let bytes = URL_SAFE_NO_PAD
        .decode(&prepared.manifest)
        .expect("base64url");
    let manifest = SnapshotManifest::decode(
        Sign1::decode(&bytes)
            .expect("an envelope")
            .payload_unverified(),
    )
    .expect("a manifest");
    (bytes, manifest)
}

/// Every action and phase the trail recorded.
fn recorded(trail: &Recording) -> Vec<(String, String, Option<&'static str>)> {
    trail
        .events
        .lock()
        .expect("the trail")
        .iter()
        .map(|(action, subject, _, phase)| (action.clone(), subject.clone(), *phase))
        .collect()
}

/// One semantics on both backends (`req1-iam-community.md`; Storage backends: backup as on a
/// volume): a Host serves its backups whichever backend keeps its state, so no backup route
/// answers `storage_backend_unsupported`, and the contract lists none; a process the server
/// composed without backups answers `unavailable`, after the caller is admitted, and records
/// nothing.
#[tokio::test]
async fn no_backup_route_is_refused_for_the_backend_and_a_host_without_backups_is_unavailable() {
    let root = scratch("backup-none");
    let trail = Arc::new(Recording::default());
    let (api, _engine, volume) = reopen_with(&root, vec![HOST_OPERATIONS], Arc::clone(&trail));
    std::mem::forget(volume);
    let token = URL_SAFE_NO_PAD.encode([7u8; 32]);
    let refusals = [
        api.prepare_backup(&admin(), PrepareBackup {})
            .map(|_| ())
            .expect_err("no backups composed"),
        api.finalize_backup(
            &admin(),
            FinalizeBackup {
                token: token.clone(),
                snapshot_id: "csi:snap-1".to_owned(),
            },
        )
        .map(|_| ())
        .expect_err("no backups composed"),
        api.abort_backup(&admin(), AbortBackup { token })
            .map(|_| ())
            .expect_err("no backups composed"),
        api.list_backups(&admin())
            .map(|_| ())
            .expect_err("no backups composed"),
    ];
    for refusal in &refusals {
        assert_eq!(code(refusal), codes::common::UNAVAILABLE);
    }
    let contract: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../contracts/openapi/host.json"),
        )
        .expect("the contract reads"),
    )
    .expect("the contract parses");
    for (route, method) in [
        ("/host/v1/backup/prepare", "post"),
        ("/host/v1/backup/finalize", "post"),
        ("/host/v1/backup/abort", "post"),
        ("/host/v1/backups", "get"),
    ] {
        let answers = contract["paths"][route][method]["responses"].to_string();
        assert!(
            !answers.contains(codes::storage::BACKEND_UNSUPPORTED),
            "{method} {route}: {answers}"
        );
    }
    assert!(
        recorded(&trail)
            .iter()
            .all(|(action, _, _)| !action.starts_with("host.backup")),
        "nothing was prepared, so nothing is recorded as a backup"
    );
}

/// WP-7.8 and SEC-042 (its volume half; `permguard-cli` `backup_shared` proves the same on
/// `postgresql-s3`): a prepare raises the barrier and answers a manifest naming the backup, the
/// volume, the Host, the roots and the recovery labels, and the token once; while it holds, a
/// mutation is refused `unavailable`, a second prepare `conflict`, another token `not_found`; the
/// finalize binds the snapshot id, spends the token and lowers the barrier; the list shows it;
/// every step is audited.
#[tokio::test]
async fn a_prepared_backup_holds_mutations_until_it_is_finalized() {
    let (api, _root, trail) = backed("backup-hold", None);
    let prepared = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect("prepared");
    let (_, manifest) = manifest_of(&prepared);
    assert_eq!(hex(&manifest.operation_id), prepared.operation_id);
    assert_eq!(
        manifest.host_id,
        api.identity.as_ref().expect("an identity").host_id()
    );
    assert_eq!(
        manifest
            .roots
            .iter()
            .map(|root| root.name.as_str())
            .collect::<Vec<_>>(),
        vec!["host", "operations", "spaces"]
    );
    assert!(manifest.roots[0].files > 0, "the Host's files are bound");
    assert!(manifest.revisions.contains_key("mutations"));
    assert_eq!(
        manifest.recovery_key_id.as_deref(),
        Some("kms:backups/recovery-1")
    );
    assert_eq!(manifest.encryption_profile.as_deref(), Some("aes-256-gcm"));
    assert_eq!(
        URL_SAFE_NO_PAD.decode(&prepared.token).expect("b64").len(),
        32
    );
    // The token is a secret: no `Debug` prints it.
    for printed in [
        format!("{prepared:?}"),
        format!(
            "{:?}",
            FinalizeBackup {
                token: prepared.token.clone(),
                snapshot_id: "s".to_owned()
            }
        ),
        format!(
            "{:?}",
            AbortBackup {
                token: prepared.token.clone()
            }
        ),
    ] {
        assert!(!printed.contains(&prepared.token), "{printed}");
    }

    api.list_backups(&admin())
        .expect("reads go on under the barrier");
    api.ring(HOST_OPERATIONS)
        .expect("reads go on under the barrier");
    let held = mutate(&api, "during")
        .await
        .expect_err("mutations are held");
    assert_eq!(code(&held), codes::common::UNAVAILABLE);
    let busy = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect_err("one backup at a time");
    assert_eq!(code(&busy), codes::common::CONFLICT);
    let unknown = api
        .finalize_backup(
            &admin(),
            FinalizeBackup {
                token: URL_SAFE_NO_PAD.encode([7u8; 32]),
                snapshot_id: "csi:snap-1".to_owned(),
            },
        )
        .expect_err("another token");
    assert_eq!(code(&unknown), codes::common::NOT_FOUND);
    let invalid = api
        .finalize_backup(
            &admin(),
            FinalizeBackup {
                token: prepared.token.clone(),
                snapshot_id: "a snapshot".to_owned(),
            },
        )
        .expect_err("not a snapshot id");
    assert_eq!(code(&invalid), codes::common::INVALID_ARGUMENT);
    assert_eq!(
        code(&mutate(&api, "still").await.expect_err("still held")),
        codes::common::UNAVAILABLE,
        "a refused finalize leaves the barrier up"
    );

    let ended = api
        .finalize_backup(
            &admin(),
            FinalizeBackup {
                token: prepared.token.clone(),
                snapshot_id: "csi:snap-0001".to_owned(),
            },
        )
        .expect("finalized");
    assert_eq!(ended.backup, prepared.operation_id);
    assert_eq!(ended.state, "finalized");
    assert_eq!(ended.snapshot_id.as_deref(), Some("csi:snap-0001"));
    assert_ne!(
        ended.receipt.operation_id, prepared.operation_id,
        "its own operation"
    );
    let spent = api
        .abort_backup(
            &admin(),
            AbortBackup {
                token: prepared.token.clone(),
            },
        )
        .expect_err("the token is spent");
    assert_eq!(code(&spent), codes::common::NOT_FOUND);
    mutate(&api, "after").await.expect("mutations resume");

    let listed = api.list_backups(&admin()).expect("listed");
    assert_eq!(listed.backups.len(), 1);
    let backup = &listed.backups[0];
    assert_eq!(backup.operation_id, prepared.operation_id);
    assert_eq!(backup.state, "finalized");
    assert_eq!(backup.snapshot_id.as_deref(), Some("csi:snap-0001"));
    assert!(backup.ended_at.is_some());

    let records = recorded(&trail);
    for action in ["host.backup.prepared", "host.backup.finalized"] {
        for phase in ["intent", "applied"] {
            assert!(
                records
                    .iter()
                    .any(|(held, subject, held_phase)| held == action
                        && subject.ends_with(
                            &crate::api::testing::principal(crate::api::testing::ADMIN).to_string()
                        )
                        && *held_phase == Some(phase)),
                "{action} {phase}: {records:?}"
            );
        }
    }
}

/// WP-7.8: a prepare nobody ends lets mutations through once its barrier expires, and is recorded
/// aborted by the Host itself at the next call; an abort with its token ends one at once.
#[tokio::test]
async fn an_abandoned_backup_aborts_when_its_barrier_expires() {
    // Short enough to watch it expire, long enough that a prepare on a loaded machine (the whole
    // workspace's tests at once) is not itself outlasted by it: at 2 s it was, now and then.
    let (api, _root, trail) = backed("backup-expiry", Some(Duration::from_secs(5)));
    let prepared = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect("prepared");
    assert_eq!(
        code(&mutate(&api, "held").await.expect_err("held")),
        codes::common::UNAVAILABLE
    );
    std::thread::sleep(Duration::from_millis(5200));
    mutate(&api, "expired")
        .await
        .expect("past its lifetime the barrier holds nothing");
    // The timer records the abort with nobody calling: the store itself says so.
    std::thread::sleep(Duration::from_millis(300));
    let held = api
        .backups
        .as_ref()
        .expect("backups")
        .list()
        .expect("listed");
    assert_eq!(held[0].state, "aborted", "the timer aborted it");
    let listed = api.list_backups(&admin()).expect("listed");
    assert_eq!(listed.backups[0].operation_id, prepared.operation_id);
    assert_eq!(listed.backups[0].state, "aborted");
    assert!(
        recorded(&trail)
            .iter()
            .any(|(action, subject, phase)| action == "host.backup.aborted"
                && subject == "system:backup"
                && *phase == Some("applied")),
        "the Host recorded the abort"
    );
    let expired = api
        .finalize_backup(
            &admin(),
            FinalizeBackup {
                token: prepared.token,
                snapshot_id: "late".to_owned(),
            },
        )
        .expect_err("too late");
    assert_eq!(code(&expired), codes::common::NOT_FOUND);

    // A second within the same second still lists after the first.
    std::thread::sleep(Duration::from_millis(1100));
    let second = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect("another backup");
    let ended = api
        .abort_backup(
            &admin(),
            AbortBackup {
                token: second.token,
            },
        )
        .expect("aborted");
    assert_eq!(ended.state, "aborted");
    assert_eq!(ended.snapshot_id, None);
    mutate(&api, "after-abort").await.expect("resumed");
    // Newest first, each with its manifest.
    let listed = api.list_backups(&admin()).expect("listed").backups;
    assert_eq!(
        listed
            .iter()
            .map(|backup| backup.operation_id.as_str())
            .collect::<Vec<_>>(),
        vec![second.operation_id.as_str(), prepared.operation_id.as_str()]
    );
    assert!(listed.iter().all(|backup| backup.manifest.is_some()));
    assert_eq!(
        listed[0].manifest.as_deref(),
        Some(second.manifest.as_str())
    );
}

/// BUG-0389: a credential cut off while a backup is prepared is never refused for it; the backup
/// it passed is aborted at its finalize, since its snapshot may not hold the cut-off.
#[tokio::test]
async fn a_cut_off_passes_the_barrier_and_its_backup_is_not_finalized() {
    use crate::operations::journal::Initiator;
    use crate::operations::mutation::{Applied, Begin, CUT_OFF_OPERATIONS, Failure};
    let (api, _root, _trail) = backed("backup-cut-off", None);
    let prepared = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect("prepared");
    assert_eq!(
        code(&mutate(&api, "held").await.expect_err("held")),
        codes::common::UNAVAILABLE,
        "any other mutation waits"
    );
    let mutations = api.mutations.as_ref().expect("the engine");
    for operation in CUT_OFF_OPERATIONS {
        mutations
            .run(
                Begin {
                    domain: "authority",
                    operation,
                    action: "authority.token.revoked",
                    initiator: Initiator::System("test".to_owned()),
                    request: None,
                    target: None,
                },
                |applying| {
                    Ok::<_, Failure<String>>(Applied {
                        revision: 1,
                        target: None,
                        value: applying.operation_id().to_string(),
                    })
                },
            )
            .unwrap_or_else(|error| panic!("{operation} passes the barrier: {error}"));
    }
    let spoiled = api
        .finalize_backup(
            &admin(),
            FinalizeBackup {
                token: prepared.token,
                snapshot_id: "snap".to_owned(),
            },
        )
        .expect_err("not finalized");
    assert_eq!(code(&spoiled), codes::common::CONFLICT);
    let message = spoiled
        .error()
        .expect("a domain refusal")
        .disclosed_message(permguard_core::api::Disclosure::Full);
    assert!(message.contains("prepare it again"), "{message}");
    let listed = api.list_backups(&admin()).expect("listed");
    assert_eq!(listed.backups[0].operation_id, prepared.operation_id);
    assert_eq!(listed.backups[0].state, "aborted");
    mutate(&api, "after").await.expect("the barrier is lowered");
}

/// WP-7.8: prepare, finalize and abort need `backup.manage`, the list `backup.read`.
#[tokio::test]
async fn backups_need_their_grants() {
    let (api, _root, _) = backed("backup-grants", None);
    let reader = "spiffe://acme/operators/reader";
    crate::api::testing::grant_to(reader, &[operations::BACKUP_READ], "host/*");
    api.list_backups(&actor(reader)).expect("a reader lists");
    let refused = api
        .prepare_backup(&actor(reader), PrepareBackup {})
        .expect_err("a reader manages nothing");
    assert!(matches!(refused, Refusal::Denied(_)), "{refused:?}");
    let nobody = api
        .list_backups(&actor("spiffe://acme/nobody"))
        .expect_err("no grant");
    assert!(matches!(nobody, Refusal::Denied(_)), "{nobody:?}");
    assert!(
        api.list_backups(&admin())
            .expect("listed")
            .backups
            .is_empty()
    );
}

/// Every file below `from`, copied to `to`: what a storage driver's snapshot holds.
fn copy(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("the copy");
    for entry in std::fs::read_dir(from).expect("lists").flatten() {
        let target = to.join(entry.file_name());
        if entry.file_type().expect("a type").is_dir() {
            copy(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copied");
        }
    }
}

/// The Host's keys bundle for `host`, every page, and the identity pin: what the operator keeps
/// outside the snapshot.
fn bundle(api: &HostApi) -> (Vec<u8>, Vec<Vec<u8>>, String) {
    let query = |frontier: Option<&str>, cursor: Option<&str>| KeyBundleQuery {
        resource: "host".to_owned(),
        frontier: frontier.map(str::to_owned),
        cursor: cursor.map(str::to_owned),
        limit: None,
    };
    let first = api
        .key_bundle(&admin(), &query(None, None))
        .expect("a bundle");
    let mut items = first.items.clone();
    let mut cursor = first.next_cursor.clone();
    while let Some(next) = cursor {
        let page = api
            .key_bundle(&admin(), &query(Some(&first.manifest), Some(&next)))
            .expect("a page");
        items.extend(page.items);
        cursor = page.next_cursor;
    }
    (
        URL_SAFE_NO_PAD.decode(&first.manifest).expect("b64"),
        items
            .iter()
            .map(|item| URL_SAFE_NO_PAD.decode(item).expect("b64"))
            .collect(),
        api.keys
            .identity()
            .expect("the identity")
            .first_fingerprint()
            .to_owned(),
    )
}

/// BUG-0184, BUG-0206, BUG-0335: a store the barrier holds is bound exactly, a grant journal one
/// frame longer is a difference; an append-only file of a writer outside the barrier may grow; the
/// clock's high-water mark may be refreshed; the Authority Plane's identities, tokens and published
/// document are inventoried and verified.
#[tokio::test]
async fn a_snapshot_binds_the_barrier_held_stores_and_the_spaces_exactly() {
    let (api, root, _) = backed("backup-held", None);
    let segment = |bytes: &[u8]| {
        let mut held = permguard_core::domains::magic::JOURNAL_SEGMENT
            .as_bytes()
            .to_vec();
        held.extend_from_slice(bytes);
        held
    };
    for (path, bytes) in [
        ("host/authz/journal/seg-x.pgj", segment(b"grant-1")),
        ("operations/streams/seg-x.pgj", segment(b"record-1")),
        ("host/state/CLOCK", b"1800000000".to_vec()),
        (
            "host/authority/lists/0a1b.jwt",
            b"list-signed-at-1".to_vec(),
        ),
        (
            "spaces/0198f2aa-0000-7000-8000-000000000004/data/lists/signed.json",
            b"{\"at\":1}".to_vec(),
        ),
        (
            "spaces/0198f2aa-0000-7000-8000-000000000004/data/tenants/platform/identities/journal/seg-0.pgj",
            segment(b"identity-1"),
        ),
        (
            "spaces/0198f2aa-0000-7000-8000-000000000004/data/tenants/platform/tokens/journal/seg-0.pgj",
            segment(b"token-1"),
        ),
        (
            "spaces/24242424-2424-2424-2424-242424242424/members/FORMAT",
            1u64.to_be_bytes().to_vec(),
        ),
        (
            "spaces/0198f2aa-0000-7000-8000-000000000004/data/trust/published/journal/seg-0.pgj",
            segment(b"published-1"),
        ),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("dirs");
        std::fs::write(path, bytes).expect("written");
    }
    let prepared = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect("prepared");
    let inside = scratch("backup-held-inside");
    copy(&root, &inside);
    api.finalize_backup(
        &admin(),
        FinalizeBackup {
            token: prepared.token.clone(),
            snapshot_id: "copy:held".to_owned(),
        },
    )
    .expect("finalized");
    let (manifest, decoded) = manifest_of(&prepared);
    let planes = decoded
        .roots
        .iter()
        .find(|root| root.name == "spaces")
        .expect("the spaces are a root");
    assert_eq!(
        planes.files, 11,
        "the identities, the tokens, the published document, the lists' signing marks, the \
         layout of the membership side of a space and the Data Plane space's attest set: its \
         journal, view, binding, kept binding, public and private key"
    );
    let (bundle_manifest, items, pin) = bundle(&api);
    let verify = |at: &std::path::Path| {
        verified(at, &manifest, &bundle_manifest, &items, &pin).expect("labelled")
    };
    let append = |at: &std::path::Path, path: &str, bytes: &[u8]| {
        let mut held = std::fs::read(at.join(path)).expect("reads");
        held.extend_from_slice(bytes);
        std::fs::write(at.join(path), held).expect("grown");
    };

    // An outside writer's journal grown, and the clock refreshed: application-consistent.
    let fine = scratch("backup-held-fine");
    copy(&inside, &fine);
    append(&fine, "operations/streams/seg-x.pgj", b"record-2");
    append(
        &fine,
        "spaces/0198f2aa-0000-7000-8000-000000000004/data/tenants/platform/tokens/journal/seg-0.pgj",
        b"token-2",
    );
    std::fs::write(fine.join("host/state/CLOCK"), b"1800000060").expect("refreshed");
    // The Authority Plane signs its status lists again on its cadence, under the barrier too
    // (BUG-0206): the same revocations, newer bytes.
    std::fs::write(
        fine.join("host/authority/lists/0a1b.jwt"),
        b"list-signed-at-31-longer",
    )
    .expect("re-signed");
    std::fs::write(
        fine.join("spaces/0198f2aa-0000-7000-8000-000000000004/data/lists/signed.json"),
        b"{\"at\":31}",
    )
    .expect("re-marked");
    let verdict = verify(&fine);
    assert_eq!(verdict.consistency, Consistency::ApplicationConsistent);
    assert!(
        verdict
            .grown
            .contains(&"operations/streams/seg-x.pgj".to_owned())
    );
    let mut refreshed = verdict.refreshed.clone();
    refreshed.sort();
    assert_eq!(
        refreshed,
        vec![
            "host/authority/lists/0a1b.jwt".to_owned(),
            "host/state/CLOCK".to_owned(),
            "spaces/0198f2aa-0000-7000-8000-000000000004/data/lists/signed.json".to_owned(),
        ]
    );

    // An audit trail opened past the prepare, its index entry, metadata and day, and a stream's
    // new segment: started outside the barrier, application-consistent.
    let opened = scratch("backup-held-opened");
    copy(&inside, &opened);
    let started = [
        "host/audit/index/access-feed.cbor",
        "host/audit/trails/access-feed/META.cbor",
        "host/audit/trails/access-feed/2026-11-20.cborseq",
        "spaces/0198f2aa-0000-7000-8000-000000000004/audit/index/access-feed.cbor",
        "spaces/0198f2aa-0000-7000-8000-000000000004/audit/trails/access-feed/META.cbor",
        "operations/streams/seg-y.pgj",
    ];
    for path in started {
        let path = opened.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("dirs");
        std::fs::write(path, segment(b"record")).expect("started");
    }
    let verdict = verify(&opened);
    assert_eq!(verdict.consistency, Consistency::ApplicationConsistent);
    let mut expected: Vec<String> = started.iter().map(|path| (*path).to_owned()).collect();
    expected.sort();
    let mut reported = verdict.started.clone();
    reported.sort();
    assert_eq!(reported, expected);

    // A file started in a store the barrier holds, or a view past the prepare outside the audit:
    // differences, each named.
    for path in [
        "host/authz/journal/seg-y.pgj",
        "spaces/0198f2aa-0000-7000-8000-000000000004/data/tenants/platform/identities/journal/seg-1.pgj",
        "host/state/OTHER",
    ] {
        let added = scratch("backup-held-added");
        copy(&inside, &added);
        let at = added.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("dirs");
        std::fs::write(at, b"late").expect("added");
        let verdict = verify(&added);
        let Consistency::CrashConsistent(differences) = verdict.consistency else {
            panic!("{path}: a file past the barrier is not application-consistent");
        };
        assert_eq!(
            differences,
            vec![format!("{path}: not in the manifest")],
            "{path}"
        );
        assert!(verdict.started.is_empty(), "{path}");
    }

    // One grant frame past the inventory: a difference, naming the journal (BUG-0184).
    let granted = scratch("backup-held-grant");
    copy(&inside, &granted);
    append(&granted, "host/authz/journal/seg-x.pgj", b"grant-2");
    let Consistency::CrashConsistent(differences) = verify(&granted).consistency else {
        panic!("a grant journal past the inventory is not application-consistent");
    };
    assert!(
        differences
            .iter()
            .any(|difference| difference.starts_with("host/authz/journal/seg-x.pgj")),
        "{differences:?}"
    );

    // The Authority Plane's state, changed, removed or missing (BUG-0335).
    for (what, change) in [
        (
            "spaces/0198f2aa-0000-7000-8000-000000000004/data/tenants/platform/identities/journal/seg-0.pgj",
            Box::new(|at: &std::path::Path| {
                let path = at.join(
                    "spaces/0198f2aa-0000-7000-8000-000000000004/data/tenants/platform/identities/journal/seg-0.pgj",
                );
                let mut bytes = std::fs::read(&path).expect("reads");
                let last = bytes.len() - 1;
                bytes[last] ^= 1;
                std::fs::write(path, bytes).expect("changed");
            }) as Box<dyn Fn(&std::path::Path)>,
        ),
        (
            "spaces/0198f2aa-0000-7000-8000-000000000004/data/tenants/platform/tokens/journal/seg-0.pgj",
            Box::new(|at: &std::path::Path| {
                std::fs::remove_dir_all(at.join(
                    "spaces/0198f2aa-0000-7000-8000-000000000004/data/tenants/platform/tokens",
                ))
                .expect("removed");
            }),
        ),
        (
            "spaces/0198f2aa-0000-7000-8000-000000000004/data/trust/published/journal/seg-0.pgj",
            Box::new(|at: &std::path::Path| {
                std::fs::remove_file(at.join(
                    "spaces/0198f2aa-0000-7000-8000-000000000004/data/trust/published/journal/seg-0.pgj",
                ))
                .expect("removed");
            }),
        ),
    ] {
        let changed = scratch("backup-held-planes");
        copy(&inside, &changed);
        change(&changed);
        let Consistency::CrashConsistent(differences) = verify(&changed).consistency else {
            panic!("{what}: a changed Authority Plane is not application-consistent");
        };
        assert!(
            differences
                .iter()
                .any(|difference| difference.starts_with(what)),
            "{what}: {differences:?}"
        );
    }
}

/// WP-04: what a Plane declares it writes past the barrier is excused in its own space alone. The
/// same store grown in the space of a Plane that declares nothing is a difference, and so is every
/// one for a process that does not know the Plane.
#[tokio::test]
async fn a_planes_storage_rules_hold_in_its_own_space_alone() {
    let (api, root, _) = backed("backup-rules", None);
    let tokens =
        |space: &str| format!("spaces/{space}/data/tenants/platform/tokens/journal/seg-0.pgj");
    let marks = |space: &str| format!("spaces/{space}/data/lists/signed.json");
    let magic = permguard_core::domains::magic::JOURNAL_SEGMENT.as_bytes();
    // The journal grows; the view is written again whole.
    let write = |below: &std::path::Path, records: &[u8], signed: &[u8]| {
        for space in [AUTHORITY_SPACE, CONTROL_SPACE] {
            for (path, content) in [
                (tokens(space), [magic, records].concat()),
                (marks(space), signed.to_vec()),
            ] {
                let path = below.join(path);
                std::fs::create_dir_all(path.parent().expect("a parent")).expect("dirs");
                std::fs::write(path, content).expect("written");
            }
        }
    };
    write(&root, b"1", b"signed at 1");
    let prepared = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect("prepared");
    let inside = scratch("backup-rules-inside");
    copy(&root, &inside);
    let (manifest, _) = manifest_of(&prepared);
    let (bundle_manifest, items, pin) = bundle(&api);
    write(&inside, b"1-and-2", b"signed at 2");
    let differences = |planes: &PlaneRules| -> Vec<String> {
        let verdict = backup::verify(&inside, planes, &manifest, &bundle_manifest, &items, &pin)
            .expect("labelled");
        let Consistency::CrashConsistent(differences) = verdict.consistency else {
            panic!("a store no rule excuses grew: {verdict:?}");
        };
        differences
            .iter()
            .filter_map(|difference| difference.split_once(": ").map(|(path, _)| path.to_owned()))
            .collect()
    };
    assert_eq!(
        differences(&issuing(Kind::AuthorityPlane)),
        [marks(CONTROL_SPACE), tokens(CONTROL_SPACE)],
        "the Authority Plane's own are excused, the Control Plane's are not"
    );
    assert_eq!(
        differences(&PlaneRules::default()),
        [
            marks(AUTHORITY_SPACE),
            tokens(AUTHORITY_SPACE),
            marks(CONTROL_SPACE),
            tokens(CONTROL_SPACE)
        ],
        "a process that does not know a Plane excuses nothing of it"
    );
}

/// D-056: what a Plane declares it writes while a backup is taken is told by its own rule, which
/// reads the file and knows when the backup was prepared, in its own space alone. What is missing is
/// a difference whatever the rule says, and so is a file written once that changed.
#[tokio::test]
async fn sec_042_what_a_plane_writes_meanwhile_is_told_by_its_own_rule() {
    use crate::spaces::rules::{Meanwhile, StorageRules, Told};

    const AT_WORK: StorageRules = StorageRules {
        issued_outside_the_barrier_in_a_tenant: &[],
        signed_again: &[],
        meanwhile: &[
            Meanwhile {
                below: "data/batches/",
                told: |_| Some(Told::Started),
            },
            Meanwhile {
                below: "data/rounds/",
                told: |written| {
                    let at: u64 = std::fs::read_to_string(written.at).ok()?.parse().ok()?;
                    (written.path != "other" && at >= written.since).then_some(Told::Refreshed)
                },
            },
        ],
        awaits_reconcile: false,
        layouts: &[],
        documents: &[],
    };
    let planes = PlaneRules::default().with(Kind::ControlPlane, AT_WORK);

    let (api, root, _) = backed("backup-meanwhile", None);
    let keep = |below: &std::path::Path, space: &str, path: &str, content: &str| {
        let path = below.join(format!("spaces/{space}/data/{path}"));
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("dirs");
        std::fs::write(path, content).expect("written");
    };
    for space in [AUTHORITY_SPACE, CONTROL_SPACE] {
        for path in ["batches/1", "rounds/a", "rounds/b"] {
            keep(&root, space, path, "1");
        }
    }
    let prepared = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect("prepared");
    let (manifest, decoded) = manifest_of(&prepared);
    let (bundle_manifest, items, pin) = bundle(&api);
    let told = |written: &[(&str, &str, Option<String>)]| {
        let inside = scratch("backup-meanwhile-inside");
        copy(&root, &inside);
        for (space, path, content) in written {
            match content {
                Some(content) => keep(&inside, space, path, content),
                None => {
                    std::fs::remove_file(inside.join(format!("spaces/{space}/data/{path}")))
                        .expect("removed");
                }
            }
        }
        let verdict = backup::verify(&inside, &planes, &manifest, &bundle_manifest, &items, &pin)
            .expect("labelled");
        let differences = match verdict.consistency {
            Consistency::ApplicationConsistent => 0,
            Consistency::CrashConsistent(differences) => differences.len(),
        };
        (verdict.started.len(), verdict.refreshed.len(), differences)
    };
    let at = |seconds: u64| Some(seconds.to_string());
    let (since, control) = (decoded.at, CONTROL_SPACE);

    assert_eq!(told(&[]), (0, 0, 0));
    assert_eq!(
        told(&[
            (control, "batches/2", at(1)),
            (control, "rounds/a", at(since)),
            (control, "rounds/c", at(since + 1)),
        ]),
        (1, 2, 0),
        "a batch, a later round and a new one"
    );
    for (what, space, path, content) in [
        ("a batch that changed", control, "batches/1", at(2)),
        ("a batch missing", control, "batches/1", None),
        ("a round of before", control, "rounds/a", at(since - 1)),
        ("a new one of before", control, "rounds/c", at(since - 1)),
        ("a round missing", control, "rounds/a", None),
        (
            "what does not read",
            control,
            "rounds/a",
            Some("x".to_owned()),
        ),
        (
            "what its name does not say",
            control,
            "rounds/other",
            at(since),
        ),
        (
            "a Plane that declares none",
            AUTHORITY_SPACE,
            "rounds/a",
            at(since),
        ),
        ("another directory", control, "elsewhere/a", at(since)),
    ] {
        assert_eq!(told(&[(space, path, content)]), (0, 0, 1), "{what}");
    }
}

/// WP-7.8, done when: a snapshot taken inside the barrier verifies against its external bundle
/// as application-consistent; a copy of the live volume after a mutation is labelled
/// crash-consistent only, naming what differs; a wrong pin, a changed manifest or another volume
/// is refused, never labelled.
#[tokio::test]
async fn a_snapshot_inside_the_barrier_verifies_and_one_outside_is_crash_consistent() {
    let (api, root, _) = backed("backup-verify", None);
    // A volume holds more than `host/`: a wrapped key of the operations root.
    std::fs::create_dir_all(root.join("operations/keys")).expect("the root");
    std::fs::write(root.join("operations/keys/wrapped"), b"sealed").expect("a key");
    let prepared = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect("prepared");
    let inside = scratch("backup-verify-inside");
    copy(&root, &inside);
    api.finalize_backup(
        &admin(),
        FinalizeBackup {
            token: prepared.token.clone(),
            snapshot_id: "copy:inside".to_owned(),
        },
    )
    .expect("finalized");
    // A mutation after it, of a store the barrier holds: a ring rotated.
    let ring = crate::keys::ring::testing::DATA_ATTEST;
    api.rotate_ring(
        &crate::api::testing::toward_ring(&admin(), ring),
        ring,
        permguard_host_core::operations::host::RotateRing {
            idempotency: permguard_core::idempotency::Idempotency::keyed("outside".to_owned()),
            expected_epoch: 1,
        },
    )
    .await
    .expect("a mutation after it");
    let outside = scratch("backup-verify-outside");
    copy(&root, &outside);
    let (manifest, _) = manifest_of(&prepared);
    let (bundle_manifest, items, pin) = bundle(&api);

    let verdict = verified(&inside, &manifest, &bundle_manifest, &items, &pin)
        .expect("the snapshot verifies");
    assert_eq!(verdict.consistency, Consistency::ApplicationConsistent);
    assert_eq!(hex(&verdict.manifest.operation_id), prepared.operation_id);
    // The transaction's journal took the prepare's own commit after the inventory: a prefix grown.
    assert_eq!(
        verdict.grown,
        vec!["host/audit/mutations/journal.cborseq".to_owned()]
    );

    let verdict = verified(&outside, &manifest, &bundle_manifest, &items, &pin)
        .expect("verified, and labelled");
    let Consistency::CrashConsistent(differences) = verdict.consistency else {
        panic!("a copy outside the barrier is not application-consistent");
    };
    assert!(!differences.is_empty());

    // A file of the snapshot changed in place is a difference too.
    let changed = scratch("backup-verify-changed");
    copy(&inside, &changed);
    let victim = std::fs::read_dir(changed.join("host"))
        .expect("lists")
        .flatten()
        .find(|entry| entry.file_name() == "VOLUME-CLAIM" || entry.file_name() == "FORMAT")
        .expect("a view of the volume");
    let mut bytes = std::fs::read(victim.path()).expect("reads");
    bytes.push(0);
    std::fs::write(victim.path(), bytes).expect("changed");
    assert!(matches!(
        verified(&changed, &manifest, &bundle_manifest, &items, &pin)
            .expect("labelled")
            .consistency,
        Consistency::CrashConsistent(_)
    ));

    let refused = verified(&inside, &manifest, &bundle_manifest, &items, "not-the-pin")
        .expect_err("another pin");
    assert!(refused.contains("bundle"), "{refused}");
    let mut forged = manifest.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let refused =
        verified(&inside, &forged, &bundle_manifest, &items, &pin).expect_err("a changed manifest");
    assert!(refused.contains("signature"), "{refused}");
    let (other, other_root, _) = backed("backup-verify-other", None);
    let _ = other;
    let refused = verified(&other_root, &manifest, &bundle_manifest, &items, &pin)
        .expect_err("another volume");
    assert!(refused.contains("volume"), "{refused}");

    // A file the snapshot holds beyond the manifest is state past the barrier.
    let extra = scratch("backup-verify-extra");
    copy(&inside, &extra);
    std::fs::write(extra.join("spaces").join("late"), b"after").unwrap_or_else(|_| {
        std::fs::create_dir_all(extra.join("spaces")).expect("spaces");
        std::fs::write(extra.join("spaces").join("late"), b"after").expect("written");
    });
    let Consistency::CrashConsistent(differences) =
        verified(&extra, &manifest, &bundle_manifest, &items, &pin)
            .expect("labelled")
            .consistency
    else {
        panic!("an extra file is a difference");
    };
    assert_eq!(
        differences,
        vec!["spaces/late: not in the manifest".to_owned()]
    );

    // An inventory changed in the snapshot is refused, never read.
    let tampered = scratch("backup-verify-inventory");
    copy(&inside, &tampered);
    let inventory = tampered
        .join("host/backups")
        .join(&prepared.operation_id)
        .join(backup::INVENTORY);
    let mut bytes = std::fs::read(&inventory).expect("reads");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&inventory, bytes).expect("written");
    assert!(
        verified(&tampered, &manifest, &bundle_manifest, &items, &pin).is_err(),
        "a changed inventory"
    );

    // The same files reordered across the roots: each root's digest holds, the inventory the
    // manifest signed does not, and it is refused.
    let reordered = scratch("backup-verify-reordered");
    copy(&inside, &reordered);
    let path = reordered
        .join("host/backups")
        .join(&prepared.operation_id)
        .join(backup::INVENTORY);
    let dir =
        permguard_host_core::storage::Dir::open(path.parent().expect("a parent")).expect("opens");
    let inventory_items =
        permguard_host_core::storage::sequence::read(&dir, backup::INVENTORY, 1 << 16)
            .expect("reads")
            .items;
    // Every `host/` item moved after the `operations/` ones: each root keeps its order.
    let is_host = |item: &permguard_objects::cbor::Value| {
        matches!(item, permguard_objects::cbor::Value::Map(pairs)
            if matches!(&pairs[0].1, permguard_objects::cbor::Value::Text(path) if path.starts_with("host/")))
    };
    let (host, rest): (Vec<_>, Vec<_>) = inventory_items.into_iter().partition(is_host);
    assert!(!host.is_empty() && rest.iter().any(|item| !is_host(item)));
    let inventory_items: Vec<_> = rest.into_iter().chain(host).collect();
    let mut bytes = Vec::new();
    for item in &inventory_items {
        bytes.extend(permguard_objects::cbor::encode(item).expect("encodes"));
    }
    std::fs::write(&path, bytes).expect("written");
    let refused = verified(&reordered, &manifest, &bundle_manifest, &items, &pin)
        .expect_err("another inventory");
    assert_eq!(refused, "the inventory is not the one the manifest binds");

    // Signed by this Host's key and naming another Host, or other roots: refused.
    let ring = api.keys.ring(HOST_OPERATIONS).expect("the ring");
    let (_, held) = manifest_of(&prepared);
    let other_host = backup::sign(
        ring,
        &SnapshotManifest {
            host_id: HostId::from_bytes([0xee; 16]),
            ..held.clone()
        },
    )
    .expect("signed");
    let refused =
        verified(&inside, &other_host, &bundle_manifest, &items, &pin).expect_err("another Host");
    assert!(refused.contains("another Host"), "{refused}");
    let mut roots = held.roots.clone();
    roots[0].files += 1;
    let other_roots = backup::sign(
        ring,
        &SnapshotManifest {
            roots,
            ..held.clone()
        },
    )
    .expect("signed");
    let refused =
        verified(&inside, &other_roots, &bundle_manifest, &items, &pin).expect_err("other roots");
    assert!(refused.contains("roots"), "{refused}");
    let too_large = vec![0u8; backup::MAX_MANIFEST_BYTES + 1];
    let refused =
        verified(&inside, &too_large, &bundle_manifest, &items, &pin).expect_err("too large");
    assert!(refused.contains("at most"), "{refused}");
    // Only `host.operations` signs a manifest.
    let attest = api
        .keys
        .ring(crate::keys::ring::testing::DATA_ATTEST)
        .expect("another ring");
    assert!(backup::sign(attest, &held).is_err());
}

/// WP-7.8: a manifest whose `host.operations` key the bundle revokes verifies nothing.
#[tokio::test]
async fn a_manifest_under_a_revoked_key_is_refused() {
    use permguard_host_core::operations::host::{PlanKeyRevoke, RotateRing, RunKeyRevoke};

    let (api, root, _) = backed("backup-revoked", None);
    let prepared = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect("prepared");
    let inside = scratch("backup-revoked-inside");
    copy(&root, &inside);
    api.finalize_backup(
        &admin(),
        FinalizeBackup {
            token: prepared.token.clone(),
            snapshot_id: "copy:revoked".to_owned(),
        },
    )
    .expect("finalized");
    let (manifest, _) = manifest_of(&prepared);
    let kid = String::from_utf8(
        Sign1::decode(&manifest)
            .expect("an envelope")
            .header()
            .expect("a header")
            .kid,
    )
    .expect("text");
    let epoch = api.ring(HOST_OPERATIONS).expect("the ring").epoch;
    api.rotate_ring(
        &admin(),
        HOST_OPERATIONS,
        RotateRing {
            idempotency: permguard_core::idempotency::Idempotency::keyed("rotate".to_owned()),
            expected_epoch: epoch.expect("an epoch"),
        },
    )
    .await
    .expect("rotated");
    let planned = api
        .plan_key_revoke(
            &admin(),
            HOST_OPERATIONS,
            PlanKeyRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("plan".to_owned()),
                kid: kid.clone(),
                reason: "compromise".to_owned(),
                compromised_at: Some("2026-10-08T10:00:00Z".to_owned()),
                expected_epoch: None,
            },
        )
        .await
        .expect("planned");
    api.run_key_revoke(
        &admin(),
        HOST_OPERATIONS,
        RunKeyRevoke {
            idempotency: permguard_core::idempotency::Idempotency::keyed("run".to_owned()),
            receipt: planned.receipt,
        },
    )
    .await
    .expect("revoked");
    let (bundle_manifest, items, pin) = bundle(&api);
    let refused =
        verified(&inside, &manifest, &bundle_manifest, &items, &pin).expect_err("a revoked key");
    assert!(refused.contains("revoked"), "{refused}");
}

/// WP-7.8: an inventory that outlasts its barrier — here a barrier of no time at all — aborts the
/// backup rather than answering a manifest taken while mutations had resumed.
#[tokio::test]
async fn a_prepare_that_outlasts_its_barrier_is_aborted() {
    let (api, _root, _) = backed("backup-outlasted", Some(Duration::ZERO));
    let refused = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect_err("outlasted");
    assert!(
        refused
            .error()
            .is_some_and(|error| error.code() == codes::common::UNAVAILABLE),
        "{refused:?}"
    );
    let listed = api.list_backups(&admin()).expect("listed").backups;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state, "aborted");
    mutate(&api, "after").await.expect("mutations go on");
}

/// WP-7.10: an export manifest signed by the Host under `host.operations` verifies from the
/// source Host's keys bundle and identity pin; a wrong pin, a changed manifest, a manifest of
/// another protected type, or one under a revoked key is refused.
#[tokio::test]
async fn an_export_manifest_verifies_from_the_sources_bundle_and_pin() {
    use crate::composition::Payload as _;
    use crate::exports::{self, ExportedLedger, Manifest};
    use permguard_host_core::operations::host::{PlanKeyRevoke, RotateRing, RunKeyRevoke};

    let (api, _root, _) = backed("export-verify", None);
    let host_id = api.keys.identity().expect("the identity").host_id();
    let held = Manifest {
        host_id,
        exported_at: 1_800_000_000,
        zone_id: ZoneId::from_bytes([0x11; 16]),
        zone_name: "delivery".to_owned(),
        ledgers: vec![ExportedLedger {
            id: LedgerId::from_bytes([0x12; 16]),
            name: "release".to_owned(),
            default_ref: "main".to_owned(),
            refs: Vec::new(),
            objects: 0,
            statements: 0,
        }],
        bundle_digest: exports::bundle_digest(b""),
        bundle_bytes: 0,
    };
    let ring = api.keys.ring(HOST_OPERATIONS).expect("the operations ring");
    let envelope = held.sign_with(ring.as_ref()).expect("signed");
    let (bundle_manifest, items, pin) = bundle(&api);

    let verified = exports::verify(&envelope, &bundle_manifest, &items, &pin).expect("it verifies");
    assert_eq!(verified.manifest, held);
    assert_eq!(verified.host_id, host_id);

    assert!(exports::verify(&envelope, &bundle_manifest, &items, "not-the-pin").is_err());
    let mut forged = envelope.clone();
    let last = forged.len() - 1;
    forged[last] ^= 0x01;
    assert!(exports::verify(&forged, &bundle_manifest, &items, &pin).is_err());
    let snapshot = crate::operations::backup::sign(ring, &manifest_for(host_id)).expect("signed");
    let refused = exports::verify(&snapshot, &bundle_manifest, &items, &pin)
        .expect_err("another protected type");
    assert!(refused.contains("signature"), "{refused}");
    let mut stranger = held.clone();
    stranger.host_id = HostId::from_bytes([9; 16]);
    let other = stranger.sign_with(ring.as_ref()).expect("signed");
    let refused =
        exports::verify(&other, &bundle_manifest, &items, &pin).expect_err("another Host");
    assert!(refused.contains("another Host"), "{refused}");

    let kid = String::from_utf8(
        Sign1::decode(&envelope)
            .expect("an envelope")
            .header()
            .expect("a header")
            .kid,
    )
    .expect("text");
    let epoch = api.ring(HOST_OPERATIONS).expect("the ring").epoch;
    api.rotate_ring(
        &admin(),
        HOST_OPERATIONS,
        RotateRing {
            idempotency: permguard_core::idempotency::Idempotency::keyed("rotate".to_owned()),
            expected_epoch: epoch.expect("an epoch"),
        },
    )
    .await
    .expect("rotated");
    let planned = api
        .plan_key_revoke(
            &admin(),
            HOST_OPERATIONS,
            PlanKeyRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("plan".to_owned()),
                kid,
                reason: "compromise".to_owned(),
                compromised_at: Some("2026-10-08T10:00:00Z".to_owned()),
                expected_epoch: None,
            },
        )
        .await
        .expect("planned");
    api.run_key_revoke(
        &admin(),
        HOST_OPERATIONS,
        RunKeyRevoke {
            idempotency: permguard_core::idempotency::Idempotency::keyed("run".to_owned()),
            receipt: planned.receipt,
        },
    )
    .await
    .expect("revoked");
    let (bundle_manifest, items, pin) = bundle(&api);
    let refused =
        exports::verify(&envelope, &bundle_manifest, &items, &pin).expect_err("a revoked key");
    assert!(refused.contains("revoked"), "{refused}");
}

/// A snapshot manifest of `host_id`, signed under the same ring as an export.
fn manifest_for(host_id: HostId) -> SnapshotManifest {
    SnapshotManifest {
        operation_id: [1; 16],
        volume_id: [2; 16],
        host_id,
        revisions: std::collections::BTreeMap::new(),
        roots: Vec::new(),
        at: 1_800_000_000,
        inventory_digest: [5; 32],
        recovery_key_id: None,
        encryption_profile: None,
    }
}

/// `8-architecture-storage-operations.md` (application-consistent snapshot): every root is
/// flushed, every directory of it, before the prepare answers. A directory deep in a root whose
/// flush fails refuses the prepare: no token is answered for a snapshot the disk did not make
/// durable, the operation is aborted rather than left `prepared`, and mutations go on.
#[tokio::test]
async fn a_root_that_cannot_be_flushed_refuses_the_prepare() {
    let (api, root, _) = backed("backup-unflushed", None);
    let deep = root.join("spaces").join("deep").join("deeper");
    std::fs::create_dir_all(&deep).expect("created");
    {
        let _failing =
            permguard_core::fault::inject_exact(&deep, permguard_core::fault::Fault::Fsync);
        let refused = api
            .prepare_backup(&admin(), PrepareBackup {})
            .expect_err("a root was not flushed");
        assert!(
            refused
                .error()
                .is_some_and(|error| error.code() == codes::common::UNAVAILABLE),
            "{refused:?}"
        );
    }
    // Nothing is left `prepared` without a barrier behind it.
    let listed = api.list_backups(&admin()).expect("listed").backups;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state, "aborted", "{listed:?}");
    mutate(&api, "after-unflushed")
        .await
        .expect("mutations go on");
    let prepared = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect("the disk flushes again");
    let (_, manifest) = manifest_of(&prepared);
    assert_eq!(hex(&manifest.operation_id), prepared.operation_id);
}

/// D-055 on a volume: the contract's suite.
#[tokio::test]
async fn sec_042_a_backup_tells_what_members_at_work_wrote() {
    use crate::membership::files::FileMembers;
    use crate::membership::store::MemberStore;
    use crate::membership::suite::{Told, a_backup_tells_what_members_at_work_wrote};
    use permguard_core::assurance::AssuranceProfile;
    use permguard_host_core::storage::volume::Volume;

    let control = PlaneId::parse(CONTROL_SPACE).expect("a plane id");
    let side = |at: &std::path::Path| {
        let volume = Volume::claim(at, AssuranceProfile::Development).expect("claimed");
        FileMembers::open(&volume, control).expect("opens")
    };
    // The Host's volume is claimed: what its members wrote is made on another and brought there.
    let before = scratch("backup-at-work-before");
    std::fs::create_dir_all(&before).expect("a directory");
    let (api, root, _) = backed("backup-at-work", None);
    a_backup_tells_what_members_at_work_wrote(&side(&before), || {
        let members = format!("spaces/{CONTROL_SPACE}/members");
        std::fs::create_dir_all(root.join(&members)).expect("a directory");
        copy(&before.join(&members), &root.join(&members));
        let prepared = api
            .prepare_backup(&admin(), PrepareBackup {})
            .expect("prepared");
        let inside = scratch("backup-at-work-inside");
        copy(&root, &inside);
        api.finalize_backup(
            &admin(),
            FinalizeBackup {
                token: prepared.token.clone(),
                snapshot_id: "copy:at-work".to_owned(),
            },
        )
        .expect("finalized");
        let (manifest, _) = manifest_of(&prepared);
        let (bundle_manifest, items, pin) = bundle(&api);
        let snapshot: Arc<dyn MemberStore> = Arc::new(side(&inside));
        (
            snapshot,
            Box::new(move || {
                let verdict =
                    verified(&inside, &manifest, &bundle_manifest, &items, &pin).expect("labelled");
                Told {
                    differences: match verdict.consistency {
                        Consistency::ApplicationConsistent => Vec::new(),
                        Consistency::CrashConsistent(differences) => differences,
                    },
                    refreshed: verdict.refreshed,
                }
            }),
        )
    });
}

/// D-055: a document a Host keeps of its members at work is told as refreshed once its checksum
/// verifies, whatever its name says; a file the layout does not name is a difference.
#[tokio::test]
async fn sec_042_a_document_of_a_membership_whose_checksum_fails_is_a_difference() {
    use crate::membership::record::LastSession;
    use permguard_host_core::storage::write::replace_view;
    use permguard_host_core::storage::{Dir, format};

    let (api, root, _) = backed("backup-checksum", None);
    let prepared = api
        .prepare_backup(&admin(), PrepareBackup {})
        .expect("prepared");
    let inside = scratch("backup-checksum-inside");
    copy(&root, &inside);
    let (manifest, _) = manifest_of(&prepared);
    let (bundle_manifest, items, pin) = bundle(&api);
    let verdict = |at: &std::path::Path| {
        verified(at, &manifest, &bundle_manifest, &items, &pin).expect("labelled")
    };
    let progress = format!(
        "spaces/{CONTROL_SPACE}/members/progress/{}",
        "05".repeat(16)
    );
    std::fs::create_dir_all(inside.join(&progress)).expect("a directory");
    let session = LastSession {
        at: 1,
        member_boot_id: [1; 16],
    }
    .encode()
    .expect("encodes");
    let dir = Dir::open(&inside.join(&progress)).expect("opens");
    let (good, misnamed) = ("policy.session", "policy.sessions");
    replace_view(&dir, good, format::VIEW, &session).expect("written");
    let told = verdict(&inside);
    assert_eq!(told.consistency, Consistency::ApplicationConsistent);
    assert_eq!(told.refreshed, [format!("{progress}/{good}")]);

    let path = inside.join(&progress).join(good);
    let whole = std::fs::read(&path).expect("reads");
    let mut damaged = whole.clone();
    *damaged.last_mut().expect("bytes") ^= 1;
    std::fs::write(&path, damaged).expect("damaged");
    replace_view(&dir, misnamed, format::VIEW, &session).expect("written");
    assert_eq!(
        verdict(&inside).consistency,
        Consistency::CrashConsistent(vec![
            format!("{progress}/{good}: not in the manifest"),
            format!("{progress}/{misnamed}: not in the manifest"),
        ])
    );
}
