// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use permguard_core::encoding::hex;
use std::sync::Arc;

use super::*;
use crate::api::testing::{
    CONTROL_PLANE, DATA_PLANE, Recording, actor, admin, admin_toward, facade_with, reopen_with,
    scratch,
};
use crate::keys::ring::testing::{CONTROL_ATTEST, DATA_ATTEST};

fn code(refusal: &Refusal) -> &str {
    refusal.error().expect("a domain refusal").code()
}

#[test]
fn the_ring_is_public_with_its_epoch_digest_and_binding_and_the_list_is_gated() {
    let api = facade_with("keys", vec![DATA_ATTEST]);
    let view = api.ring(DATA_ATTEST).expect("public");
    assert_eq!(view.keys.len(), 1);
    assert!(view.keys[0].kid.starts_with(&format!("{DATA_ATTEST}:")));
    assert_eq!(view.epoch, Some(1));
    assert_eq!(view.cache_max_age, 300);
    assert_eq!(view.digest.len(), 64);
    let binding = URL_SAFE_NO_PAD
        .decode(view.binding.as_deref().expect("bound"))
        .expect("base64url");
    let payload = crate::keys::record::Binding::decode(
        permguard_objects::cose::Sign1::decode(&binding)
            .expect("cose")
            .payload_unverified(),
    )
    .expect("a binding");
    assert_eq!(hex(&payload.key_set_digest), view.digest);
    assert_eq!(payload.epoch, 1);

    let identity = api.ring(HOST_IDENTITY).expect("the identity ring");
    assert!(identity.binding.is_none(), "its chain authenticates it");
    assert!(identity.keys[0].kid.starts_with("host.identity:"));

    let unknown = api.ring("nope").expect_err("unknown");
    assert_eq!(code(&unknown), codes::host::RING_UNKNOWN);
    let rings = api.rings(&admin()).expect("the administrator lists");
    let names: Vec<&str> = rings.rings.iter().map(|ring| ring.ring.as_str()).collect();
    assert_eq!(names, vec![HOST_IDENTITY, DATA_ATTEST]);
    assert_eq!(rings.rings[1].digest, view.digest);
    assert_eq!(rings.rings[1].epoch, 1);
    // `keys.read` is public on the test facade too: the list admits anonymous, and never widens
    // a token without it.
    assert!(api.rings(&Actor::Anonymous).is_ok());
    assert!(api.rings(&actor("permguard://localhost/global/local/authority-plane/tenants/administration/service-account/other")).is_err());
}

fn rotate(request_id: &str, expected_epoch: u64) -> RotateRing {
    RotateRing {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        expected_epoch,
    }
}

#[tokio::test]
async fn a_rotation_needs_keys_admin_states_its_epoch_and_is_replayed() {
    let trail = Arc::new(Recording::default());
    let (api, _, volume) =
        reopen_with(&scratch("keys-rotate"), vec![CONTROL_ATTEST], trail.clone());
    std::mem::forget(volume);
    let refused = api
        .rotate_ring(
            &crate::api::testing::toward_ring(&actor("spiffe://acme/nobody"), CONTROL_ATTEST),
            CONTROL_ATTEST,
            rotate("r1", 1),
        )
        .await
        .expect_err("no grant");
    assert!(matches!(refused, Refusal::Denied(_)));
    let refused = api
        .rotate_ring(&admin(), HOST_IDENTITY, rotate("r1", 1))
        .await
        .expect_err("the identity rotates elsewhere");
    assert_eq!(code(&refused), codes::host::RING_NOT_MUTABLE);
    let stale = api
        .rotate_ring(
            &admin_toward(CONTROL_PLANE),
            CONTROL_ATTEST,
            rotate("r0", 5),
        )
        .await
        .expect_err("a stale epoch");
    assert!(matches!(stale, Refusal::Conflict { revision: 1, .. }));

    let rotated = api
        .rotate_ring(
            &admin_toward(CONTROL_PLANE),
            CONTROL_ATTEST,
            rotate("r1", 1),
        )
        .await
        .expect("rotated");
    assert_eq!(rotated.receipt.revision, 2);
    assert!(rotated.kid.starts_with(&format!("{CONTROL_ATTEST}:")));
    let again = api
        .rotate_ring(
            &admin_toward(CONTROL_PLANE),
            CONTROL_ATTEST,
            rotate("r1", 1),
        )
        .await
        .expect("replayed");
    assert_eq!(again, rotated, "the stored answer, not a second rotation");
    let pending = api
        .rotate_ring(
            &admin_toward(CONTROL_PLANE),
            CONTROL_ATTEST,
            rotate("r2", 2),
        )
        .await
        .expect_err("a successor waits");
    assert_eq!(code(&pending), codes::host::KEY_ROTATION_PENDING);

    let view = api.ring(CONTROL_ATTEST).expect("public");
    assert_eq!(view.epoch, Some(2));
    assert!(view.keys.iter().any(|key| key.kid == rotated.kid));
    let phases: Vec<_> = trail
        .events
        .lock()
        .expect("lock")
        .iter()
        .filter(|record| record.0 == AUDIT_ROTATED)
        .map(|record| (record.2.clone(), record.3))
        .collect();
    assert_eq!(
        phases,
        vec![
            (Some(format!("{CONTROL_ATTEST}:epoch:2")), Some("intent")),
            (Some(format!("{CONTROL_ATTEST}:epoch:2")), Some("applied")),
        ]
    );
}

/// SEC-041: a repeat is authorized again before its first answer is returned. A caller whose
/// grant is gone is refused, never handed what it was answered under the grant; another caller
/// under the same key is a request of its own, never the first caller's answer.
#[tokio::test]
async fn sec_041_a_repeat_is_authorized_again_before_its_first_answer() {
    use crate::api::testing::bearer;
    let (api, _, volume) = reopen_with(
        &scratch("keys-sec-041"),
        vec![CONTROL_ATTEST],
        Arc::new(Recording::default()),
    );
    std::mem::forget(volume);
    let admin_of = |name: &str| {
        bearer(
            name,
            vec![permguard_core::authz::AuthorizationDetail {
                actions: [permguard_core::authz::operations::KEYS_ADMIN.to_owned()].into(),
                selector: permguard_core::authz::Selector::under(
                    permguard_core::authz::Resource::host(),
                ),
            }],
        )
    };
    let rotated = api
        .rotate_ring(
            &crate::api::testing::toward_ring(&admin_of("keeper"), CONTROL_ATTEST),
            CONTROL_ATTEST,
            rotate("k-1", 1),
        )
        .await
        .expect("rotated");
    assert_eq!(
        api.rotate_ring(
            &crate::api::testing::toward_ring(&admin_of("keeper"), CONTROL_ATTEST),
            CONTROL_ATTEST,
            rotate("k-1", 1)
        )
        .await
        .expect("replayed under the grant"),
        rotated
    );
    // The grant gone: the repeat is refused before its stored answer is read.
    let refused = api
        .rotate_ring(
            &bearer("keeper", Vec::new()),
            CONTROL_ATTEST,
            rotate("k-1", 1),
        )
        .await
        .expect_err("authorized again first");
    assert!(matches!(refused, Refusal::Denied(_)), "{refused:?}");
    // Another caller, the same key and body: its own request, which the epoch the first one
    // moved refuses, never the first caller's answer.
    let other = api
        .rotate_ring(
            &crate::api::testing::toward_ring(&admin_of("other"), CONTROL_ATTEST),
            CONTROL_ATTEST,
            rotate("k-1", 1),
        )
        .await
        .expect_err("a request of its own");
    assert!(
        matches!(other, Refusal::Conflict { revision: 2, .. }),
        "{other:?}"
    );
}

fn plan(request_id: &str, kid: &str, reason: &str) -> PlanKeyRevoke {
    PlanKeyRevoke {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        kid: kid.to_owned(),
        reason: reason.to_owned(),
        compromised_at: Some("2026-10-08T10:00:00Z".to_owned()),
        expected_epoch: None,
    }
}

#[tokio::test]
async fn a_revocation_is_planned_then_run_and_the_key_leaves_the_set() {
    let api = facade_with("keys-revoke", vec![HOST_OPERATIONS, DATA_ATTEST]);
    let kid = api.ring(DATA_ATTEST).expect("public").keys[0].kid.clone();

    for (name, bad) in [
        ("an empty reason", plan("p0", &kid, "")),
        ("a control character", plan("p0", &kid, "a\nb")),
        (
            "a compromise in the future",
            PlanKeyRevoke {
                compromised_at: Some("2999-01-01T00:00:00Z".to_owned()),
                ..plan("p0", &kid, "compromise")
            },
        ),
        (
            "a time that is not RFC 3339",
            PlanKeyRevoke {
                compromised_at: Some("yesterday".to_owned()),
                ..plan("p0", &kid, "compromise")
            },
        ),
    ] {
        let refused = api
            .plan_key_revoke(&admin_toward(DATA_PLANE), DATA_ATTEST, bad)
            .await
            .expect_err(name);
        assert_eq!(code(&refused), codes::common::INVALID_ARGUMENT, "{name}");
    }
    let unknown = api
        .plan_key_revoke(
            &admin_toward(DATA_PLANE),
            DATA_ATTEST,
            plan("p1", &format!("{DATA_ATTEST}:nope"), "x"),
        )
        .await
        .expect_err("no such key");
    assert_eq!(code(&unknown), codes::host::KEY_UNKNOWN);
    assert!(matches!(
        api.plan_key_revoke(
            &crate::api::testing::toward_ring(&actor("spiffe://acme/nobody"), DATA_ATTEST),
            DATA_ATTEST,
            plan("p1", &kid, "x")
        )
        .await,
        Err(Refusal::Denied(_))
    ));

    let planned = api
        .plan_key_revoke(
            &admin_toward(DATA_PLANE),
            DATA_ATTEST,
            plan("p2", &kid, "key-compromise"),
        )
        .await
        .expect("planned");
    assert_eq!(planned.revision, 1);
    let mismatch = api
        .run_key_revoke(
            &admin_toward(DATA_PLANE),
            DATA_ATTEST,
            RunKeyRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("x1".to_owned()),
                receipt: crate::api::testing::tampered(&planned.receipt),
            },
        )
        .await
        .expect_err("another digest");
    assert_eq!(code(&mismatch), codes::host::PLAN_DIGEST_MISMATCH);
    let elsewhere = api
        .run_key_revoke(
            &admin_toward(CONTROL_PLANE),
            CONTROL_ATTEST,
            RunKeyRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("x2".to_owned()),
                receipt: planned.receipt.clone(),
            },
        )
        .await
        .expect_err("a ring this process does not compose");
    assert_eq!(code(&elsewhere), codes::host::RING_UNKNOWN);

    let moved = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counting = Arc::clone(&moved);
    api.on_rings_moved(Arc::new(move || {
        counting.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }))
    .expect("the hook");
    let woken = || moved.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(woken(), 0, "nothing moved yet");
    let revoked = api
        .run_key_revoke(
            &admin_toward(DATA_PLANE),
            DATA_ATTEST,
            RunKeyRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("x3".to_owned()),
                receipt: planned.receipt.clone(),
            },
        )
        .await
        .expect("revoked");
    assert_eq!(revoked.kid, kid);
    let view = api.ring(DATA_ATTEST).expect("public");
    assert!(view.keys.iter().all(|key| key.kid != kid), "out at once");
    assert_eq!(view.keys.len(), 1, "an active replacement");
    assert_eq!(view.epoch, Some(3));
    // BUG-0439: out of the published set, the revoked key is still in its operator's view.
    let states = api
        .ring_key_states(&admin_toward(DATA_PLANE), DATA_ATTEST)
        .expect("the states");
    let revoked_key = states
        .keys
        .iter()
        .find(|key| key.kid == kid)
        .expect("listed");
    assert_eq!(revoked_key.state, "revoked");
    assert!(revoked_key.revoked_at.is_some());
    assert_eq!(
        states
            .keys
            .iter()
            .filter(|key| key.state == "active")
            .map(|key| key.kid.as_str())
            .collect::<Vec<_>>(),
        [view.keys[0].kid.as_str()]
    );
    // The receipt names the epoch the ring is left at, the one a following mutation names
    // (BUG-0091), and the re-pin pass is woken (BUG-0223).
    assert_eq!(revoked.receipt.revision, 3);
    assert_eq!(woken(), 1, "the re-pin pass is woken by the revocation");
    let rotated = api
        .rotate_ring(
            &admin_toward(DATA_PLANE),
            DATA_ATTEST,
            rotate("x4", revoked.receipt.revision),
        )
        .await
        .expect("the receipt's revision is the one a following mutation names");
    assert_eq!(rotated.receipt.revision, 4);

    let terminal = api
        .plan_key_revoke(
            &admin_toward(DATA_PLANE),
            DATA_ATTEST,
            plan("p3", &kid, "again"),
        )
        .await
        .expect_err("revoked already");
    assert_eq!(code(&terminal), codes::host::KEY_REVOKED);
}

#[test]
fn a_revocation_target_reads_back_as_planned() {
    let held = Revocation {
        ring: DATA_ATTEST.to_owned(),
        kid: format!("{DATA_ATTEST}:k"),
        reason: "key-compromise".to_owned(),
        compromised_at: Some(7),
    };
    let read = Revocation::parse(&held.target()).expect("parses");
    assert_eq!(
        (read.ring, read.kid, read.reason, read.compromised_at),
        (
            held.ring.clone(),
            held.kid.clone(),
            held.reason.clone(),
            Some(7)
        )
    );
    let none = Revocation {
        compromised_at: None,
        ..held
    };
    assert_eq!(
        Revocation::parse(&none.target())
            .expect("parses")
            .compromised_at,
        None
    );
    assert!(Revocation::parse("a\nb").is_none());
    assert!(Revocation::parse("a\nb\nc\nx").is_none());
    assert!(Revocation::parse("a\nb\nc\n\nextra").is_none());
}

/// Every page of the bundle at `frontier` (the first page when `None`), collected.
fn pages(api: &HostApi, frontier: Option<&str>) -> Result<(String, Vec<Vec<u8>>), Refusal> {
    let query = |frontier: Option<&str>, cursor: Option<&str>| KeyBundleQuery {
        resource: "host".to_owned(),
        frontier: frontier.map(str::to_owned),
        cursor: cursor.map(str::to_owned),
        limit: Some(2),
    };
    let first = api.key_bundle(&admin(), &query(frontier, None))?;
    assert!(first.items.len() <= 2);
    let mut items = first.items.clone();
    let mut cursor = first.next_cursor.clone();
    while let Some(next) = cursor {
        let page = api.key_bundle(&admin(), &query(Some(&first.manifest), Some(&next)))?;
        assert_eq!(
            page.manifest, first.manifest,
            "one manifest, the same bytes"
        );
        assert_eq!(page.bundle_digest, first.bundle_digest);
        items.extend(page.items);
        cursor = page.next_cursor;
    }
    assert_eq!(items.len() as u64, first.total);
    Ok((
        first.manifest,
        items
            .iter()
            .map(|item| URL_SAFE_NO_PAD.decode(item).expect("base64url"))
            .collect(),
    ))
}

fn pin(api: &HostApi) -> String {
    api.keys
        .identity()
        .expect("the identity")
        .first_fingerprint()
        .to_owned()
}

/// WP-3.4: the pages of one frontier carry one manifest and, together, the items it digests; a
/// rotation and a revocation between two pages change nothing they carry; the bundle verifies
/// offline from the pin, and a revocation reaches the next frontier's bundle.
#[tokio::test]
async fn the_bundle_pages_keep_one_signed_frontier_and_verify_offline() {
    use crate::keys::bundle;
    use crate::keys::ring::HOST_OPERATIONS;

    let api = facade_with("keys-bundle", vec![HOST_OPERATIONS, DATA_ATTEST]);
    let (manifest, items) = pages(&api, None).expect("the bundle");
    let manifest_bytes = URL_SAFE_NO_PAD.decode(&manifest).expect("base64url");
    let verified =
        bundle::verify(&manifest_bytes, &items, &pin(&api), "host").expect("verifies offline");
    assert_eq!(verified.manifest.resource, "host");

    // A rotation and a revocation of the operations ring after the first page: the frontier's
    // pages carry the same bytes.
    let rotated = api
        .rotate_ring(&admin(), HOST_OPERATIONS, rotate("b1", 1))
        .await
        .expect("rotated");
    let revoked_kid = api.ring(DATA_ATTEST).expect("public").keys[0].kid.clone();
    let planned = api
        .plan_key_revoke(
            &admin_toward(DATA_PLANE),
            DATA_ATTEST,
            plan("bp", &revoked_kid, "compromise"),
        )
        .await
        .expect("planned");
    api.run_key_revoke(
        &admin_toward(DATA_PLANE),
        DATA_ATTEST,
        RunKeyRevoke {
            idempotency: permguard_core::idempotency::Idempotency::keyed("br".to_owned()),
            receipt: planned.receipt,
        },
    )
    .await
    .expect("revoked");
    let (again, items_again) = pages(&api, Some(&manifest)).expect("the same frontier");
    assert_eq!(again, manifest);
    assert_eq!(items_again, items);

    // The next frontier carries the successor and the revocation, and verifies.
    let (later, later_items) = pages(&api, None).expect("a later frontier");
    let verified = bundle::verify(
        &URL_SAFE_NO_PAD.decode(&later).expect("base64url"),
        &later_items,
        &pin(&api),
        "host",
    )
    .expect("verifies offline");
    assert!(verified.items.iter().any(|item| matches!(
        item,
        bundle::Item::Revocation { kid, .. } if *kid == revoked_kid
    )));
    assert!(verified.items.iter().any(|item| matches!(
        item,
        bundle::Item::Key { kid, .. } if *kid == rotated.kid
    )));
}

/// WP-3.4 review: a frontier is the manifest the Host signed; a client cannot present one of its
/// own, a cursor needs its frontier, and after the identity rotates a frontier fixed before is no
/// longer rebuilt, while a binding by the superseded identity key vouches for nothing.
#[tokio::test]
async fn a_frontier_is_the_hosts_signed_manifest_and_a_superseded_identity_key_binds_nothing() {
    use crate::keys::bundle;
    use crate::keys::ring::HOST_OPERATIONS;

    let api = facade_with("keys-bundle-frontier", vec![HOST_OPERATIONS, DATA_ATTEST]);
    let (manifest, items) = pages(&api, None).expect("the bundle");
    let query = |frontier: Option<String>, cursor: Option<&str>, resource: &str| KeyBundleQuery {
        resource: resource.to_owned(),
        frontier,
        cursor: cursor.map(str::to_owned),
        limit: Some(2),
    };

    // A manifest changed by one byte, one for another resource, a cursor alone or past the end.
    let mut forged = URL_SAFE_NO_PAD.decode(&manifest).expect("base64url");
    let last = forged.len() - 1;
    forged[last] ^= 1;
    for (what, refused) in [
        (
            "a forged frontier",
            api.key_bundle(
                &admin(),
                &query(Some(URL_SAFE_NO_PAD.encode(&forged)), None, "host"),
            ),
        ),
        (
            "a frontier issued for another resource",
            api.key_bundle(&admin(), &query(Some(manifest.clone()), None, "host/x")),
        ),
        (
            "a cursor without its frontier",
            api.key_bundle(&admin(), &query(None, Some("2"), "host")),
        ),
        (
            "a cursor past the end",
            api.key_bundle(
                &admin(),
                &query(Some(manifest.clone()), Some("999"), "host"),
            ),
        ),
        (
            "a resource out of the grammar",
            api.key_bundle(&admin(), &query(None, None, "zone:x")),
        ),
    ] {
        let refused = refused.expect_err(what);
        assert!(
            matches!(&refused, Refusal::Api(_)) || matches!(&refused, Refusal::Denied(_)),
            "{what}: {refused:?}"
        );
        if !matches!(refused, Refusal::Denied(_)) {
            assert_eq!(code(&refused), codes::common::INVALID_ARGUMENT, "{what}");
        }
    }

    // The identity rotates: the frontier fixed before is no longer rebuilt.
    let identity_epoch = api.keys.identity().expect("open").epoch();
    api.rotate_identity(
        &admin(),
        crate::api::RotateIdentity {
            idempotency: permguard_core::idempotency::Idempotency::keyed("i1".to_owned()),
            expected_epoch: identity_epoch,
        },
    )
    .await
    .expect("the identity rotates");
    let refused = api
        .key_bundle(&admin(), &query(Some(manifest.clone()), None, "host"))
        .expect_err("the identity moved");
    assert_eq!(code(&refused), codes::host::FRONTIER_UNREPRODUCIBLE);

    // The rings are bound again under the new key; the bundle verifies. With only the bindings
    // the superseded key signed, it does not.
    for ring in api.keys.rings() {
        ring.maintain_now().expect("bound again");
    }
    let (fresh, fresh_items) = pages(&api, None).expect("a fresh bundle");
    let fresh_manifest = URL_SAFE_NO_PAD.decode(&fresh).expect("base64url");
    bundle::verify(&fresh_manifest, &fresh_items, &pin(&api), "host").expect("verifies");
    let old_bindings: Vec<&Vec<u8>> = items
        .iter()
        .filter(|bytes| {
            matches!(
                bundle::Item::decode(bytes),
                Ok(bundle::Item::Binding { .. })
            )
        })
        .collect();
    let stale: Vec<Vec<u8>> = fresh_items
        .iter()
        .filter(|bytes| {
            !matches!(
                bundle::Item::decode(bytes),
                Ok(bundle::Item::Binding { .. })
            ) || old_bindings.contains(bytes)
        })
        .cloned()
        .collect();
    let refused = bundle::verify(&fresh_manifest, &stale, &pin(&api), "host")
        .expect_err("only the superseded key's bindings");
    assert!(
        matches!(refused, bundle::BundleError::Unbound(_)),
        "{refused}"
    );
}

#[test]
fn the_bundle_needs_the_operations_ring_and_keys_read_on_the_resource() {
    let api = facade_with("keys-bundle-no-ops", vec![DATA_ATTEST]);
    let refused = api
        .key_bundle(
            &admin(),
            &KeyBundleQuery {
                resource: "host".to_owned(),
                ..KeyBundleQuery::default()
            },
        )
        .expect_err("nothing signs the manifest");
    assert_eq!(code(&refused), codes::common::UNAVAILABLE);

    // The administrator's grants cover `host` and what lies under it; a Plane is another
    // resource, which this principal holds no grant on.
    let api = facade_with(
        "keys-bundle-resource",
        vec![crate::keys::ring::HOST_OPERATIONS],
    );
    let refused = api
        .key_bundle(
            &admin(),
            &KeyBundleQuery {
                resource: "plane/data".to_owned(),
                ..KeyBundleQuery::default()
            },
        )
        .expect_err("no grant on the resource");
    assert!(matches!(refused, Refusal::Denied(_)), "{refused:?}");
}

/// A gate answering what it is told: shut, it names one membership.
struct Gate(std::sync::atomic::AtomicBool);

impl crate::keys::ring::ActivationGate for Gate {
    fn waiting_for(&self, _ring: &str, _epoch: u64) -> Vec<String> {
        if self.0.load(std::sync::atomic::Ordering::SeqCst) {
            Vec::new()
        } else {
            vec!["0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b".to_owned()]
        }
    }
}

/// BUG-0439: where each key of a ring stands is read under `keys.read`, beside the published set,
/// which carries no state: a prepublished key past its window that the gate holds back is named
/// with the memberships it waits for, until it takes over and retires its predecessor.
#[test]
fn each_keys_state_and_a_held_activation_are_read_beside_the_published_set() {
    let mut api = facade_with("keys-states", vec![CONTROL_ATTEST]);
    // A ring whose next key falls due at once, behind a shut gate.
    let host = crate::membership::tests::Host::new("keys-states-ring");
    let ring = Arc::new(
        crate::keys::ring::Ring::open(
            host.volume(),
            CONTROL_ATTEST,
            permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
            crate::keys::ring::Policy {
                publish_ahead: std::time::Duration::ZERO,
                rotate_every: std::time::Duration::from_secs(3600),
                retain: std::time::Duration::from_secs(7200),
            },
            Arc::clone(&api.time),
        )
        .expect("the ring opens"),
    );
    let gate = Arc::new(Gate(std::sync::atomic::AtomicBool::new(false)));
    ring.set_gate(Arc::clone(&gate) as Arc<dyn crate::keys::ring::ActivationGate>);
    ring.maintain_now().expect("the first key");
    api.keys = Arc::new(crate::keys::registry::Registry::new(
        api.keys.identity().cloned(),
        vec![Arc::clone(&ring)],
    ));
    let states = |api: &HostApi| {
        api.ring_key_states(&admin_toward(CONTROL_PLANE), CONTROL_ATTEST)
            .expect("the states")
    };
    let published_kids = |api: &HostApi| {
        api.ring(CONTROL_ATTEST)
            .expect("public")
            .keys
            .into_iter()
            .map(|key| key.kid)
            .collect::<Vec<_>>()
    };
    let shown = |states: &RingKeyStates| {
        states
            .keys
            .iter()
            .map(|key| (key.kid.clone(), key.state.clone()))
            .collect::<Vec<_>>()
    };

    let read = states(&api);
    let first = read.keys[0].kid.clone();
    assert_eq!(published_kids(&api), std::slice::from_ref(&first));
    assert_eq!(read.ring, CONTROL_ATTEST);
    assert_eq!(read.epoch, ring.epoch());
    assert_eq!(shown(&read), [(first.clone(), "active".to_owned())]);
    assert!(read.keys[0].activated_at.is_some() && read.keys[0].due_at.is_none());
    assert_eq!((read.archived, read.held_activation), (0, None));

    ring.rotate(
        &crate::operations::mutation::Applying::for_tests(93),
        ring.epoch(),
    )
    .expect("rotated");
    ring.maintain_now().expect("held by the gate");
    let read = states(&api);
    let next = read
        .keys
        .iter()
        .find(|key| key.kid != first)
        .expect("the successor")
        .clone();
    assert_eq!(
        shown(&read),
        [
            (first.clone(), "active".to_owned()),
            (next.kid.clone(), "prepublished".to_owned())
        ]
    );
    assert_eq!(next.due_at, next.prepublished_at, "due at once");
    let held = read.held_activation.expect("held back");
    assert_eq!(held.epoch, ring.epoch());
    assert_eq!(held.waiting, ["0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"]);
    assert_eq!(Some(held.due_at), next.due_at);
    // And `host status` reports it under `degraded`, naming the ring, the epoch and the
    // membership.
    let degraded = |api: &HostApi| {
        api.status(&admin())
            .expect("the status")
            .degraded
            .into_iter()
            .find(|entry| entry.capability == format!("keys.{CONTROL_ATTEST}.activation"))
    };
    let entry = degraded(&api).expect("the held activation is reported");
    for part in [
        format!("epoch {}", ring.epoch()),
        "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b".to_owned(),
    ] {
        assert!(entry.reason.contains(&part), "{part} in {}", entry.reason);
    }

    // The published set a peer pins is the one it was: its JWKs, its digest, no state.
    let published = api.ring(CONTROL_ATTEST).expect("public");
    let statement = ring.statement().expect("the statement");
    assert_eq!(published.digest, hex(&statement.key_set_digest));
    for key in serde_json::to_value(&published).expect("serializes")["keys"]
        .as_array()
        .expect("keys")
    {
        let mut fields: Vec<&str> = key
            .as_object()
            .expect("a JWK")
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(fields, ["alg", "crv", "kid", "kty", "use", "x", "y"]);
    }

    // `keys.read` decides, as it does for the list.
    assert!(
        api.ring_key_states(&Actor::Anonymous, CONTROL_ATTEST)
            .is_ok()
    );
    assert!(matches!(
        api.ring_key_states(&crate::api::testing::toward_ring(&actor("permguard://localhost/global/local/authority-plane/tenants/administration/service-account/other"), CONTROL_ATTEST), CONTROL_ATTEST),
        Err(Refusal::Denied(_))
    ));
    let unknown = api
        .ring_key_states(&admin_toward(DATA_PLANE), DATA_ATTEST)
        .expect_err("not composed");
    assert_eq!(code(&unknown), codes::host::RING_UNKNOWN);
    let identity = api
        .ring_key_states(&admin(), HOST_IDENTITY)
        .expect("the identity ring");
    assert_eq!(identity.keys.len(), 1);
    assert_eq!(identity.keys[0].state, "active");

    // The gate opens: the key takes over, its predecessor retires, nothing is held back.
    gate.0.store(true, std::sync::atomic::Ordering::SeqCst);
    ring.maintain_now().expect("activated");
    let read = states(&api);
    assert_eq!(
        shown(&read),
        [
            (first, "retired-public".to_owned()),
            (next.kid, "active".to_owned())
        ]
    );
    assert!(read.keys[0].retired_at.is_some());
    assert_eq!(read.held_activation, None);
    assert!(degraded(&api).is_none(), "cleared once it took over");
}

/// SEC-018, Instances (`req1-iam-community.md`; D-292, D-319): each space's key set is acted on
/// with a token for that space or for the Host whose keys they are, and the Host's own routes with
/// the Host's token alone. A token for another space of the same Host is refused before anything
/// is read, so one space's operator never reaches another's keys.
#[test]
fn sec_018_a_token_for_one_space_reaches_no_other_spaces_key_set() {
    let api = facade_with(
        "keys-toward",
        vec![
            CONTROL_ATTEST,
            DATA_ATTEST,
            crate::keys::ring::HOST_OPERATIONS,
        ],
    );
    api.ring_key_states(&admin_toward(DATA_PLANE), DATA_ATTEST)
        .expect("the space's own token");
    api.ring_key_states(&admin(), DATA_ATTEST)
        .expect("the Host's token");
    let forbidden = |refused: Refusal| matches!(&refused, Refusal::Denied(denial) if denial.http_status() == 403);
    assert!(forbidden(
        api.ring_key_states(&admin_toward(CONTROL_PLANE), DATA_ATTEST)
            .expect_err("another space's token")
    ));
    assert!(forbidden(
        api.ring_key_states(
            &admin_toward(DATA_PLANE),
            crate::keys::ring::HOST_OPERATIONS
        )
        .expect_err("a space's token on the Host's own set")
    ));
    assert!(forbidden(
        api.rings(&admin_toward(DATA_PLANE))
            .expect_err("a space's token on the Host's list")
    ));
    api.rings(&admin())
        .expect("the Host's token lists every set");
}
