// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use permguard_core::KeyManager as _;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::security::{MutationRegistry, SecuritySeq, Taken};
use permguard_objects::crypto::suite::Suite;

use super::{Mutation, REVOKED, State, TRUSTED, apply, register, take};
use crate::authz::held::files::FileHeld;
use crate::keys::record::State as KeyState;
use crate::keys::ring::{Policy, Ring, RingError};
use crate::operations::journal::Initiator;
use crate::operations::mutation::{Applied, Begin, Mutations};
use permguard_host_core::rings::HOST_OPERATIONS;
use permguard_host_core::storage::volume::Volume;

const IDENTITY: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// The facts a record of `mutation` carries but its place, as `restore reconcile` hands them to a
/// decoder (`restore::reconcile::replay_bytes`).
fn replayed(mutation: &Mutation) -> Vec<u8> {
    let host = permguard_host_core::ids::PlaneId::HOST.to_string();
    let (_, facts) = mutation.event(
        permguard_core::Subject::System("test"),
        &host,
        SecuritySeq::FIRST,
    );
    let mut object = serde_json::Map::new();
    for (name, fact) in facts {
        if ["plane_id", "security_epoch", "security_number"].contains(&name) {
            continue;
        }
        let value = match fact {
            permguard_core::audit::Fact::Text(text) => serde_json::Value::from(text),
            permguard_core::audit::Fact::Uint(number) => serde_json::Value::from(number),
            permguard_core::audit::Fact::Bool(flag) => serde_json::Value::from(flag),
        };
        object.insert(name.to_owned(), value);
    }
    serde_json::Value::Object(object).to_string().into_bytes()
}

/// SEC-011 and SEC-027 (`req1-iam-community.md` Restore and clone, Who the server is, Keys): a
/// key revoked and an Authority Plane's Host identity trusted after the snapshot are recorded
/// whole, decode by their registered types, and replay into the Host restored from before them:
/// the key revoked again in its ring, the fingerprint trusted again with its issuer. Replayed
/// again, nothing changes; a key the restored ring never held is named, never invented.
#[test]
fn sec_011_sec_027_a_key_revoked_and_a_fingerprint_trusted_after_the_snapshot_replay() {
    let root = std::env::temp_dir().join(format!(
        "permguard-host-replay-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let time = Arc::new(crate::time::TimeGuard::system(Duration::from_secs(30)));
    let ring = Arc::new(
        Ring::open(
            &volume,
            HOST_OPERATIONS,
            Suite::Ed25519Sha256V1,
            Policy {
                publish_ahead: Duration::from_secs(600),
                rotate_every: Duration::from_secs(3_600),
                retain: Duration::from_secs(7_200),
            },
            Arc::clone(&time),
        )
        .expect("opens"),
    );
    ring.maintain().expect("a first key");
    // The restored Host: the key the snapshot held is not revoked there.
    let kid = ring
        .view()
        .expect("a view")
        .keys
        .into_iter()
        .find(|key| key.state == KeyState::Active)
        .expect("an active key")
        .kid;
    assert!(ring.check_revocable(&kid).is_ok());

    let mut registry = MutationRegistry::default();
    register(&mut registry).expect("registered");
    let revoked = Mutation::Revoked {
        ring: HOST_OPERATIONS.to_owned(),
        kid: kid.clone(),
        reason: "key-compromise".to_owned(),
        compromised_at: Some(1_800_000_000),
    };
    let trusted = Mutation::Trusted {
        identity: IDENTITY.to_owned(),
        issuer: "permguard://cluster.local/global/local-region/platform/authority-plane".to_owned(),
    };
    let unknown = Mutation::Revoked {
        ring: HOST_OPERATIONS.to_owned(),
        kid: format!("{HOST_OPERATIONS}:{}", "A".repeat(43)),
        reason: "key-compromise".to_owned(),
        compromised_at: None,
    };
    let decoded: Vec<Mutation> = [
        (REVOKED, &revoked),
        (TRUSTED, &trusted),
        (REVOKED, &unknown),
    ]
    .into_iter()
    .map(|(action, mutation)| {
        registry
            .decode(action, 1, &replayed(mutation))
            .expect("a registered type decodes it")
    })
    .collect();
    assert_eq!(decoded, [revoked, trusted, unknown.clone()]);

    let state = State {
        held: Arc::new(FileHeld::open(&volume).expect("the held store")),
        rings: vec![Arc::clone(&ring)],
        remove_space: Arc::new(|_, _| Ok(false)),
    };
    let engine =
        Mutations::open_offline(&volume, crate::audit::REGISTRY, "test").expect("a journal");
    for round in 0..2 {
        let notes = engine
            .run(
                Begin {
                    domain: crate::restore::DOMAIN,
                    operation: crate::restore::RECONCILE,
                    action: crate::restore::AUDIT_RECONCILED,
                    initiator: Initiator::System("test".to_owned()),
                    request: None,
                    target: Some(format!("replay:{round}")),
                },
                |applying| {
                    let mut notes = Vec::new();
                    for mutation in &decoded {
                        notes.extend(
                            apply(&state, applying, mutation)
                                .map_err(crate::operations::mutation::Failure::Refused)?,
                        );
                    }
                    Ok(Applied {
                        revision: 0,
                        target: None,
                        value: notes,
                    })
                },
            )
            .expect("replayed");
        let notes = match notes {
            crate::operations::mutation::Outcome::Applied(notes) => notes,
            other => panic!("{other:?}"),
        };
        assert!(
            matches!(ring.check_revocable(&kid), Err(RingError::Revoked(_))),
            "round {round}: the key is revoked again"
        );
        assert_eq!(
            state
                .held
                .keys()
                .expect("read")
                .map(|kept| kept.identity)
                .as_deref(),
            Some(IDENTITY),
            "round {round}: the fingerprint is trusted again"
        );
        assert_eq!(notes.len(), 1, "round {round}: the unknown key is named");
        let Mutation::Revoked { kid: never, .. } = &unknown else {
            unreachable!()
        };
        assert!(notes[0].contains(never.as_str()));
    }

    // Past the last number proved a key is revoked, and nothing else is applied (SEC-010): no
    // fingerprint is trusted, and no space removed.
    ring.maintain().expect("another key");
    let another = ring.view().expect("a view").keys.into_iter();
    let another = another
        .filter(|key| ring.check_revocable(&key.kid).is_ok())
        .map(|key| key.kid)
        .next()
        .expect("a key not revoked");
    let past = [
        Mutation::Revoked {
            ring: HOST_OPERATIONS.to_owned(),
            kid: another.clone(),
            reason: "key-compromise".to_owned(),
            compromised_at: None,
        },
        Mutation::Trusted {
            identity: IDENTITY.replace("sha256:0123", "sha256:3210"),
            issuer: "permguard://cluster.local/global/local-region/platform/authority-plane"
                .to_owned(),
        },
        Mutation::SpaceRemoved {
            plane_id: "0198f2aa-0000-7000-8000-000000000002".to_owned(),
            identifier: "permguard://cluster.local/global/local-region/platform/data-plane/test"
                .to_owned(),
            published: Some(r#"{"authority.tokens":7}"#.to_owned()),
        },
    ];
    let state = State {
        remove_space: Arc::new(|_, _| panic!("a space removed")),
        ..state
    };
    let mut taken = Vec::new();
    engine
        .run(
            Begin {
                domain: crate::restore::DOMAIN,
                operation: crate::restore::RECONCILE,
                action: crate::restore::AUDIT_RECONCILED,
                initiator: Initiator::System("test".to_owned()),
                request: None,
                target: Some("take".to_owned()),
            },
            |applying| {
                for mutation in &past {
                    let became = take(&state, applying, mutation);
                    taken.push(became.map_err(crate::operations::mutation::Failure::Refused)?);
                }
                Ok(Applied {
                    revision: 0,
                    target: None,
                    value: (),
                })
            },
        )
        .expect("taken");
    assert_eq!(
        taken,
        [Taken::Applied(None), Taken::Left(None), Taken::Left(None)]
    );
    assert!(matches!(
        ring.check_revocable(&another),
        Err(RingError::Revoked(_))
    ));
    let trusted = state.held.keys().expect("read").map(|kept| kept.identity);
    assert_eq!(trusted.as_deref(), Some(IDENTITY), "the one held before");

    // A record the Host never writes is a gap.
    assert!(
        registry
            .decode(TRUSTED, 1, br#"{"identity":"sha256:nothex","issuer":"x"}"#)
            .is_err()
    );
    assert!(
        registry
            .decode(
                REVOKED,
                1,
                br#"{"ring":"host.operations","kid":"control.attest:x","reason":"r"}"#
            )
            .is_err()
    );
    assert!(registry.decode(TRUSTED, 2, &replayed(&decoded[1])).is_err());
}

/// D-884, SEC-027 (Restore and clone: a space removed by `host spaces remove` is a registered
/// security mutation): its record decodes back to the removal, and a replay removes the space
/// again from a restored volume, its registry entry and its directory, then notes it once the
/// Host holds it no longer; a record naming no space, or the Host's own, is a gap.
#[test]
fn sec_027_a_space_removed_after_the_snapshot_is_removed_again_by_the_replay() {
    use crate::spaces::{SpaceStore as _, VolumeSpaces};
    use permguard_host_core::ids::PlaneId;

    let root = std::env::temp_dir().join(format!(
        "permguard-host-replay-space-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let (kept, _) = crate::spaces::testing::registered(
        &root,
        "permguard://cluster.local/global/local-region/platform/control-plane/test",
    )
    .expect("registered");
    let (removed, data) = crate::spaces::testing::registered(
        &root,
        "permguard://cluster.local/global/local-region/platform/data-plane/test",
    )
    .expect("registered");
    std::fs::write(data.join("held"), b"bytes").expect("written");

    let mut registry = MutationRegistry::default();
    register(&mut registry).expect("registered");
    let mutation = Mutation::SpaceRemoved {
        plane_id: removed.plane_id().to_string(),
        identifier: removed.identifier().to_string(),
        published: Some(r#"{"authority.tokens":7}"#.to_owned()),
    };
    let decoded = registry
        .decode(super::SPACE_REMOVED, 1, &replayed(&mutation))
        .expect("a registered type decodes it");
    assert_eq!(decoded, mutation);
    for gap in [
        format!(
            r#"{{"removed":"{}","identifier":"{}"}}"#,
            PlaneId::HOST,
            removed.identifier()
        ),
        format!(
            r#"{{"removed":"not-a-uuid","identifier":"{}"}}"#,
            removed.identifier()
        ),
        format!(
            r#"{{"removed":"{}","identifier":"{}","published":"{{\\"authority.tokens\\":0}}"}}"#,
            removed.plane_id(),
            removed.identifier()
        ),
    ] {
        assert!(
            registry
                .decode(super::SPACE_REMOVED, 1, gap.as_bytes())
                .is_err(),
            "{gap}"
        );
    }

    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let state = State {
        held: Arc::new(FileHeld::open(&volume).expect("the held store")),
        rings: Vec::new(),
        remove_space: Arc::new({
            let root = root.clone();
            move |plane_id, published| {
                crate::spaces::remove_on_volume(
                    &root,
                    &crate::spaces::rules::PlaneRules::default(),
                    plane_id,
                    published,
                )
            }
        }),
    };
    let engine =
        Mutations::open_offline(&volume, crate::audit::REGISTRY, "test").expect("a journal");
    for round in 0..2 {
        let notes = engine
            .run(
                Begin {
                    domain: crate::restore::DOMAIN,
                    operation: crate::restore::RECONCILE,
                    action: crate::restore::AUDIT_RECONCILED,
                    initiator: Initiator::System("test".to_owned()),
                    request: None,
                    target: Some(format!("replay-space:{round}")),
                },
                |applying| {
                    Ok(Applied {
                        revision: 0,
                        target: None,
                        value: apply(&state, applying, &decoded)
                            .map_err(crate::operations::mutation::Failure::Refused)?,
                    })
                },
            )
            .expect("replayed");
        let note = match notes {
            crate::operations::mutation::Outcome::Applied(note) => note,
            other => panic!("{other:?}"),
        };
        assert_eq!(note.is_some(), round == 1, "round {round}: {note:?}");
        let spaces = VolumeSpaces::new(&volume)
            .load()
            .expect("read")
            .expect("a registry");
        assert!(spaces.get(removed.plane_id()).is_none(), "round {round}");
        assert!(spaces.get(kept.plane_id()).is_some(), "round {round}");
        assert!(!data.exists(), "round {round}: its directory is gone");
        // What it had published is held, whether the restored Host had the space or not.
        assert_eq!(spaces.floors().of("authority.tokens"), 7, "round {round}");
    }
}
