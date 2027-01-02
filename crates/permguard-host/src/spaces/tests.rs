// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

use permguard_core::identifier::Uuid;

use super::*;

const CONTROL: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
const PAYMENTS: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/payments";
const DATA: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";

fn id(text: &str) -> PermguardId {
    PermguardId::parse(text).expect("an identifier")
}

fn minted() -> impl FnMut() -> Option<PlaneId> {
    let mut next = 0u8;
    move || {
        next += 1;
        Some(PlaneId::from_bytes([next; 16]))
    }
}

/// A store in memory, as a shared Host's instance sees its registry.
struct Held {
    spaces: std::sync::Mutex<Option<Spaces>>,
    lease: Lease,
}

impl SpaceStore for Held {
    fn load(&self) -> Result<Option<Spaces>, String> {
        Ok(self.spaces.lock().expect("lock").clone())
    }

    fn store(&self, spaces: &Spaces) -> Result<(), String> {
        *self.spaces.lock().expect("lock") = Some(spaces.clone());
        Ok(())
    }

    fn lease(&self) -> Lease {
        self.lease
    }
}

fn volume(name: &str) -> (std::path::PathBuf, Volume) {
    let root = std::env::temp_dir().join(format!(
        "permguard-host-spaces-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let volume = Volume::claim(
        &root,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("claimed");
    (root, volume)
}

#[test]
fn a_first_start_gives_each_plane_a_space_kept_on_the_volume_for_the_next() {
    let (root, volume) = volume("first");
    let store = VolumeSpaces::new(&volume);
    let first = open(&store, &[id(CONTROL), id(DATA)], 1_797_096_425_000).expect("opened");
    assert_eq!(first.added.len(), 2);
    assert!(
        root.join("host").join(FILE).is_file(),
        "the registry is host/spaces.cbor"
    );
    for space in first.spaces.iter() {
        assert!(
            Uuid::from_bytes(*space.plane_id().as_bytes()).is_v7(),
            "a plane id is a UUIDv7"
        );
    }

    let again = open(&store, &[id(DATA), id(CONTROL)], 1_797_096_485_000).expect("opened");
    assert!(again.added.is_empty(), "nothing new: nothing written");
    assert_eq!(again.spaces, first.spaces, "every space keeps its plane id");
    assert_eq!(
        again.spaces.of(&id(DATA)).map(Space::kind),
        Some(Kind::DataPlane)
    );
    drop(volume);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn sec_018_an_instance_without_the_lease_never_adds_a_space() {
    let held = Spaces::default()
        .reconcile(&[id(CONTROL)], Lease::Held, minted())
        .expect("the lease holder adds")
        .spaces;
    let shared = Held {
        spaces: std::sync::Mutex::new(Some(held.clone())),
        lease: Lease::NotHeld,
    };

    let same = open(&shared, &[id(CONTROL)], 1).expect("the same spaces start without the lease");
    assert_eq!(same.spaces, held);

    let refused = open(&shared, &[id(CONTROL), id(DATA)], 1).expect_err("a space added");
    assert!(
        matches!(&refused, OpenError::Mismatch(Mismatch::AddedWithoutLease(added)) if added == DATA),
        "{refused}"
    );
    assert!(
        refused.to_string().starts_with("spaces_mismatch: "),
        "{refused}"
    );
    assert_eq!(
        shared.load().expect("read"),
        Some(held),
        "a refused start writes nothing"
    );
}

#[test]
fn sec_018_the_lease_holder_adds_a_space_and_every_instance_reads_the_same_record() {
    let shared = Held {
        spaces: std::sync::Mutex::new(None),
        lease: Lease::Held,
    };
    let first = open(&shared, &[id(CONTROL)], 1).expect("opened");
    let added = open(&shared, &[id(CONTROL), id(PAYMENTS)], 2).expect("only added");
    assert_eq!(added.added.len(), 1);
    assert_eq!(
        added.spaces.of(&id(CONTROL)),
        first.spaces.of(&id(CONTROL)),
        "a space already held keeps its plane id"
    );

    let other = Held {
        spaces: std::sync::Mutex::new(shared.load().expect("read")),
        lease: Lease::NotHeld,
    };
    let read = open(&other, &[id(PAYMENTS), id(CONTROL)], 3).expect("the same spaces");
    assert_eq!(
        read.spaces, added.spaces,
        "one state per Plane on every instance"
    );
}

#[test]
fn a_space_removed_or_renamed_is_refused_even_under_the_lease() {
    let held = Spaces::default()
        .reconcile(&[id(CONTROL), id(DATA)], Lease::Held, minted())
        .expect("added")
        .spaces;

    let removed = held
        .reconcile(&[id(CONTROL)], Lease::Held, minted())
        .expect_err("removed");
    assert!(
        matches!(&removed, Mismatch::Removed(spaces) if spaces.len() == 1 && spaces[0].starts_with(DATA)),
        "{removed}"
    );

    // A new identifier for the same Plane is a new space, so the old one is removed.
    let renamed = held
        .reconcile(
            &[
                id(CONTROL),
                id("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02"),
            ],
            Lease::Held,
            minted(),
        )
        .expect_err("renamed");
    assert!(matches!(renamed, Mismatch::Removed(_)), "{renamed}");
}

#[test]
fn one_identifier_is_one_space_and_a_space_runs_a_plane() {
    let twice = Spaces::default()
        .reconcile(&[id(CONTROL), id(CONTROL)], Lease::Held, minted())
        .expect_err("twice");
    assert_eq!(twice, Mismatch::Twice(CONTROL.to_owned()));

    for text in [
        "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders",
        "permguard://acme.com/global/eu-west-1/platform/tenant-plane",
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario",
    ] {
        let refused = Spaces::default()
            .reconcile(&[id(text)], Lease::Held, minted())
            .expect_err("no Plane");
        assert_eq!(refused, Mismatch::NotAPlane(text.to_owned()));
    }
    assert!(Space::new(PlaneId::from_bytes([1; 16]), id(PAYMENTS)).is_some());
}

#[test]
fn the_registry_reads_back_only_the_form_it_writes() {
    let spaces = Spaces::default()
        .reconcile(&[id(CONTROL), id(DATA)], Lease::Held, minted())
        .expect("added")
        .spaces;
    let bytes = spaces.encode().expect("encoded");
    assert_eq!(Spaces::decode(&bytes).expect("decoded"), spaces);
    assert_eq!(spaces.encode().expect("encoded"), bytes, "deterministic");

    let entry = |plane: u8, kind: &str, identifier: &str| {
        Value::Map(vec![
            (Value::Int(1), Value::Bytes(vec![plane; 16])),
            (Value::Int(2), Value::Text(kind.to_owned())),
            (Value::Int(3), Value::Text(identifier.to_owned())),
        ])
    };
    let registry = |version: i64, entries: Vec<Value>| {
        permguard_objects::cbor::encode(&Value::Map(vec![
            (Value::Int(1), Value::Int(version)),
            (Value::Int(2), Value::Array(entries)),
        ]))
        .expect("encoded")
    };
    // A registry of 0.4.4 is one of no number published, and is written as 0.4.4 wrote it.
    let of_v0_4_4 = registry(1, vec![entry(1, "control-plane", CONTROL)]);
    let read = Spaces::decode(&of_v0_4_4).expect("read");
    assert!(read.floors().is_empty());
    assert_eq!(read.encode().expect("encoded"), of_v0_4_4);

    let mut floors = Floors::default();
    floors.raise("authority.tokens", 5);
    floors.raise("authority.trust", 1);
    let above = spaces.clone().above(&floors);
    let bytes = above.encode().expect("encoded");
    assert_eq!(Spaces::decode(&bytes).expect("decoded"), above);
    let numbered = |numbers: &[(&str, i64)]| {
        let numbers = numbers
            .iter()
            .map(|(name, highest)| {
                Value::Map(vec![
                    (Value::Int(1), Value::Text((*name).to_owned())),
                    (Value::Int(2), Value::Int(*highest)),
                ])
            })
            .collect();
        permguard_objects::cbor::encode(&Value::Map(vec![
            (Value::Int(1), Value::Int(1)),
            (Value::Int(2), Value::Array(Vec::new())),
            (Value::Int(3), Value::Array(numbers)),
        ]))
        .expect("encoded")
    };
    for (bytes, why) in [
        (numbered(&[]), "an empty list"),
        (numbered(&[("authority.tokens", 0)]), "which no space does"),
        (numbered(&[("", 1)]), "which no space does"),
        (
            numbered(&[("authority.trust", 1), ("authority.tokens", 5)]),
            "out of its order",
        ),
        (
            numbered(&[("authority.tokens", 5), ("authority.tokens", 5)]),
            "out of its order",
        ),
        (
            registry(1, vec![entry(1, "data-plane", CONTROL)]),
            "is recorded as",
        ),
        (
            registry(
                1,
                vec![
                    entry(1, "control-plane", CONTROL),
                    entry(1, "data-plane", DATA),
                ],
            ),
            "twice",
        ),
        (
            registry(
                1,
                vec![
                    entry(1, "control-plane", CONTROL),
                    entry(2, "control-plane", CONTROL),
                ],
            ),
            "twice",
        ),
        (registry(2, Vec::new()), "of version 2"),
    ] {
        let refused = Spaces::decode(&bytes).expect_err(why);
        assert!(refused.contains(why), "{refused}");
    }
}

#[test]
fn a_space_names_its_directory_by_its_plane_id_alone() {
    let space = Space::new(PlaneId::from_bytes([0x01; 16]), id(DATA)).expect("a Plane");
    assert_eq!(
        space.directory(),
        "spaces/01010101-0101-0101-0101-010101010101"
    );
}

const AUTHORITY: &str = "permguard://acme.com/global/eu-west-1/platform/authority-plane";

/// The epoch the `set` ring of `space` is at on `volume` once it was maintained at each of `times`,
/// opened again for each: its first key at the first, a successor every ten seconds.
fn published(
    volume: &Volume,
    space: PlaneId,
    set: &str,
    times: impl IntoIterator<Item = u64>,
) -> u64 {
    let mut epoch = 0;
    for at in times {
        let ring = crate::keys::ring::Ring::open(
            volume,
            permguard_host_core::rings::in_space(space, set),
            permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
            crate::keys::ring::Policy {
                publish_ahead: std::time::Duration::from_secs(1),
                rotate_every: std::time::Duration::from_secs(10),
                retain: std::time::Duration::from_secs(1_000_000),
            },
            std::sync::Arc::new(crate::time::TimeGuard::fixed(at)),
        )
        .expect("the ring opens");
        ring.maintain_now().expect("maintained");
        epoch = ring.epoch();
    }
    epoch
}

/// Removes the space `plane_id` of `volume`, as `permguard host spaces remove` does.
fn removed(volume: &Volume, plane_id: PlaneId) {
    let engine = crate::operations::mutation::Mutations::open_offline(
        volume,
        crate::audit::REGISTRY,
        "test",
    )
    .expect("a journal");
    let state = VolumeState {
        root: volume.root(),
        planes: &rules::PlaneRules::default(),
    };
    remove(
        &engine,
        &VolumeSpaces::new(volume),
        plane_id,
        "test",
        &state,
    )
    .expect("removed");
}

/// The registry keeps of each name the greater number: another removal never lowers one, and a start
/// that adds a space carries them.
#[test]
fn the_highest_number_published_under_a_name_is_kept() {
    let mut first = Floors::default();
    first.raise("authority.tokens", 5);
    first.raise("authority.trust", 0);
    assert_eq!(first.iter().collect::<Vec<_>>(), [("authority.tokens", 5)]);
    let mut second = Floors::default();
    second.raise("authority.tokens", 3);
    second.raise("identity-sources", 9);

    let held = Spaces::default().above(&first).above(&second);
    let kept = held
        .reconcile(&[id(CONTROL)], Lease::Held, minted())
        .expect("added")
        .spaces;
    assert_eq!(
        kept.floors().iter().collect::<Vec<_>>(),
        [("authority.tokens", 5), ("identity-sources", 9)]
    );
    let text = kept.floors().to_json().expect("written");
    assert_eq!(text, r#"{"authority.tokens":5,"identity-sources":9}"#);
    assert_eq!(&Floors::from_json(&text).expect("read"), kept.floors());
    for refused in [
        r#"{"authority.tokens":0}"#,
        r#"{"":1}"#,
        "[]",
        r#"{"a":-1}"#,
    ] {
        Floors::from_json(refused).expect_err(refused);
    }
}

/// A space whose keys do not read is not removed: a space added after it would publish below what it
/// published, whatever that was. Nothing is changed, and the next mutation is taken.
#[test]
fn a_space_whose_keys_do_not_read_is_not_removed() {
    let (root, volume) = volume("unread");
    let store = VolumeSpaces::new(&volume);
    let space = open(&store, &[id(AUTHORITY)], 1_797_096_425_000)
        .expect("opened")
        .added[0]
        .clone();
    published(
        &volume,
        space.plane_id(),
        permguard_host_core::rings::AUTHORITY_TOKENS,
        [100],
    );
    let journal = root
        .join(space.directory())
        .join("keys/tokens/journal.cborseq");
    let whole = std::fs::read(&journal).expect("read");
    let mut damaged = whole.clone();
    damaged[whole.len() / 2] ^= 0xff;
    std::fs::write(&journal, damaged).expect("written");

    let engine = crate::operations::mutation::Mutations::open_offline(
        &volume,
        crate::audit::REGISTRY,
        "test",
    )
    .expect("a journal");
    let state = VolumeState {
        root: volume.root(),
        planes: &rules::PlaneRules::default(),
    };
    let refused = remove(&engine, &store, space.plane_id(), "test", &state);
    assert!(
        matches!(
            &refused,
            Err(crate::operations::mutation::MutationError::Refused(why))
                if why.contains("does not read")
        ),
        "{refused:?}"
    );
    assert!(journal.exists());
    assert_eq!(
        store
            .load()
            .expect("read")
            .expect("held")
            .get(space.plane_id()),
        Some(&space)
    );
    assert!(engine.open_intents().is_empty());

    std::fs::write(&journal, whole).expect("repaired");
    remove(&engine, &store, space.plane_id(), "test", &state).expect("removed");
    drop((engine, volume));
    let _ = std::fs::remove_dir_all(root);
}

/// D-039: what every Host holds of a key set names the Host and no space, so a space added after
/// one was removed publishes above the highest epoch that one published, or every Host would refuse
/// its sets: in each of the two rings of an Authority Plane, after two removals in a row, and when
/// the space between them published nothing.
#[test]
fn a_space_added_after_a_removal_publishes_above_the_one_removed() {
    use permguard_host_core::rings::{AUTHORITY_TOKENS, AUTHORITY_TRUST, CONTROL_ATTEST};

    let (root, volume) = volume("above");
    let store = VolumeSpaces::new(&volume);
    let added = || {
        let opened = open(&store, &[id(AUTHORITY)], 1_797_096_425_000).expect("opened");
        opened.spaces.of(&id(AUTHORITY)).expect("held").plane_id()
    };

    let first = added();
    let rotated: Vec<u64> = (0..5).map(|turn| 100 + turn * 11).collect();
    let tokens = published(&volume, first, AUTHORITY_TOKENS, rotated);
    assert_eq!(tokens, 3, "rotated twice");
    let trust = published(&volume, first, AUTHORITY_TRUST, [100]);
    removed(&volume, first);

    let second = added();
    assert_eq!(
        published(&volume, second, AUTHORITY_TOKENS, [300]),
        tokens + 1
    );
    assert_eq!(
        published(&volume, second, AUTHORITY_TRUST, [300]),
        trust + 1
    );
    assert_eq!(
        published(&volume, second, AUTHORITY_TOKENS, [300, 311]),
        tokens + 2,
        "counted on from its own first key"
    );
    assert_eq!(published(&volume, second, CONTROL_ATTEST, [300]), 1);
    removed(&volume, second);

    let silent = added();
    removed(&volume, silent);
    let last = added();
    assert_eq!(
        published(&volume, last, AUTHORITY_TOKENS, [400]),
        tokens + 3
    );
    assert_eq!(published(&volume, last, AUTHORITY_TRUST, [400]), trust + 2);
    drop(volume);
    let _ = std::fs::remove_dir_all(root);
}

/// The one document the test's Plane publishes, `data/note`: its number, as text.
const NOTE: rules::Document = rules::Document {
    name: "note",
    last: |data| match std::fs::read_to_string(data.join("note")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.to_string()),
        Ok(number) => number.parse().map_err(|_| "it is no number".to_owned()),
    },
};

/// D-039: the number of each document the Plane of a space publishes is kept as the epochs of its
/// key sets are, and a document that does not read keeps the space from being removed.
#[test]
fn what_a_removed_space_published_is_kept_by_its_document() {
    let (root, volume) = volume("document");
    let store = VolumeSpaces::new(&volume);
    let planes = rules::PlaneRules::default().with(
        Kind::AuthorityPlane,
        rules::StorageRules {
            documents: &[NOTE],
            ..rules::StorageRules::default()
        },
    );
    let engine = crate::operations::mutation::Mutations::open_offline(
        &volume,
        crate::audit::REGISTRY,
        "test",
    )
    .expect("a journal");
    let removed = |written: Option<&str>| {
        let space = open(&store, &[id(AUTHORITY)], 1_797_096_425_000)
            .expect("opened")
            .spaces
            .of(&id(AUTHORITY))
            .expect("its space")
            .clone();
        if let Some(written) = written {
            let data = state_dir(volume.root(), &space).expect("its data");
            std::fs::write(data.path().join("note"), written).expect("written");
        }
        let state = VolumeState {
            root: volume.root(),
            planes: &planes,
        };
        remove(&engine, &store, space.plane_id(), "test", &state).map(|_| ())
    };
    let kept = || {
        store
            .load()
            .expect("read")
            .expect("a registry")
            .floors()
            .of("note")
    };

    removed(None).expect("removed");
    assert_eq!(kept(), 0, "nothing was published");
    removed(Some("7")).expect("removed");
    assert_eq!(kept(), 7);
    removed(Some("3")).expect("removed");
    assert_eq!(kept(), 7, "the highest stays");

    let refused = removed(Some("seven"));
    assert!(
        matches!(
            &refused,
            Err(crate::operations::mutation::MutationError::Refused(why))
                if why.contains("its `note`") && why.contains("it is no number")
        ),
        "{refused:?}"
    );
    assert!(
        store
            .load()
            .expect("read")
            .expect("a registry")
            .of(&id(AUTHORITY))
            .is_some(),
        "the space stays"
    );
    drop(volume);
    std::fs::remove_dir_all(root).expect("removed");
}
