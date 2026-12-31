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
    for (bytes, why) in [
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
