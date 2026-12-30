// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The conformance suites of [`WitnessStore`] and [`SpaceSecrets`]: what every backend of each
//! contract does the same way (`1-architecture/8` Store contracts).
//!
//! Each `run` takes how a backend makes one empty store and runs every case on a store of its
//! own. A case panics with what it expected, as a test does. A backend proves what only it can,
//! that what it keeps survives its own restart and how it keeps a key from other readers, in its
//! own tests.
//!
//! | Suite     | Case                               | Rule of the contract                              |
//! | --------- | ---------------------------------- | ------------------------------------------------- |
//! | witnesses | `the_first_witness_stays`          | a later witness under a name is answered the first |
//! | witnesses | `names_are_apart`                  | a name of several parts is not one of its parts   |
//! | witnesses | `witnesses_together_keep_one`      | every caller is answered the one that was kept    |
//! | secrets   | `no_key_was_delivered`             | none is held, none is listed                      |
//! | secrets   | `the_first_key_stays`              | a later key under a tuple is answered the first   |
//! | secrets   | `keys_are_listed_by_their_version` | by authority, purpose and version                 |
//! | secrets   | `keys_together_keep_one`           | every caller is answered the one that was kept    |
//! | secrets   | `the_first_root_stays`             | a later root of a tenant is answered the first    |
//! | secrets   | `roots_together_keep_one`          | every caller is answered the one that was kept    |
//! | secrets   | `tenants_are_apart`                | a tenant's secrets are its own, removed alone     |

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::{Arc, Barrier, Mutex};

use permguard_core::identifier::{HostId, Tenant, Uuid, ZoneId};
use permguard_objects::crypto::kdf::KEY_LEN;

use zeroize::Zeroizing;

use super::{
    Coordinator, KeyVersion, Root, SecretsError, SpaceSecrets, WitnessStore, ZonePurpose, ZoneTuple,
};

fn name(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

/// Runs every case of the witnesses, each on a store `make` has just made empty.
pub fn run_witnesses<S: WitnessStore + ?Sized>(make: &dyn Fn() -> Arc<S>) {
    the_first_witness_stays(&*make());
    names_are_apart(&*make());
    witnesses_together_keep_one(&*make());
}

fn the_first_witness_stays<S: WitnessStore + ?Sized>(store: &S) {
    let at = name(&["audit-pseudonym", "v1"]);
    assert_eq!(store.first(&at, &[1; 32]).expect("kept"), vec![1; 32]);
    assert_eq!(
        store.first(&at, &[1; 32]).expect("the same again"),
        vec![1; 32]
    );
    assert_eq!(
        store.first(&at, &[2; 32]).expect("answered"),
        vec![1; 32],
        "another witness is answered the first, which stays"
    );
    assert_eq!(store.first(&at, &[1; 32]).expect("still"), vec![1; 32]);
}

fn names_are_apart<S: WitnessStore + ?Sized>(store: &S) {
    let first = name(&["by-role", "coordinator", "v1"]);
    let next = name(&["by-role", "coordinator", "v2"]);
    let other = name(&["coordinator", "v1"]);
    assert_eq!(store.first(&first, &[1; 32]).expect("kept"), vec![1; 32]);
    assert_eq!(store.first(&next, &[2; 32]).expect("kept"), vec![2; 32]);
    assert_eq!(store.first(&other, &[3; 32]).expect("kept"), vec![3; 32]);
    assert_eq!(store.first(&first, &[9; 32]).expect("held"), vec![1; 32]);
}

fn witnesses_together_keep_one<S: WitnessStore + ?Sized>(store: &S) {
    const THREADS: u8 = 8;
    const ROUNDS: usize = 6;
    for round in 0..ROUNDS {
        let at = name(&["together", &format!("v{}", round + 1)]);
        let answered = Mutex::new(BTreeSet::new());
        let together = Barrier::new(usize::from(THREADS));
        std::thread::scope(|scope| {
            for thread in 1..=THREADS {
                let (at, answered, together) = (&at, &answered, &together);
                scope.spawn(move || {
                    together.wait();
                    let held = store.first(at, &[thread; 32]).expect("answered");
                    answered.lock().expect("lock").insert(held);
                });
            }
        });
        let answered = answered.into_inner().expect("lock");
        assert_eq!(answered.len(), 1, "every caller is answered one witness");
        let kept = answered.into_iter().next().expect("one");
        assert_eq!(store.first(&at, &[0; 32]).expect("held"), kept);
    }
}

const AUTHORITY: HostId = HostId::from_bytes([0xa1; 16]);
const ZONE: ZoneId = ZoneId::from_bytes([0xb2; 16]);

fn version(n: u64) -> KeyVersion {
    KeyVersion::new(n).expect("a version")
}

fn tuple(scope: u8, n: u64) -> ZoneTuple {
    ZoneTuple {
        tenant: Tenant::Platform,
        authority: AUTHORITY,
        zone: ZONE,
        purpose: ZonePurpose::DecisionCommitment,
        scope: Uuid::from_bytes([scope; 16]),
        version: version(n),
    }
}

/// Runs every case of a space's secrets, each on a store `make` has just made empty.
pub fn run_space_secrets<S: SpaceSecrets + ?Sized>(make: &dyn Fn() -> Arc<S>) {
    no_key_was_delivered(&*make());
    the_first_key_stays(&*make());
    keys_are_listed_by_their_version(&*make());
    keys_together_keep_one(&*make());
    the_first_root_stays(&*make());
    roots_together_keep_one(&*make());
    a_move_drops_every_tenant(&*make());
    tenants_are_apart(&*make());
}

/// Moving a Data Plane to another cluster, step 5: every tenant's roots and keys removed, the
/// space's whole, and nothing left the second time.
fn a_move_drops_every_tenant<S: SpaceSecrets + ?Sized>(store: &S) {
    let other = Tenant::parse("2000000000000099").expect("a tenant");
    store
        .keep_root(Tenant::Platform, version(1), &[1; KEY_LEN])
        .expect("kept");
    let theirs = ZoneTuple {
        tenant: other,
        ..tuple(1, 1)
    };
    store.keep(&tuple(1, 1), &[3; KEY_LEN]).expect("kept");
    store.keep(&theirs, &[4; KEY_LEN]).expect("kept");
    assert!(store.remove_every_tenant().expect("removed"));
    assert!(
        store
            .root(Tenant::Platform, version(1))
            .expect("reads")
            .is_none()
    );
    assert!(store.key(&tuple(1, 1)).expect("reads").is_none());
    assert!(store.key(&theirs).expect("reads").is_none());
    assert!(
        !store.remove_every_tenant().expect("nothing left"),
        "nothing is left the second time"
    );
}

fn no_key_was_delivered<S: SpaceSecrets + ?Sized>(store: &S) {
    assert!(store.key(&tuple(1, 1)).expect("reads").is_none());
    assert!(
        store
            .delivered(&AUTHORITY, ZonePurpose::DecisionCommitment, version(1))
            .expect("reads")
            .is_empty()
    );
}

fn the_first_key_stays<S: SpaceSecrets + ?Sized>(store: &S) {
    let at = tuple(1, 1);
    assert_eq!(*store.keep(&at, &[1; KEY_LEN]).expect("kept"), [1; KEY_LEN]);
    assert_eq!(
        store.key(&at).expect("reads").as_deref(),
        Some(&[1; KEY_LEN])
    );
    assert_eq!(
        *store.keep(&at, &[1; KEY_LEN]).expect("the same again"),
        [1; KEY_LEN]
    );
    assert_eq!(
        *store.keep(&at, &[2; KEY_LEN]).expect("answered"),
        [1; KEY_LEN],
        "another key is answered the first, which stays"
    );
    assert_eq!(
        store.key(&at).expect("reads").as_deref(),
        Some(&[1; KEY_LEN])
    );
}

fn keys_are_listed_by_their_version<S: SpaceSecrets + ?Sized>(store: &S) {
    store.keep(&tuple(1, 1), &[1; KEY_LEN]).expect("kept");
    store.keep(&tuple(2, 1), &[2; KEY_LEN]).expect("kept");
    store.keep(&tuple(2, 2), &[3; KEY_LEN]).expect("kept");
    let pseudonyms = ZoneTuple {
        purpose: ZonePurpose::AuditPseudonym,
        scope: ZONE.uuid(),
        ..tuple(0, 1)
    };
    store.keep(&pseudonyms, &[4; KEY_LEN]).expect("kept");
    let listed = |purpose, n| {
        let mut found = store
            .delivered(&AUTHORITY, purpose, version(n))
            .expect("reads");
        found.sort();
        found
    };
    assert_eq!(
        listed(ZonePurpose::DecisionCommitment, 1),
        vec![tuple(1, 1), tuple(2, 1)]
    );
    assert_eq!(
        listed(ZonePurpose::DecisionCommitment, 2),
        vec![tuple(2, 2)]
    );
    assert_eq!(listed(ZonePurpose::AuditPseudonym, 1), vec![pseudonyms]);
    assert!(listed(ZonePurpose::AuditPseudonym, 2).is_empty());
    assert!(
        store
            .delivered(
                &HostId::from_bytes([0xee; 16]),
                ZonePurpose::DecisionCommitment,
                version(1)
            )
            .expect("reads")
            .is_empty(),
        "another authority delivered nothing"
    );
    // Each key is its tuple's.
    assert_eq!(
        store.key(&tuple(2, 2)).expect("reads").as_deref(),
        Some(&[3; KEY_LEN])
    );
}

fn keys_together_keep_one<S: SpaceSecrets + ?Sized>(store: &S) {
    const THREADS: u8 = 8;
    const ROUNDS: u64 = 6;
    for round in 1..=ROUNDS {
        let at = tuple(7, round);
        let answered = Mutex::new(BTreeSet::new());
        let together = Barrier::new(usize::from(THREADS));
        std::thread::scope(|scope| {
            for thread in 1..=THREADS {
                let (at, answered, together) = (&at, &answered, &together);
                scope.spawn(move || {
                    together.wait();
                    let held = store.keep(at, &[thread; KEY_LEN]).expect("answered");
                    answered.lock().expect("lock").insert(*held);
                });
            }
        });
        let answered = answered.into_inner().expect("lock");
        assert_eq!(answered.len(), 1, "every caller is answered one key");
        assert_eq!(
            store.key(&at).expect("reads").map(|key| *key),
            answered.into_iter().next()
        );
    }
}

fn the_first_root_stays<S: SpaceSecrets + ?Sized>(store: &S) {
    let tenant = Tenant::Platform;
    assert!(store.root(tenant, version(1)).expect("reads").is_none());
    assert_eq!(
        *store
            .keep_root(tenant, version(1), &[1; KEY_LEN])
            .expect("kept"),
        [1; KEY_LEN]
    );
    assert_eq!(
        *store
            .keep_root(tenant, version(1), &[2; KEY_LEN])
            .expect("answered"),
        [1; KEY_LEN],
        "another root is answered the first, which stays"
    );
    assert_eq!(
        store.root(tenant, version(1)).expect("reads").as_deref(),
        Some(&[1; KEY_LEN])
    );
    assert!(
        store.root(tenant, version(2)).expect("reads").is_none(),
        "a root is kept at its version"
    );
    assert_eq!(
        *store
            .keep_root(tenant, version(2), &[3; KEY_LEN])
            .expect("kept"),
        [3; KEY_LEN]
    );
    assert_eq!(
        store.root(tenant, version(1)).expect("reads").as_deref(),
        Some(&[1; KEY_LEN]),
        "a new version keeps the one before"
    );
}

fn roots_together_keep_one<S: SpaceSecrets + ?Sized>(store: &S) {
    const THREADS: u8 = 8;
    const ROUNDS: u64 = 6;
    for round in 1..=ROUNDS {
        let answered = Mutex::new(BTreeSet::new());
        let together = Barrier::new(usize::from(THREADS));
        std::thread::scope(|scope| {
            for thread in 1..=THREADS {
                let (answered, together) = (&answered, &together);
                scope.spawn(move || {
                    together.wait();
                    let held = store
                        .keep_root(Tenant::Platform, version(round), &[thread; KEY_LEN])
                        .expect("answered");
                    answered.lock().expect("lock").insert(*held);
                });
            }
        });
        let answered = answered.into_inner().expect("lock");
        assert_eq!(answered.len(), 1, "every caller is answered one root");
        assert_eq!(
            store
                .root(Tenant::Platform, version(round))
                .expect("reads")
                .map(|root| *root),
            answered.into_iter().next()
        );
    }
}

/// SEC-023, the tenant part: a tenant's root and keys are read under that tenant alone, listed with
/// their tenant, and removing a tenant removes its secrets and none of another's.
fn tenants_are_apart<S: SpaceSecrets + ?Sized>(store: &S) {
    let other = Tenant::parse("2000000000000099").expect("a tenant");
    store
        .keep_root(Tenant::Platform, version(1), &[1; KEY_LEN])
        .expect("kept");
    store
        .keep_root(other, version(1), &[2; KEY_LEN])
        .expect("kept");
    let mine = tuple(1, 1);
    let theirs = ZoneTuple {
        tenant: other,
        ..tuple(1, 1)
    };
    store.keep(&mine, &[3; KEY_LEN]).expect("kept");
    assert!(
        store.key(&theirs).expect("reads").is_none(),
        "a key of one tenant is not another's under the same coordinates"
    );
    store.keep(&theirs, &[4; KEY_LEN]).expect("kept");
    assert_eq!(
        store.key(&mine).expect("reads").as_deref(),
        Some(&[3; KEY_LEN])
    );
    let mut listed = store
        .delivered(&AUTHORITY, ZonePurpose::DecisionCommitment, version(1))
        .expect("reads");
    listed.sort();
    let mut both = vec![mine, theirs];
    both.sort();
    assert_eq!(listed, both, "each listed with its own tenant");

    assert!(store.remove_tenant(other).expect("removed"));
    assert!(store.root(other, version(1)).expect("reads").is_none());
    assert!(store.key(&theirs).expect("reads").is_none());
    assert_eq!(
        store
            .root(Tenant::Platform, version(1))
            .expect("reads")
            .as_deref(),
        Some(&[1; KEY_LEN]),
        "another tenant's root is kept"
    );
    assert_eq!(
        store.key(&mine).expect("reads").as_deref(),
        Some(&[3; KEY_LEN]),
        "another tenant's key is kept"
    );
    assert!(
        !store.remove_tenant(other).expect("nothing left"),
        "a tenant removed twice removes nothing the second time"
    );
}

/// The secrets of a space that answer one root, at its version, for every tenant, and keep no
/// delivered key: what a test composes when it needs the keys of a known root, never a backend.
#[derive(Debug)]
struct OneRoot(Root);

impl SpaceSecrets for OneRoot {
    fn root(
        &self,
        _: Tenant,
        version: KeyVersion,
    ) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, SecretsError> {
        if version != self.0.version() {
            return Ok(None);
        }
        let root: [u8; KEY_LEN] = self.0.material().try_into().map_err(|_| {
            SecretsError::Storage("a zone root is 256 bits, as one minted is".to_owned())
        })?;
        Ok(Some(Zeroizing::new(root)))
    }

    fn keep_root(
        &self,
        tenant: Tenant,
        version: KeyVersion,
        _: &[u8; KEY_LEN],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SecretsError> {
        self.root(tenant, version)?
            .ok_or_else(|| SecretsError::Storage("a test root mints no other version".to_owned()))
    }

    fn keep(
        &self,
        _: &ZoneTuple,
        _: &[u8; KEY_LEN],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SecretsError> {
        Err(SecretsError::Storage(
            "a test root keeps no delivered key".to_owned(),
        ))
    }

    fn key(&self, _: &ZoneTuple) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, SecretsError> {
        Ok(None)
    }

    fn delivered(
        &self,
        _: &HostId,
        _: ZonePurpose,
        _: KeyVersion,
    ) -> Result<Vec<ZoneTuple>, SecretsError> {
        Ok(Vec::new())
    }

    fn remove_tenant(&self, _: Tenant) -> Result<bool, SecretsError> {
        Ok(false)
    }

    fn remove_every_tenant(&self) -> Result<bool, SecretsError> {
        Ok(false)
    }
}

impl Coordinator {
    /// A coordinator whose every tenant's zone root is `root`, at its version, with `authority`
    /// as the authority of its zones: the keys a test knows in advance. Never composed by a Host,
    /// whose roots are minted per tenant.
    pub fn of_root(root: Root, authority: HostId) -> Self {
        let version = root.version();
        Self::new(Arc::new(OneRoot(root)), authority, version)
    }
}
